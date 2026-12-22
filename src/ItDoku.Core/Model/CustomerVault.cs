using System.Buffers;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace ItDoku.Core.Model;

/// <summary>Credential profile from the vault: template including secrets (in memory only, as SecureString).</summary>
public sealed class VaultEntry(SavedCredential credential, SecureString? secret, SecureString? privacy = null, SecureString? enable = null) : IDisposable
{
    public SavedCredential Credential { get; } = credential;
    /// <summary>Password, community, token secret, API key, SNMPv3 auth or SSH passphrase.</summary>
    public SecureString? Secret { get; } = secret;
    public SecureString? Privacy { get; } = privacy;
    public SecureString? Enable { get; } = enable;

    public void Dispose()
    {
        Secret?.Dispose();
        Privacy?.Dispose();
        Enable?.Dispose();
    }
}

/// <summary>Wrong master password or modified file: AES-GCM cannot distinguish the two.</summary>
public sealed class VaultUnlockException(string message, Exception? inner = null) : IOException(message, inner);

/// <summary>
/// Opened vault: holds the derived key (never the master password) in a pinned buffer that is overwritten on close. Closing
/// waits until a running save has finished: otherwise it would encrypt with a zeroed key halfway through and the vault would be
/// lost.
/// </summary>
public sealed class VaultSession : IDisposable
{
    private readonly byte[] _key;
    private readonly byte[] _salt;

    public VaultSession(string outputRoot, string customer, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> key)
    {
        OutputRoot = outputRoot;
        Customer = customer;
        _salt = salt.ToArray();
        _key = GC.AllocateArray<byte>(key.Length, pinned: true);
        key.CopyTo(_key);
    }

    public string OutputRoot { get; }
    public string Customer { get; }
    public bool IsClosed { get; private set; }

    /// <summary>Whoever uses <see cref="Key"/> holds this lock; <see cref="Dispose"/> takes it too.</summary>
    internal Lock Sync { get; } = new();

    internal ReadOnlySpan<byte> Salt => _salt;

    internal ReadOnlySpan<byte> Key => IsClosed ? throw new ObjectDisposedException(nameof(VaultSession), Tr("The vault is closed.")) : _key;

    public void Dispose()
    {
        lock (Sync)
        {
            IsClosed = true;
            CryptographicOperations.ZeroMemory(_key);
        }
    }
}

/// <summary>
/// Optional vault per customer (customer-vault.json next to customer.json): credential profiles including secrets, encrypted
/// with a separate master password. PBKDF2-HMAC-SHA256 with a fixed 600,000 iterations and its own salt, AES-256-GCM with a new
/// nonce on every save; layout, algorithm, salt and customer are authenticated as additional data (a modified header or a
/// foreign vault is noticed). Deliberately not DPAPI: the vault must work with the USB stick on any computer. Crypto parameters
/// are intentionally not a setting. Forgotten master password: vault lost, there is no back door.
/// </summary>
public static class CustomerVaults
{
    public const string FileName = "customer-vault.json";
    public const int CurrentVersion = 1;
    /// <summary>OWASP recommendation for PBKDF2-HMAC-SHA256 (as of 2023); a file with a different count is not opened.</summary>
    public const int Iterations = 600_000;
    /// <summary>Against brute-force guessing in case the USB stick is lost.</summary>
    public const int MinPasswordLength = 12;

    private const string Format = "itdoku-vault";
    private const string Kdf = "PBKDF2-SHA256";
    private const int SaltBytes = 16, KeyBytes = 32, NonceBytes = 12, TagBytes = 16;
    /// <summary>A vault with a few dozen profiles is a few KB; larger files are not even read.</summary>
    internal const int MaxFileBytes = 1 << 20;

    /// <summary>Within the own process; the lock file (<see cref="FileGuard"/>) helps against a second ITDoku on the same USB
    /// stick.</summary>
    private static readonly Lock WriteLock = new();
    private static readonly JsonSerializerOptions FileJson = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase, WriteIndented = true };

    public static string PathIn(string customerDirectory) => Path.Combine(customerDirectory, FileName);

    /// <summary>Error text for a new master password, or null.</summary>
    public static string? PasswordProblem(SecureString password, SecureString repeat)
    {
        if (password.Length < MinPasswordLength) return Tr($"The master password needs at least {MinPasswordLength} characters.");
        var a = Reveal(password);
        var b = Reveal(repeat);
        try
        {
            return a.AsSpan().SequenceEqual(b) ? null : Tr("The two master password entries do not match.");
        }
        finally
        {
            Clear(a);
            Clear(b);
        }
    }

    private static void RequireLength(SecureString password)
    {
        if (password.Length < MinPasswordLength) throw new ArgumentException(Tr($"Master password shorter than {MinPasswordLength} "
                                                                         + $"characters."), nameof(password));
    }

    public static bool Exists(string outputRoot, string customer)
    {
        var path = FilePath(outputRoot, customer);
        return LocalPaths.IsLink(path) || File.Exists(path);
    }

    /// <summary>Creates an empty vault. An existing one is only replaced by <see cref="Delete"/> (explicitly), never by a
    /// typo.</summary>
    public static VaultSession Create(string outputRoot, string customer, SecureString password)
    {
        RequireLength(password);
        var path = FilePath(outputRoot, customer);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        // The expensive derivation before the locks: otherwise a close on the UI thread waits the whole time too.
        var session = NewSession(outputRoot, customer, RandomNumberGenerator.GetBytes(SaltBytes), password);
        try
        {
            lock (WriteLock)
            {
                using var guard = FileGuard(path);
                if (LocalPaths.IsLink(path) || File.Exists(path)) throw new IOException(Tr($"A vault already exists for this customer ({path})."));
                // overwrite: false – a vault that another program has only just created is not replaced either.
                lock (session.Sync) Write(path, session, customer.Trim(), [], overwrite: false);
                return session;
            }
        }
        catch
        {
            session.Dispose();
            throw;
        }
    }

    /// <summary>Opens the vault; the caller releases the entries. Wrong password: <see cref="VaultUnlockException"/>.</summary>
    public static (VaultSession Session, List<VaultEntry> Entries) Open(string outputRoot, string customer, SecureString password)
    {
        var path = FilePath(outputRoot, customer);
        var file = ReadFile(path, customer) ?? throw new IOException(Tr($"There is no vault for this customer ({path})."));
        var session = NewSession(outputRoot, customer, Convert.FromBase64String(file.Salt), password);
        try
        {
            return (session, Decrypt(file, session.Key));
        }
        catch
        {
            session.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Reads the vault fresh, takes out <paramref name="remove"/> and all entries with the same names as <paramref
    /// name="upserts"/>, adds <paramref name="upserts"/> and writes it re-encrypted. All other entries remain. A vault that has
    /// since been deleted, modified or re-encrypted with a different master password is not overwritten.
    /// </summary>
    public static void Save(VaultSession session, IReadOnlyList<VaultEntry> upserts, IReadOnlyCollection<string> remove)
    {
        lock (WriteLock)
        lock (session.Sync)
        {
            var (path, guard, file, old) = ReadForWrite(session);
            using (guard)
            {
                try
                {
                    var names = new HashSet<string>(remove, StringComparer.OrdinalIgnoreCase);
                    names.UnionWith(upserts.Select(u => u.Credential.Name));
                    Write(path, session, file.Customer, [.. old.Where(e => !names.Contains(e.Credential.Name)), .. upserts]);
                }
                finally
                {
                    foreach (var e in old) e.Dispose();
                }
            }
        }
    }

    /// <summary>Encrypts the content with a new master password and a new salt; the caller releases the old session.</summary>
    public static VaultSession ChangePassword(VaultSession session, SecureString newPassword)
    {
        RequireLength(newPassword);
        // The expensive derivation before the locks (see Create).
        var next = NewSession(session.OutputRoot, session.Customer, RandomNumberGenerator.GetBytes(SaltBytes), newPassword);
        try
        {
            lock (WriteLock)
            lock (session.Sync)
            {
                var (path, guard, file, old) = ReadForWrite(session);
                using (guard)
                {
                    try
                    {
                        lock (next.Sync) Write(path, next, file.Customer, old);
                        return next;
                    }
                    finally
                    {
                        foreach (var e in old) e.Dispose();
                    }
                }
            }
        }
        catch
        {
            next.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Deletes the vault (only at the technician's explicit request) including leftover temporary files. The vault of a
    /// different customer with the same folder name is not deleted; a damaged one is.
    /// </summary>
    public static void Delete(string outputRoot, string customer)
    {
        var path = FilePath(outputRoot, customer);
        lock (WriteLock)
        {
            using var guard = FileGuard(path);
            try
            {
                ReadFile(path, customer);
            }
            catch (ForeignVaultException)
            {
                throw;
            }
            catch (IOException) when (!LocalPaths.IsLink(path))
            {
                // Unreadable or damaged: deleting remains possible (otherwise only Explorer would be left).
            }
            if (LocalPaths.IsLink(path)) throw new IOException(Tr($"{path} is a link: not deleted."));
            if (File.Exists(path)) File.Delete(path);
            var dir = Path.GetDirectoryName(path)!;
            foreach (var temp in new DirectoryInfo(dir).EnumerateFiles(FileName + ".*.tmp", new EnumerationOptions { AttributesToSkip = FileAttributes.ReparsePoint }))
                temp.Delete();
        }
    }

    // ---------- File ----------

    /// <summary>Header in plain text; Data is the encrypted content.</summary>
    private sealed record VaultFile(string Format, int Version, string Customer, string Kdf, int Iterations, string Salt, string Nonce, string Tag, string Data);

    /// <summary>Vault of a different customer (same folder name): neither open nor overwrite nor delete.</summary>
    private sealed class ForeignVaultException(string message) : IOException(message);

    private static string FilePath(string outputRoot, string customer)
    {
        var dir = RunStore.CustomerDirectory(outputRoot, customer);
        // As with customer.json: merely checking a path on a share or behind a link would be a logon there.
        if (!LocalPaths.IsLocal(dir)) throw new IOException(Tr($"{dir} is not a local folder (network or link): vault not used."));
        return PathIn(dir);
    }

    /// <summary>
    /// Lock file next to the vault while writing: otherwise two ITDoku instances on the same USB stick overwrite each other
    /// (e.g. a password change that the other one reverts with the old key). It disappears on close.
    /// </summary>
    private const int SharingViolation = 32, LockViolation = 33;

    private static FileStream FileGuard(string path)
    {
        var lockPath = $"{path}.lock";
        if (LocalPaths.IsLink(lockPath)) throw new IOException(Tr($"{lockPath} is a link: vault not used."));
        try
        {
            return new FileStream(lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None, 1, FileOptions.DeleteOnClose);
        }
        catch (IOException ex) when ((ex.HResult & 0xFFFF) is SharingViolation or LockViolation)
        {
            throw new IOException(Tr("The vault is currently being written by another ITDoku; try again in a moment."), ex);
        }
        catch (UnauthorizedAccessException ex)
        {
            // e.g. a write-protected USB stick or a lock file whose deletion is still pending
            throw new IOException(Tr($"{lockPath}: no access ({ex.Message})."), ex);
        }
    }

    private static VaultFile? ReadFile(string path, string customer)
    {
        if (LocalPaths.IsLink(path)) throw new IOException(Tr($"{path} is a link: not read."));
        if (!File.Exists(path)) return null;
        VaultFile? file;
        try
        {
            file = JsonSerializer.Deserialize<VaultFile>(ReadLimited(path), FileJson);
        }
        catch (JsonException ex)
        {
            throw new IOException(Tr($"{path} is not readable ({ex.Message}). The file remains unchanged."), ex);
        }
        catch (UnauthorizedAccessException ex)
        {
            throw new IOException(Tr($"{path}: no access ({ex.Message})."), ex);
        }
        if (file is null || file.Format != Format) throw new IOException(Tr($"{path} is not an ITDoku vault."));
        if (file.Customer is null || !string.Equals(file.Customer.Trim(), customer.Trim(), StringComparison.OrdinalIgnoreCase))
            throw new ForeignVaultException(Tr($"{path} belongs to the customer \"{file.Customer}\" (same folder name): not used."));
        if (file.Version > CurrentVersion) throw new IOException(Tr($"{path} comes from a newer ITDoku version (schema {file.Version}): "
                                                                    + $"not used."));
        // There are no other algorithms or iteration counts in this layout: a smaller number would be a downgrade, a huge one
        // would make ITDoku hang when opening.
        if (file.Version != CurrentVersion || file.Kdf != Kdf || file.Iterations != Iterations)
            throw new IOException(Tr($"{path} uses an unknown method: not used."));
        try
        {
            if (Convert.FromBase64String(file.Salt).Length != SaltBytes || Convert.FromBase64String(file.Nonce).Length != NonceBytes
                || Convert.FromBase64String(file.Tag).Length != TagBytes || file.Data is null)
                throw new IOException(Tr($"{path} is damaged."));
        }
        catch (Exception ex) when (ex is FormatException or ArgumentNullException)
        {
            throw new IOException(Tr($"{path} is damaged."), ex);
        }
        return file;
    }

    /// <summary>Read at most <see cref="MaxFileBytes"/>, even if the file grows between checking and reading.</summary>
    private static byte[] ReadLimited(string path)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        var buffer = new byte[MaxFileBytes + 1];
        var total = 0;
        int read;
        while (total < buffer.Length && (read = stream.Read(buffer, total, buffer.Length - total)) > 0) total += read;
        if (total > MaxFileBytes) throw new IOException(Tr($"{path} is too large for a vault: not read."));
        return buffer[..total];
    }

    /// <summary>Under <see cref="WriteLock"/> and the session lock; the caller releases the lock file.</summary>
    private static (string Path, FileStream Guard, VaultFile File, List<VaultEntry> Entries) ReadForWrite(VaultSession session)
    {
        var path = FilePath(session.OutputRoot, session.Customer);
        var guard = FileGuard(path);
        try
        {
            var file = ReadFile(path, session.Customer)
                       ?? throw new IOException(Tr("The vault has been deleted in the meantime: nothing saved. Create it again if "
                                                   + "needed."));
            if (!Convert.FromBase64String(file.Salt).AsSpan().SequenceEqual(session.Salt))
                throw new IOException(Tr("The vault has been saved with a different master password in the meantime: nothing saved. "
                                         + "Open it again."));
            try
            {
                return (path, guard, file, Decrypt(file, session.Key));
            }
            catch (VaultUnlockException ex)
            {
                // The master password is correct (same salt, open session): the file was modified.
                throw new IOException(Tr("The vault has been modified or is damaged: nothing saved."), ex);
            }
        }
        catch
        {
            guard.Dispose();
            throw;
        }
    }

    /// <summary>Under the session lock (the key must not be overwritten meanwhile).</summary>
    private static void Write(string path, VaultSession session, string customer, IReadOnlyList<VaultEntry> entries, bool overwrite = true)
    {
        using var plain = new ZeroingBufferWriter();
        WriteEntries(plain, entries);
        var nonce = RandomNumberGenerator.GetBytes(NonceBytes);
        var cipher = new byte[plain.Written.Length];
        var tag = new byte[TagBytes];
        var file = new VaultFile(Format, CurrentVersion, customer, Kdf, Iterations, Convert.ToBase64String(session.Salt), Convert.ToBase64String(nonce), "", "");
        using (var aes = new AesGcm(session.Key, TagBytes))
            aes.Encrypt(nonce, plain.Written, cipher, tag, Aad(file));
        file = file with { Tag = Convert.ToBase64String(tag), Data = Convert.ToBase64String(cipher) };
        AtomicFile.Write(path, JsonSerializer.SerializeToUtf8Bytes(file, FileJson), overwrite);
    }

    private static List<VaultEntry> Decrypt(VaultFile file, ReadOnlySpan<byte> key)
    {
        byte[] cipher;
        try
        {
            cipher = Convert.FromBase64String(file.Data);
        }
        catch (FormatException ex)
        {
            throw new IOException(Tr("The vault is damaged."), ex);
        }
        var plain = GC.AllocateArray<byte>(cipher.Length, pinned: true);
        try
        {
            using (var aes = new AesGcm(key, TagBytes))
            {
                try
                {
                    aes.Decrypt(Convert.FromBase64String(file.Nonce), cipher, Convert.FromBase64String(file.Tag), plain, Aad(file));
                }
                catch (CryptographicException ex)
                {
                    throw new VaultUnlockException(Tr("Wrong master password or damaged vault."), ex);
                }
            }
            return ReadEntries(plain);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
    }

    /// <summary>Everything from the header except nonce and tag (GCM checks those anyway) is protected as well.</summary>
    private static byte[] Aad(VaultFile file) =>
        JsonSerializer.SerializeToUtf8Bytes(new object[] { file.Format, file.Version, file.Customer, file.Kdf, file.Iterations, file.Salt });

    private static VaultSession NewSession(string outputRoot, string customer, byte[] salt, SecureString password)
    {
        var chars = Reveal(password);
        var key = GC.AllocateArray<byte>(KeyBytes, pinned: true);
        try
        {
            Rfc2898DeriveBytes.Pbkdf2(chars, salt, key, Iterations, HashAlgorithmName.SHA256);
            return new VaultSession(outputRoot, customer, salt, key);
        }
        finally
        {
            Clear(chars);
            CryptographicOperations.ZeroMemory(key);
        }
    }

    // ---------- Content (decrypted in memory only) ----------

    private static void WriteEntries(IBufferWriter<byte> output, IReadOnlyList<VaultEntry> entries)
    {
        using var w = new Utf8JsonWriter(output);
        w.WriteStartObject();
        w.WriteStartArray("entries");
        foreach (var e in entries)
        {
            var c = e.Credential;
            w.WriteStartObject();
            w.WriteString("name", c.Name);
            w.WriteString("kind", c.Kind.ToString());
            if (c.UserName is not null) w.WriteString("user", c.UserName);
            w.WriteString("purpose", c.Purpose.ToString());
            w.WriteString("snmpAuth", c.SnmpAuth.ToString());
            w.WriteString("snmpPriv", c.SnmpPriv.ToString());
            if (c.KeyFile is not null) w.WriteString("keyFile", c.KeyFile);
            if (c.RestrictTo is not null)
            {
                w.WriteStartArray("restrictTo");
                foreach (var a in c.RestrictTo) w.WriteStringValue(a);
                w.WriteEndArray();
            }
            WriteSecret(w, "secret", e.Secret);
            WriteSecret(w, "privacy", e.Privacy);
            WriteSecret(w, "enable", e.Enable);
            w.WriteEndObject();
        }
        w.WriteEndArray();
        w.WriteEndObject();
    }

    /// <summary>
    /// Secret as hex of its UTF-8 bytes: never needs JSON escaping, which would otherwise leave plain text in uncleared
    /// intermediate buffers of System.Text.Json (special characters, umlauts). All own buffers are pinned and are overwritten.
    /// </summary>
    private static void WriteSecret(Utf8JsonWriter w, string name, SecureString? secret)
    {
        if (secret is null) return;
        var chars = Reveal(secret);
        var bytes = GC.AllocateArray<byte>(Encoding.UTF8.GetMaxByteCount(chars.Length), pinned: true);
        var hex = Array.Empty<byte>();
        try
        {
            var count = Encoding.UTF8.GetBytes(chars, bytes);
            hex = GC.AllocateArray<byte>(count * 2, pinned: true);
            for (var i = 0; i < count; i++)
            {
                hex[2 * i] = HexDigit(bytes[i] >> 4);
                hex[2 * i + 1] = HexDigit(bytes[i] & 0xF);
            }
            w.WriteString(name, hex.AsSpan());
        }
        finally
        {
            Clear(chars);
            CryptographicOperations.ZeroMemory(bytes);
            CryptographicOperations.ZeroMemory(hex);
        }
    }

    private static byte HexDigit(int v) => (byte)(v < 10 ? '0' + v : 'a' + v - 10);

    private static int HexValue(byte c) => c switch
    {
        >= (byte)'0' and <= (byte)'9' => c - '0',
        >= (byte)'a' and <= (byte)'f' => c - 'a' + 10,
        _ => throw new JsonException(Tr("Secret is not hex.")),
    };

    private static List<VaultEntry> ReadEntries(ReadOnlySpan<byte> plain)
    {
        var entries = new List<VaultEntry>();
        try
        {
            var r = new Utf8JsonReader(plain);
            Expect(ref r, JsonTokenType.StartObject);
            while (Next(ref r, JsonTokenType.EndObject))
            {
                if (!r.ValueTextEquals("entries"u8))
                {
                    r.Read();
                    r.Skip();
                    continue;
                }
                Expect(ref r, JsonTokenType.StartArray);
                while (r.Read() && r.TokenType != JsonTokenType.EndArray)
                {
                    if (r.TokenType != JsonTokenType.StartObject) throw new JsonException(Tr("Entry expected."));
                    entries.Add(ReadEntry(ref r));
                }
            }
            return entries;
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or ArgumentException)
        {
            foreach (var e in entries) e.Dispose();
            throw new IOException(Tr("The content of the vault is not readable."), ex);
        }
    }

    /// <summary>
    /// One entry. Anything this version does not fully understand (no name, unknown kind, unknown purpose or unknown algorithm)
    /// makes the whole vault unreadable: skipping it would mean silently losing it on the next save, and a fallback value (e.g.
    /// purpose "All") would hand a secret to more devices than intended.
    /// </summary>
    private static VaultEntry ReadEntry(ref Utf8JsonReader r)
    {
        string? name = null, user = null, keyFile = null;
        CredentialKind? kind = null;
        CredentialPurpose? purpose = null;
        SnmpAuthProtocol? auth = null;
        SnmpPrivProtocol? priv = null;
        List<string>? restrictTo = null;
        SecureString? secret = null, privacy = null, enable = null;
        void DisposeSecrets()
        {
            secret?.Dispose();
            privacy?.Dispose();
            enable?.Dispose();
        }
        try
        {
            while (Next(ref r, JsonTokenType.EndObject))
            {
                var prop = r.GetString();
                r.Read();
                switch (prop)
                {
                    case "name": name = r.GetString(); break;
                    case "kind": kind = ReadEnum<CredentialKind>(ref r); break;
                    case "user": user = r.GetString(); break;
                    case "purpose": purpose = ReadEnum<CredentialPurpose>(ref r); break;
                    case "snmpAuth": auth = ReadEnum<SnmpAuthProtocol>(ref r); break;
                    case "snmpPriv": priv = ReadEnum<SnmpPrivProtocol>(ref r); break;
                    case "keyFile": keyFile = r.GetString(); break;
                    case "restrictTo" when r.TokenType == JsonTokenType.Null:
                        restrictTo = null;
                        break;
                    case "restrictTo":
                        if (r.TokenType != JsonTokenType.StartArray) throw new JsonException(Tr("restrictTo is not a list."));
                        restrictTo = [];
                        while (Next(ref r, JsonTokenType.EndArray, JsonTokenType.String)) restrictTo.Add(r.GetString()!);
                        break;
                    case "secret": secret?.Dispose(); secret = ReadSecret(ref r); break;
                    case "privacy": privacy?.Dispose(); privacy = ReadSecret(ref r); break;
                    case "enable": enable?.Dispose(); enable = ReadSecret(ref r); break;
                    default: r.Skip(); break;
                }
            }
            if (string.IsNullOrWhiteSpace(name) || kind is null || purpose is null || auth is null || priv is null)
                throw new JsonException(Tr("Entry incomplete or from a newer ITDoku version."));
        }
        catch
        {
            DisposeSecrets();
            throw;
        }
        return new VaultEntry(new SavedCredential(name, kind.Value, user, purpose.Value, auth.Value, priv.Value, keyFile, restrictTo), secret, privacy, enable);
    }

    private static T ReadEnum<T>(ref Utf8JsonReader r) where T : struct, Enum =>
        r.TokenType == JsonTokenType.String && Enum.TryParse<T>(r.GetString(), out var v) && Enum.IsDefined(v) && !char.IsAsciiDigit(r.GetString()![0])
            ? v
            : throw new JsonException(Tr($"Unknown value for {typeof(T).Name}."));

    /// <summary>Reads the next token: true for <paramref name="item"/>, false for the expected end, otherwise JsonException (no
    /// silent partial result).</summary>
    private static bool Next(ref Utf8JsonReader r, JsonTokenType end, JsonTokenType item = JsonTokenType.PropertyName)
    {
        if (!r.Read()) throw new JsonException(Tr("Unexpected end."));
        if (r.TokenType == end) return false;
        return r.TokenType == item ? true : throw new JsonException(Tr($"{item} expected, {r.TokenType} found."));
    }

    /// <summary>Hex → UTF-8 → characters, all in pinned buffers that are overwritten afterwards; no intermediate
    /// string.</summary>
    private static SecureString ReadSecret(ref Utf8JsonReader r)
    {
        if (r.TokenType != JsonTokenType.String || r.ValueIsEscaped || r.HasValueSequence || r.ValueSpan.Length % 2 != 0)
            throw new JsonException(Tr("Secret is not hex."));
        var hex = r.ValueSpan;
        var bytes = GC.AllocateArray<byte>(hex.Length / 2, pinned: true);
        var chars = GC.AllocateArray<char>(Encoding.UTF8.GetMaxCharCount(bytes.Length), pinned: true);
        try
        {
            for (var i = 0; i < bytes.Length; i++) bytes[i] = (byte)(HexValue(hex[2 * i]) << 4 | HexValue(hex[2 * i + 1]));
            var count = Encoding.UTF8.GetChars(bytes, chars);
            var secret = new SecureString();
            for (var i = 0; i < count; i++) secret.AppendChar(chars[i]);
            secret.MakeReadOnly();
            return secret;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
            Clear(chars);
        }
    }

    private static void Expect(ref Utf8JsonReader r, JsonTokenType type)
    {
        if (!r.Read() || r.TokenType != type) throw new JsonException(Tr($"{type} expected."));
    }

    /// <summary>Plain text of a SecureString in a pinned buffer; the caller overwrites it with <see cref="Clear"/>.</summary>
    private static char[] Reveal(SecureString secret)
    {
        var chars = GC.AllocateArray<char>(secret.Length, pinned: true);
        var ptr = Marshal.SecureStringToGlobalAllocUnicode(secret);
        try
        {
            Marshal.Copy(ptr, chars, 0, chars.Length);
            return chars;
        }
        finally
        {
            Marshal.ZeroFreeGlobalAllocUnicode(ptr);
        }
    }

    private static void Clear(char[] chars) => CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(chars.AsSpan()));

    /// <summary>Buffer for the plain text: it is overwritten when growing and at the end, so that no copy remains in
    /// memory.</summary>
    private sealed class ZeroingBufferWriter : IBufferWriter<byte>, IDisposable
    {
        private byte[] _buffer = GC.AllocateArray<byte>(1024, pinned: true);
        private int _written;

        public ReadOnlySpan<byte> Written => _buffer.AsSpan(0, _written);

        public void Advance(int count) => _written += count;

        public Memory<byte> GetMemory(int sizeHint = 0)
        {
            Ensure(sizeHint);
            return _buffer.AsMemory(_written);
        }

        public Span<byte> GetSpan(int sizeHint = 0)
        {
            Ensure(sizeHint);
            return _buffer.AsSpan(_written);
        }

        private void Ensure(int sizeHint)
        {
            var needed = Math.Max(sizeHint, 1);
            if (_buffer.Length - _written >= needed) return;
            var bigger = GC.AllocateArray<byte>(Math.Max(_buffer.Length * 2, _written + needed), pinned: true);
            _buffer.AsSpan(0, _written).CopyTo(bigger);
            CryptographicOperations.ZeroMemory(_buffer);
            _buffer = bigger;
        }

        public void Dispose() => CryptographicOperations.ZeroMemory(_buffer);
    }
}
