using System.Buffers;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace ItDoku.Core.Model;

/// <summary>Zugangsprofil aus dem Tresor: Vorlage samt Geheimnissen (nur im Arbeitsspeicher, als SecureString).</summary>
public sealed class VaultEntry(SavedCredential credential, SecureString? secret, SecureString? privacy = null, SecureString? enable = null) : IDisposable
{
    public SavedCredential Credential { get; } = credential;
    /// <summary>Kennwort, Community, Token-Secret, API-Schlüssel, SNMPv3-Auth- bzw. SSH-Passphrase.</summary>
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

/// <summary>Hauptkennwort falsch oder Datei verändert: AES-GCM kann beides nicht unterscheiden.</summary>
public sealed class VaultUnlockException(string message, Exception? inner = null) : IOException(message, inner);

/// <summary>
/// Geöffneter Tresor: hält den abgeleiteten Schlüssel (nie das Hauptkennwort) in einem fixierten Puffer, der beim Schließen
/// überschrieben wird. Schließen wartet, bis ein laufendes Speichern fertig ist: Sonst würde mitten darin mit einem genullten
/// Schlüssel verschlüsselt und der Tresor wäre verloren.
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

    /// <summary>Wer <see cref="Key"/> benutzt, hält diese Sperre; <see cref="Dispose"/> nimmt sie auch.</summary>
    internal Lock Sync { get; } = new();

    internal ReadOnlySpan<byte> Salt => _salt;

    internal ReadOnlySpan<byte> Key => IsClosed ? throw new ObjectDisposedException(nameof(VaultSession), "Der Tresor ist geschlossen.") : _key;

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
/// Optionaler Tresor je Kunde (kunde-tresor.json neben kunde.json): Zugangsprofile samt Geheimnissen, verschlüsselt mit einem
/// eigenen Hauptkennwort. PBKDF2-HMAC-SHA256 mit festen 600.000 Durchläufen und eigenem Salt, AES-256-GCM mit neuem Nonce je
/// Speichern; Aufbau, Verfahren, Salt und Kunde sind als zusätzliche Daten mitgeprüft (eine veränderte Kopfzeile oder ein
/// fremder Tresor fällt auf). Bewusst nicht DPAPI: Der Tresor muss mit dem Stick auf jedem Rechner gehen. Krypto-Parameter
/// sind absichtlich keine Einstellung. Vergessenes Hauptkennwort: Tresor verloren, es gibt keine Hintertür.
/// </summary>
public static class CustomerVaults
{
    public const string FileName = "kunde-tresor.json";
    public const int CurrentVersion = 1;
    /// <summary>OWASP-Empfehlung für PBKDF2-HMAC-SHA256 (Stand 2023); eine Datei mit anderer Zahl wird nicht geöffnet.</summary>
    public const int Iterations = 600_000;
    /// <summary>Gegen Durchprobieren, falls der Stick verloren geht.</summary>
    public const int MinPasswordLength = 12;

    private const string Format = "itdoku-tresor";
    private const string Kdf = "PBKDF2-SHA256";
    private const int SaltBytes = 16, KeyBytes = 32, NonceBytes = 12, TagBytes = 16;
    /// <summary>Ein Tresor mit ein paar Dutzend Profilen hat wenige KB; größere Dateien werden gar nicht erst gelesen.</summary>
    internal const int MaxFileBytes = 1 << 20;

    /// <summary>Im eigenen Prozess; gegen ein zweites ITDoku auf demselben Stick hilft die Sperrdatei (<see cref="FileGuard"/>).</summary>
    private static readonly Lock WriteLock = new();
    private static readonly JsonSerializerOptions FileJson = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase, WriteIndented = true };

    public static string PathIn(string customerDirectory) => Path.Combine(customerDirectory, FileName);

    /// <summary>Fehlertext für ein neues Hauptkennwort oder null.</summary>
    public static string? PasswordProblem(SecureString password, SecureString repeat)
    {
        if (password.Length < MinPasswordLength) return $"Das Hauptkennwort braucht mindestens {MinPasswordLength} Zeichen.";
        var a = Reveal(password);
        var b = Reveal(repeat);
        try
        {
            return a.AsSpan().SequenceEqual(b) ? null : "Die beiden Eingaben des Hauptkennworts stimmen nicht überein.";
        }
        finally
        {
            Clear(a);
            Clear(b);
        }
    }

    private static void RequireLength(SecureString password)
    {
        if (password.Length < MinPasswordLength) throw new ArgumentException($"Hauptkennwort kürzer als {MinPasswordLength} Zeichen.", nameof(password));
    }

    public static bool Exists(string outputRoot, string customer)
    {
        var path = FilePath(outputRoot, customer);
        return LocalPaths.IsLink(path) || File.Exists(path);
    }

    /// <summary>Legt einen leeren Tresor an. Einen vorhandenen ersetzt nur <see cref="Delete"/> (ausdrücklich), nie ein Tippfehler.</summary>
    public static VaultSession Create(string outputRoot, string customer, SecureString password)
    {
        RequireLength(password);
        var path = FilePath(outputRoot, customer);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        // Die teure Ableitung vor den Sperren: Sonst wartet ein Schließen auf dem UI-Thread die ganze Zeit mit.
        var session = NewSession(outputRoot, customer, RandomNumberGenerator.GetBytes(SaltBytes), password);
        try
        {
            lock (WriteLock)
            {
                using var guard = FileGuard(path);
                if (LocalPaths.IsLink(path) || File.Exists(path)) throw new IOException($"Für diesen Kunden gibt es schon einen Tresor ({path}).");
                // overwrite: false – auch ein Tresor, den ein anderes Programm eben erst angelegt hat, wird nicht ersetzt.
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

    /// <summary>Öffnet den Tresor; die Einträge gibt der Aufrufer frei. Falsches Kennwort: <see cref="VaultUnlockException"/>.</summary>
    public static (VaultSession Session, List<VaultEntry> Entries) Open(string outputRoot, string customer, SecureString password)
    {
        var path = FilePath(outputRoot, customer);
        var file = ReadFile(path, customer) ?? throw new IOException($"Für diesen Kunden gibt es keinen Tresor ({path}).");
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
    /// Liest den Tresor frisch, nimmt <paramref name="remove"/> und alle gleichnamigen Einträge von <paramref name="upserts"/>
    /// heraus, fügt <paramref name="upserts"/> hinzu und schreibt neu verschlüsselt. Alle übrigen Einträge bleiben. Ein Tresor,
    /// der inzwischen gelöscht, verändert oder mit anderem Hauptkennwort neu verschlüsselt wurde, wird nicht überschrieben.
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

    /// <summary>Verschlüsselt den Inhalt mit neuem Hauptkennwort und neuem Salt; die alte Sitzung gibt der Aufrufer frei.</summary>
    public static VaultSession ChangePassword(VaultSession session, SecureString newPassword)
    {
        RequireLength(newPassword);
        // Die teure Ableitung vor den Sperren (siehe Create).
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
    /// Löscht den Tresor (nur auf ausdrücklichen Wunsch des Technikers) samt liegengebliebener Zwischendateien. Der Tresor eines
    /// anderen Kunden mit gleichem Ordnernamen wird nicht gelöscht; ein beschädigter schon.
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
                // Unlesbar oder beschädigt: Löschen bleibt möglich (sonst bliebe nur der Explorer).
            }
            if (LocalPaths.IsLink(path)) throw new IOException($"{path} ist eine Verknüpfung: nicht gelöscht.");
            if (File.Exists(path)) File.Delete(path);
            var dir = Path.GetDirectoryName(path)!;
            foreach (var temp in new DirectoryInfo(dir).EnumerateFiles(FileName + ".*.tmp", new EnumerationOptions { AttributesToSkip = FileAttributes.ReparsePoint }))
                temp.Delete();
        }
    }

    // ---------- Datei ----------

    /// <summary>Kopf im Klartext; Data ist der verschlüsselte Inhalt.</summary>
    private sealed record VaultFile(string Format, int Version, string Customer, string Kdf, int Iterations, string Salt, string Nonce, string Tag, string Data);

    /// <summary>Tresor eines anderen Kunden (gleicher Ordnername): weder öffnen noch überschreiben noch löschen.</summary>
    private sealed class ForeignVaultException(string message) : IOException(message);

    private static string FilePath(string outputRoot, string customer)
    {
        var dir = RunStore.CustomerDirectory(outputRoot, customer);
        // Wie bei kunde.json: Schon das Prüfen eines Pfads auf einer Freigabe oder hinter einer Verknüpfung wäre eine Anmeldung dort.
        if (!LocalPaths.IsLocal(dir)) throw new IOException($"{dir} ist kein lokaler Ordner (Netzwerk oder Verknüpfung): Tresor nicht verwendet.");
        return PathIn(dir);
    }

    /// <summary>
    /// Sperrdatei neben dem Tresor, solange geschrieben wird: Zwei ITDoku auf demselben Stick überschreiben sich sonst gegenseitig
    /// (z. B. ein Kennwortwechsel, den das andere mit dem alten Schlüssel zurücknimmt). Sie verschwindet beim Schließen.
    /// </summary>
    private const int SharingViolation = 32, LockViolation = 33;

    private static FileStream FileGuard(string path)
    {
        var lockPath = path + ".sperre";
        if (LocalPaths.IsLink(lockPath)) throw new IOException($"{lockPath} ist eine Verknüpfung: Tresor nicht verwendet.");
        try
        {
            return new FileStream(lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None, 1, FileOptions.DeleteOnClose);
        }
        catch (IOException ex) when ((ex.HResult & 0xFFFF) is SharingViolation or LockViolation)
        {
            throw new IOException("Der Tresor wird gerade von einem anderen ITDoku geschrieben; bitte gleich noch einmal versuchen.", ex);
        }
        catch (UnauthorizedAccessException ex)
        {
            // z. B. schreibgeschützter Stick oder eine Sperrdatei, deren Löschen noch aussteht
            throw new IOException($"{lockPath}: kein Zugriff ({ex.Message}).", ex);
        }
    }

    private static VaultFile? ReadFile(string path, string customer)
    {
        if (LocalPaths.IsLink(path)) throw new IOException($"{path} ist eine Verknüpfung: nicht gelesen.");
        if (!File.Exists(path)) return null;
        VaultFile? file;
        try
        {
            file = JsonSerializer.Deserialize<VaultFile>(ReadLimited(path), FileJson);
        }
        catch (JsonException ex)
        {
            throw new IOException($"{path} ist nicht lesbar ({ex.Message}). Die Datei bleibt unverändert.", ex);
        }
        catch (UnauthorizedAccessException ex)
        {
            throw new IOException($"{path}: kein Zugriff ({ex.Message}).", ex);
        }
        if (file is null || file.Format != Format) throw new IOException($"{path} ist kein ITDoku-Tresor.");
        if (file.Customer is null || !string.Equals(file.Customer.Trim(), customer.Trim(), StringComparison.OrdinalIgnoreCase))
            throw new ForeignVaultException($"{path} gehört zum Kunden „{file.Customer}“ (gleicher Ordnername): nicht verwendet.");
        if (file.Version > CurrentVersion) throw new IOException($"{path} stammt von einer neueren ITDoku-Version (Aufbau {file.Version}): nicht verwendet.");
        // Andere Verfahren oder Durchlaufzahlen gibt es in diesem Aufbau nicht: Eine kleinere Zahl wäre eine Herabstufung,
        // eine riesige ließe ITDoku beim Öffnen hängen.
        if (file.Version != CurrentVersion || file.Kdf != Kdf || file.Iterations != Iterations)
            throw new IOException($"{path} hat ein unbekanntes Verfahren: nicht verwendet.");
        try
        {
            if (Convert.FromBase64String(file.Salt).Length != SaltBytes || Convert.FromBase64String(file.Nonce).Length != NonceBytes
                || Convert.FromBase64String(file.Tag).Length != TagBytes || file.Data is null)
                throw new IOException($"{path} ist beschädigt.");
        }
        catch (Exception ex) when (ex is FormatException or ArgumentNullException)
        {
            throw new IOException($"{path} ist beschädigt.", ex);
        }
        return file;
    }

    /// <summary>Höchstens <see cref="MaxFileBytes"/> lesen, auch wenn die Datei zwischen Prüfen und Lesen wächst.</summary>
    private static byte[] ReadLimited(string path)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        var buffer = new byte[MaxFileBytes + 1];
        var total = 0;
        int read;
        while (total < buffer.Length && (read = stream.Read(buffer, total, buffer.Length - total)) > 0) total += read;
        if (total > MaxFileBytes) throw new IOException($"{path} ist zu groß für einen Tresor: nicht gelesen.");
        return buffer[..total];
    }

    /// <summary>Unter <see cref="WriteLock"/> und der Sperre der Sitzung; die Sperrdatei gibt der Aufrufer frei.</summary>
    private static (string Path, FileStream Guard, VaultFile File, List<VaultEntry> Entries) ReadForWrite(VaultSession session)
    {
        var path = FilePath(session.OutputRoot, session.Customer);
        var guard = FileGuard(path);
        try
        {
            var file = ReadFile(path, session.Customer)
                       ?? throw new IOException("Der Tresor wurde inzwischen gelöscht: nichts gespeichert. Bei Bedarf neu anlegen.");
            if (!Convert.FromBase64String(file.Salt).AsSpan().SequenceEqual(session.Salt))
                throw new IOException("Der Tresor wurde inzwischen mit einem anderen Hauptkennwort gespeichert: nichts gespeichert. Bitte neu öffnen.");
            try
            {
                return (path, guard, file, Decrypt(file, session.Key));
            }
            catch (VaultUnlockException ex)
            {
                // Das Hauptkennwort stimmt (gleiches Salt, offene Sitzung): Die Datei wurde verändert.
                throw new IOException("Der Tresor wurde verändert oder ist beschädigt: nichts gespeichert.", ex);
            }
        }
        catch
        {
            guard.Dispose();
            throw;
        }
    }

    /// <summary>Unter der Sperre der Sitzung (der Schlüssel darf währenddessen nicht überschrieben werden).</summary>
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
            throw new IOException("Der Tresor ist beschädigt.", ex);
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
                    throw new VaultUnlockException("Hauptkennwort falsch oder Tresor beschädigt.", ex);
                }
            }
            return ReadEntries(plain);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
    }

    /// <summary>Alles aus dem Kopf außer Nonce und Tag (die prüft GCM ohnehin) ist mitgeschützt.</summary>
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

    // ---------- Inhalt (nur im Speicher entschlüsselt) ----------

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
    /// Geheimnis als Hex seiner UTF-8-Bytes: braucht nie JSON-Escaping, das sonst Klartext in ungelöschten Zwischenpuffern von
    /// System.Text.Json hinterließe (Sonderzeichen, Umlaute). Alle eigenen Puffer sind fixiert und werden überschrieben.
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
        _ => throw new JsonException("Geheimnis ist kein Hex."),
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
                    if (r.TokenType != JsonTokenType.StartObject) throw new JsonException("Eintrag erwartet.");
                    entries.Add(ReadEntry(ref r));
                }
            }
            return entries;
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or ArgumentException)
        {
            foreach (var e in entries) e.Dispose();
            throw new IOException("Der Inhalt des Tresors ist nicht lesbar.", ex);
        }
    }

    /// <summary>
    /// Ein Eintrag. Was diese Version nicht vollständig versteht (kein Name, unbekannte Art, unbekannter Zweck oder unbekanntes
    /// Verfahren), macht den ganzen Tresor unlesbar: Übergehen hieße, ihn beim nächsten Speichern still zu verlieren, und ein
    /// Ersatzwert (z. B. Zweck „Alle“) gäbe ein Geheimnis an mehr Geräte als gedacht.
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
                        if (r.TokenType != JsonTokenType.StartArray) throw new JsonException("restrictTo ist keine Liste.");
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
                throw new JsonException("Eintrag unvollständig oder von einer neueren ITDoku-Version.");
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
            : throw new JsonException($"Unbekannter Wert für {typeof(T).Name}.");

    /// <summary>Liest das nächste Token: true bei <paramref name="item"/>, false beim erwarteten Ende, sonst JsonException (kein stilles Teilergebnis).</summary>
    private static bool Next(ref Utf8JsonReader r, JsonTokenType end, JsonTokenType item = JsonTokenType.PropertyName)
    {
        if (!r.Read()) throw new JsonException("Unerwartetes Ende.");
        if (r.TokenType == end) return false;
        return r.TokenType == item ? true : throw new JsonException($"{item} erwartet, {r.TokenType} gefunden.");
    }

    /// <summary>Hex → UTF-8 → Zeichen, alles in fixierten Puffern, die danach überschrieben werden; kein Zwischen-String.</summary>
    private static SecureString ReadSecret(ref Utf8JsonReader r)
    {
        if (r.TokenType != JsonTokenType.String || r.ValueIsEscaped || r.HasValueSequence || r.ValueSpan.Length % 2 != 0)
            throw new JsonException("Geheimnis ist kein Hex.");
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
        if (!r.Read() || r.TokenType != type) throw new JsonException($"{type} erwartet.");
    }

    /// <summary>Klartext eines SecureString in einem fixierten Puffer; der Aufrufer überschreibt ihn mit <see cref="Clear"/>.</summary>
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

    /// <summary>Puffer für den Klartext: Beim Vergrößern und am Ende wird überschrieben, damit keine Kopie im Speicher bleibt.</summary>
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
