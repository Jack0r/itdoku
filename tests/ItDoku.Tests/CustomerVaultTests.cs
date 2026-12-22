using System.Net;
using System.Security;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using ItDoku.Core;
using ItDoku.Core.Model;

namespace ItDoku.Tests;

/// <summary>
/// Vault per customer (customer-vault.json): real encryption with real files. Never plain text in the file, a wrong
/// password and every change are noticed, nothing is overwritten that was not explicitly wanted. Every check has a
/// counter-check (unchanged it works). Test data anonymized (ZZZ QA, 192.0.2.x).
/// </summary>
public sealed class CustomerVaultTests : IDisposable
{
    private const string Customer = "ZZZ QA Customer";
    private const string Password = "ZZZ-QA-master-password-1";
    private const string Secret = "ZZZ-SECRET-pässword-ä€"; // non-ASCII on purpose
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "itdoku-vault-" + Guid.NewGuid().ToString("N"));

    public CustomerVaultTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        if (Directory.Exists(_dir)) Directory.Delete(_dir, recursive: true);
    }

    private string Output => Path.Combine(_dir, "Output");
    private string VaultPath => CustomerVaults.PathIn(RunStore.CustomerDirectory(Output, Customer));

    private static SecureString S(string text) => CredentialProfile.ToSecure(text);
    private static string Plain(SecureString? s) => s is null ? "" : new NetworkCredential("", s).Password;

    private static VaultEntry Windows(string name = "Domain-Admin", string secret = Secret) =>
        new(new SavedCredential(name, CredentialKind.UserPassword, @"ZZZQA\admin", CredentialPurpose.Windows, SnmpAuthProtocol.None, SnmpPrivProtocol.None, null, null), S(secret));

    private VaultSession CreateWith(params VaultEntry[] entries)
    {
        var session = CustomerVaults.Create(Output, Customer, S(Password));
        CustomerVaults.Save(session, entries, []);
        return session;
    }

    private List<VaultEntry> OpenEntries(string password = Password, string customer = Customer)
    {
        var (session, entries) = CustomerVaults.Open(Output, customer, S(password));
        session.Dispose();
        return entries;
    }

    [Fact]
    public void Round_trip_keeps_every_field_and_secret()
    {
        var snmp = new VaultEntry(new SavedCredential("SNMPv3", CredentialKind.SnmpV3, "zzzqa-snmp", CredentialPurpose.All, SnmpAuthProtocol.Sha256, SnmpPrivProtocol.Aes128, null, null),
            S("ZZZ-auth-passphrase"), S("ZZZ-priv-passphrase"));
        var ssh = new VaultEntry(new SavedCredential("Switch", CredentialKind.SshKey, "zzzqa", CredentialPurpose.Network, SnmpAuthProtocol.None, SnmpPrivProtocol.None,
            @"E:\Keys\zzzqa_ed25519", ["192.0.2.1", "192.0.2.2"]), S(""), enable: S("ZZZ-enable"));
        using (CreateWith(Windows(), snmp, ssh)) { }

        var entries = OpenEntries();
        Assert.Equal(["Domain-Admin", "SNMPv3", "Switch"], entries.Select(e => e.Credential.Name));
        Assert.Equal(Secret, Plain(entries[0].Secret));
        Assert.Equal(@"ZZZQA\admin", entries[0].Credential.UserName);
        Assert.Equal(CredentialPurpose.Windows, entries[0].Credential.Purpose);
        Assert.Equal("ZZZ-priv-passphrase", Plain(entries[1].Privacy));
        Assert.Equal(SnmpAuthProtocol.Sha256, entries[1].Credential.SnmpAuth);
        Assert.Equal(SnmpPrivProtocol.Aes128, entries[1].Credential.SnmpPriv);
        Assert.Equal("", Plain(entries[2].Secret));
        Assert.Equal("ZZZ-enable", Plain(entries[2].Enable));
        Assert.Equal(@"E:\Keys\zzzqa_ed25519", entries[2].Credential.KeyFile);
        Assert.Equal(["192.0.2.1", "192.0.2.2"], entries[2].Credential.RestrictTo!);
        foreach (var e in entries) e.Dispose();
    }

    [Fact]
    public void File_contains_no_secret_in_any_encoding()
    {
        using (CreateWith(Windows())) { }
        var bytes = File.ReadAllBytes(VaultPath);
        var text = Encoding.UTF8.GetString(bytes);
        // Positive control of the search: the header is in plain text.
        Assert.Contains(Customer, text);
        foreach (var needle in new[] { Secret, "ZZZ-SECRET", @"ZZZQA\\admin", "Domain-Admin", Password })
        {
            Assert.DoesNotContain(needle, text);
            Assert.DoesNotContain(needle, Encoding.Unicode.GetString(bytes));
            Assert.DoesNotContain(Convert.ToBase64String(Encoding.UTF8.GetBytes(needle)), text);
        }
    }

    [Fact]
    public void Wrong_password_opens_nothing_and_changes_nothing()
    {
        using (CreateWith(Windows())) { }
        var before = File.ReadAllBytes(VaultPath);
        Assert.Throws<VaultUnlockException>(() => OpenEntries("ZZZ-wrong-password"));
        // A typo must never lead to "create new": creating over an existing vault is rejected.
        Assert.Throws<IOException>(() => CustomerVaults.Create(Output, Customer, S("ZZZ-wrong-password")));
        Assert.Equal(before, File.ReadAllBytes(VaultPath));
        Assert.Single(OpenEntries()); // Counter-check
    }

    public static TheoryData<string> Tamperings => ["data", "tag", "nonce", "salt", "customer-case", "iterations", "version", "kdf"];

    [Theory]
    [MemberData(nameof(Tamperings))]
    public void Any_change_to_the_file_is_detected(string what)
    {
        using (CreateWith(Windows())) { }
        var json = JsonNode.Parse(File.ReadAllText(VaultPath))!;
        switch (what)
        {
            case "customer-case":
                // Same customer for the comparison (case-insensitive), but a different header: GCM must notice it.
                json["customer"] = Customer.ToUpperInvariant();
                break;
            case "iterations":
                json["iterations"] = 1000;
                break;
            case "version":
                json["version"] = 2;
                break;
            case "kdf":
                json["kdf"] = "PBKDF2-SHA1";
                break;
            default:
                var bytes = Convert.FromBase64String((string)json[what]!);
                bytes[^1] ^= 1;
                json[what] = Convert.ToBase64String(bytes);
                break;
        }
        File.WriteAllText(VaultPath, json.ToJsonString());
        var tampered = File.ReadAllBytes(VaultPath);
        var ex = Assert.ThrowsAny<IOException>(() => OpenEntries());
        // The header (algorithm, format) is detected before decrypting, everything else only by GCM.
        if (what is "data" or "tag" or "nonce" or "salt" or "customer-case") Assert.IsType<VaultUnlockException>(ex);
        Assert.Equal(tampered, File.ReadAllBytes(VaultPath));
    }

    [Fact]
    public void Tampered_file_is_not_overwritten_by_an_open_session()
    {
        using var session = CreateWith(Windows("A"));
        var json = JsonNode.Parse(File.ReadAllText(VaultPath))!;
        var bytes = Convert.FromBase64String((string)json["data"]!);
        bytes[0] ^= 1;
        json["data"] = Convert.ToBase64String(bytes);
        File.WriteAllText(VaultPath, json.ToJsonString());
        var tampered = File.ReadAllBytes(VaultPath);
        // With an open session the password is correct: the message says "changed", not "wrong password".
        var ex = Assert.ThrowsAny<IOException>(() => CustomerVaults.Save(session, [Windows("B")], []));
        Assert.IsNotType<VaultUnlockException>(ex);
        Assert.Contains("has been modified", ex.Message);
        Assert.Equal(tampered, File.ReadAllBytes(VaultPath));
    }

    [Fact]
    public void Secrets_with_json_special_characters_round_trip()
    {
        const string special = "ZZZ \"Quoted\" \\path\\ <&> ä€😀 +/=";
        using (CreateWith(Windows("A", special))) { }
        var entry = Assert.Single(OpenEntries());
        Assert.Equal(special, Plain(entry.Secret));
        Assert.DoesNotContain("Quoted", File.ReadAllText(VaultPath));
    }

    [Fact]
    public void Second_writer_on_the_same_stick_is_refused_until_the_first_is_done()
    {
        using var session = CreateWith(Windows("A"));
        var before = File.ReadAllBytes(VaultPath);
        using (new FileStream(VaultPath + ".lock", FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None, 1, FileOptions.DeleteOnClose))
        {
            var ex = Assert.Throws<IOException>(() => CustomerVaults.Save(session, [Windows("B")], []));
            Assert.Contains("another ITDoku", ex.Message);
            Assert.Equal(before, File.ReadAllBytes(VaultPath));
        }
        CustomerVaults.Save(session, [Windows("B")], []); // Counter-check: afterwards it works
        Assert.Equal(2, OpenEntries().Count);
        Assert.False(File.Exists(VaultPath + ".lock"));
    }

    [Fact]
    public void Lock_file_as_a_junction_is_refused()
    {
        using var session = CreateWith(Windows("A"));
        var target = Path.Combine(_dir, "elsewhere");
        Directory.CreateDirectory(target);
        TestJunction.Create(VaultPath + ".lock", target);
        Assert.Throws<IOException>(() => CustomerVaults.Save(session, [Windows("B")], []));
        Assert.Empty(Directory.GetFileSystemEntries(target));
        Directory.Delete(VaultPath + ".lock");
        CustomerVaults.Save(session, [Windows("B")], []); // Counter-check
    }

    [Fact]
    public void Oversized_file_is_not_read()
    {
        using (CreateWith(Windows("A"))) { }
        var json = File.ReadAllText(VaultPath).TrimEnd();
        // JSON allows whitespace: just below the limit is read (counter-check), just above is not.
        var pad = 1024 * 1024 - Encoding.UTF8.GetByteCount(json) - 1;
        File.WriteAllText(VaultPath, json[..^1] + new string(' ', pad) + "}");
        Assert.Single(OpenEntries());
        File.WriteAllText(VaultPath, json[..^1] + new string(' ', pad + 2) + "}");
        var ex = Assert.Throws<IOException>(() => OpenEntries());
        Assert.Contains("too large", ex.Message);
    }

    [Fact]
    public void Delete_refuses_the_vault_of_another_customer_but_removes_a_broken_one()
    {
        CustomerVaults.Create(Output, "ZZZ QA/Customer", S(Password)).Dispose();
        var path = CustomerVaults.PathIn(RunStore.CustomerDirectory(Output, "ZZZ QA/Customer"));
        Assert.ThrowsAny<IOException>(() => CustomerVaults.Delete(Output, "ZZZ QA:Customer"));
        Assert.True(File.Exists(path));
        File.WriteAllText(path + ".0123.tmp", "old");
        File.WriteAllText(path, "broken");
        CustomerVaults.Delete(Output, "ZZZ QA:Customer"); // corrupted: deletable, including temporary files
        Assert.False(File.Exists(path));
        Assert.False(File.Exists(path + ".0123.tmp"));
    }

    [Fact]
    public void Ssh_key_file_behind_a_junction_is_not_checked()
    {
        var real = Path.Combine(_dir, "keys");
        Directory.CreateDirectory(real);
        File.WriteAllText(Path.Combine(real, "zzzqa_ed25519"), "not a real key");
        var link = Path.Combine(_dir, "linked");
        TestJunction.Create(link, real);
        CredentialProfile Profile(string file) => new()
        {
            Name = "ZZZ QA SSH", Kind = CredentialKind.SshKey, UserName = "zzzqa", Purpose = CredentialPurpose.Linux, KeyFile = file,
        };
        Assert.Contains("behind a link", ItDoku.Collectors.Engine.CollectorCatalog.ProfileProblem(Profile(Path.Combine(link, "zzzqa_ed25519"))));
        Assert.Null(ItDoku.Collectors.Engine.CollectorCatalog.ProfileProblem(Profile(Path.Combine(real, "zzzqa_ed25519")))); // Counter-check
        Directory.Delete(link);
    }

    [Fact]
    public void Unchanged_file_rewritten_by_the_parser_still_opens()
    {
        // Counter-check to the changes: only rewritten (same values), not changed, it still opens.
        using (CreateWith(Windows())) { }
        File.WriteAllText(VaultPath, JsonNode.Parse(File.ReadAllText(VaultPath))!.ToJsonString());
        Assert.Single(OpenEntries());
    }

    [Fact]
    public void Save_merges_and_keeps_entries_not_in_the_list()
    {
        using var session = CreateWith(Windows("A"), Windows("B"), Windows("C"));
        CustomerVaults.Save(session, [Windows("b", "ZZZ-new")], ["A"]);
        var entries = OpenEntries();
        Assert.Equal(["C", "b"], entries.Select(e => e.Credential.Name));
        Assert.Equal("ZZZ-new", Plain(entries[1].Secret));
    }

    [Fact]
    public void Changed_password_elsewhere_blocks_saving_with_the_old_key()
    {
        using var first = CreateWith(Windows("A"));
        var (second, entries) = CustomerVaults.Open(Output, Customer, S(Password));
        foreach (var e in entries) e.Dispose();
        using var changed = CustomerVaults.ChangePassword(second, S("ZZZ-QA-new-master-password"));
        second.Dispose();
        var before = File.ReadAllBytes(VaultPath);
        Assert.Throws<IOException>(() => CustomerVaults.Save(first, [Windows("B")], []));
        Assert.Equal(before, File.ReadAllBytes(VaultPath));
        Assert.Throws<VaultUnlockException>(() => OpenEntries());
        Assert.Equal(["A"], OpenEntries("ZZZ-QA-new-master-password").Select(e => e.Credential.Name)); // content carried over
        CustomerVaults.Save(changed, [Windows("B")], []); // Counter-check: with the new key it works
    }

    [Fact]
    public void Deleted_vault_is_not_brought_back_by_an_open_session()
    {
        using var session = CreateWith(Windows("A"));
        CustomerVaults.Delete(Output, Customer);
        Assert.False(CustomerVaults.Exists(Output, Customer));
        Assert.Throws<IOException>(() => CustomerVaults.Save(session, [Windows("B")], []));
        Assert.False(File.Exists(VaultPath));
    }

    [Fact]
    public void Closed_session_cannot_save()
    {
        var session = CreateWith(Windows("A"));
        session.Dispose();
        Assert.True(session.IsClosed);
        Assert.Throws<ObjectDisposedException>(() => CustomerVaults.Save(session, [Windows("B")], []));
    }

    [Fact]
    public void Vault_of_another_customer_with_the_same_folder_is_not_used()
    {
        // "/" and ":" yield the same folder name.
        var session = CustomerVaults.Create(Output, "ZZZ QA/Customer", S(Password));
        session.Dispose();
        Assert.Equal(RunStore.CustomerDirectory(Output, "ZZZ QA/Customer"), RunStore.CustomerDirectory(Output, "ZZZ QA:Customer"));
        var ex = Assert.ThrowsAny<IOException>(() => CustomerVaults.Open(Output, "ZZZ QA:Customer", S(Password)));
        Assert.IsNotType<VaultUnlockException>(ex);
        var (own, entries) = CustomerVaults.Open(Output, "ZZZ QA/Customer", S(Password)); // Counter-check
        own.Dispose();
        Assert.Empty(entries);
    }

    [Fact]
    public void Customer_folder_as_a_junction_is_not_used()
    {
        var target = Path.Combine(_dir, "elsewhere");
        Directory.CreateDirectory(target);
        Directory.CreateDirectory(Output);
        TestJunction.Create(RunStore.CustomerDirectory(Output, Customer), target);
        Assert.Throws<IOException>(() => CustomerVaults.Create(Output, Customer, S(Password)));
        Assert.Throws<IOException>(() => CustomerVaults.Exists(Output, Customer));
        Assert.Empty(Directory.GetFiles(target));
        Directory.Delete(RunStore.CustomerDirectory(Output, Customer));
        CustomerVaults.Create(Output, Customer, S(Password)).Dispose(); // Counter-check: real folder
    }

    [Fact]
    public void Master_password_rules()
    {
        Assert.NotNull(CustomerVaults.PasswordProblem(S("ZZZ-short"), S("ZZZ-short")));
        Assert.NotNull(CustomerVaults.PasswordProblem(S(Password), S(Password + "x")));
        Assert.Null(CustomerVaults.PasswordProblem(S(Password), S(Password)));
        Assert.Throws<ArgumentException>(() => CustomerVaults.Create(Output, Customer, S("ZZZ-short")));
        Assert.False(File.Exists(VaultPath));
    }

    [Fact]
    public void Atomic_write_leaves_no_temp_file_and_can_refuse_to_overwrite()
    {
        var path = Path.Combine(_dir, "file.json");
        AtomicFile.Write(path, "one"u8);
        AtomicFile.Write(path, "two"u8);
        Assert.Equal("two", File.ReadAllText(path));
        // Creating a vault: never replace, even if another program has only just created it.
        Assert.ThrowsAny<IOException>(() => AtomicFile.Write(path, "three"u8, overwrite: false));
        Assert.Equal("two", File.ReadAllText(path));
        Assert.Equal([path], Directory.GetFiles(_dir));
        AtomicFile.Write(Path.Combine(_dir, "new.json"), "four"u8, overwrite: false); // Counter-check: a new file works
    }

    [Fact]
    public void Kdf_parameters_are_fixed()
    {
        // Deliberately not a setting; a reduction must stand out in review.
        Assert.Equal(600_000, CustomerVaults.Iterations);
        Assert.Equal(12, CustomerVaults.MinPasswordLength);
    }

    /// <summary>
    /// Decrypts the content with its own independent implementation of the format, changes it and re-encrypts it correctly –
    /// the way a future ITDoku version could write it. Also checks that the format is as described in the data sheet.
    /// </summary>
    private void RewriteContent(Func<string, string> change)
    {
        var json = JsonNode.Parse(File.ReadAllText(VaultPath))!;
        var salt = (string)json["salt"]!;
        var key = Rfc2898DeriveBytes.Pbkdf2(Password, Convert.FromBase64String(salt), CustomerVaults.Iterations, HashAlgorithmName.SHA256, 32);
        var aad = JsonSerializer.SerializeToUtf8Bytes(new object[] { (string)json["format"]!, (int)json["version"]!, (string)json["customer"]!, (string)json["kdf"]!, (int)json["iterations"]!, salt });
        var cipher = Convert.FromBase64String((string)json["data"]!);
        var plain = new byte[cipher.Length];
        using var aes = new AesGcm(key, 16);
        aes.Decrypt(Convert.FromBase64String((string)json["nonce"]!), cipher, Convert.FromBase64String((string)json["tag"]!), plain, aad);
        var changed = Encoding.UTF8.GetBytes(change(Encoding.UTF8.GetString(plain)));
        var nonce = RandomNumberGenerator.GetBytes(12);
        var tag = new byte[16];
        var newCipher = new byte[changed.Length];
        aes.Encrypt(nonce, changed, newCipher, tag, aad);
        json["nonce"] = Convert.ToBase64String(nonce);
        json["tag"] = Convert.ToBase64String(tag);
        json["data"] = Convert.ToBase64String(newCipher);
        File.WriteAllText(VaultPath, json.ToJsonString());
    }

    [Theory]
    [InlineData("\"purpose\":\"Windows\"", "\"purpose\":\"Future\"")]
    [InlineData("\"kind\":\"UserPassword\"", "\"kind\":\"Future\"")]
    [InlineData("\"snmpAuth\":\"None\"", "\"snmpAuth\":\"7\"")]
    [InlineData("\"purpose\":\"Windows\",", "")]
    [InlineData("\"name\":\"B\",", "")]
    [InlineData("\"restrictTo\":[\"192.0.2.1\"]", "\"restrictTo\":[\"192.0.2.1\",7]")]
    [InlineData("\"entries\":[", "\"entries\":[7,")]
    public void Entry_this_version_does_not_understand_blocks_opening_and_saving(string from, string to)
    {
        var bound = new VaultEntry(new SavedCredential("B", CredentialKind.UserPassword, @"ZZZQA", CredentialPurpose.Windows, SnmpAuthProtocol.None, SnmpPrivProtocol.None, null, ["192.0.2.1"]), S("ZZZ-B"));
        using var session = CreateWith(Windows("A"), bound);
        RewriteContent(text => text); // Counter-check: correctly re-encrypted, unchanged, opens
        Assert.Equal(2, OpenEntries().Count);

        RewriteContent(text =>
        {
            var at = text.IndexOf("\"name\":\"B\"", StringComparison.Ordinal);
            var i = text.IndexOf(from, at, StringComparison.Ordinal);
            if (i < 0) i = text.IndexOf(from, StringComparison.Ordinal); // is before entry B
            Assert.True(i >= 0, $"{from} not in the content");
            return text[..i] + to + text[(i + from.Length)..];
        });
        var changed = File.ReadAllBytes(VaultPath);
        // Skip or replace nothing (an unknown purpose would otherwise become "All") and lose nothing silently on saving.
        Assert.ThrowsAny<IOException>(() => OpenEntries());
        Assert.ThrowsAny<IOException>(() => CustomerVaults.Save(session, [Windows("C")], []));
        Assert.Equal(changed, File.ReadAllBytes(VaultPath));
    }

    [Fact]
    public void Two_open_sessions_with_the_same_password_keep_each_others_entries()
    {
        using var first = CreateWith(Windows("A"));
        var (second, _) = CustomerVaults.Open(Output, Customer, S(Password));
        using (second)
        {
            CustomerVaults.Save(first, [Windows("X")], []);
            CustomerVaults.Save(second, [Windows("Y")], ["A"]);
        }
        // The second ITDoku never saw X and still did not lose it; A removed it explicitly.
        Assert.Equal(["X", "Y"], OpenEntries().Select(e => e.Credential.Name));
    }
}
