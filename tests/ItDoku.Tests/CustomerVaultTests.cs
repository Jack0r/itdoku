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
/// Tresor je Kunde (kunde-tresor.json): echte Verschlüsselung mit echten Dateien. Nie Klartext in der Datei, falsches
/// Kennwort und jede Veränderung fallen auf, nichts wird überschrieben, was nicht ausdrücklich gewollt ist. Jede Prüfung hat
/// eine Gegenprobe (unverändert geht es). Testdaten anonymisiert (ZZZ QA, 192.0.2.x).
/// </summary>
public sealed class CustomerVaultTests : IDisposable
{
    private const string Customer = "ZZZ QA Kunde";
    private const string Password = "ZZZ-QA-Hauptkennwort-1";
    private const string Secret = "ZZZ-GEHEIM-Kennwort-ä€";
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "itdoku-vault-" + Guid.NewGuid().ToString("N"));

    public CustomerVaultTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        if (Directory.Exists(_dir)) Directory.Delete(_dir, recursive: true);
    }

    private string Output => Path.Combine(_dir, "Ausgabe");
    private string VaultPath => CustomerVaults.PathIn(RunStore.CustomerDirectory(Output, Customer));

    private static SecureString S(string text) => CredentialProfile.ToSecure(text);
    private static string Plain(SecureString? s) => s is null ? "" : new NetworkCredential("", s).Password;

    private static VaultEntry Windows(string name = "Domänen-Admin", string secret = Secret) =>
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
            @"E:\Schluessel\zzzqa_ed25519", ["192.0.2.1", "192.0.2.2"]), S(""), enable: S("ZZZ-enable"));
        using (CreateWith(Windows(), snmp, ssh)) { }

        var entries = OpenEntries();
        Assert.Equal(["Domänen-Admin", "SNMPv3", "Switch"], entries.Select(e => e.Credential.Name));
        Assert.Equal(Secret, Plain(entries[0].Secret));
        Assert.Equal(@"ZZZQA\admin", entries[0].Credential.UserName);
        Assert.Equal(CredentialPurpose.Windows, entries[0].Credential.Purpose);
        Assert.Equal("ZZZ-priv-passphrase", Plain(entries[1].Privacy));
        Assert.Equal(SnmpAuthProtocol.Sha256, entries[1].Credential.SnmpAuth);
        Assert.Equal(SnmpPrivProtocol.Aes128, entries[1].Credential.SnmpPriv);
        Assert.Equal("", Plain(entries[2].Secret));
        Assert.Equal("ZZZ-enable", Plain(entries[2].Enable));
        Assert.Equal(@"E:\Schluessel\zzzqa_ed25519", entries[2].Credential.KeyFile);
        Assert.Equal(["192.0.2.1", "192.0.2.2"], entries[2].Credential.RestrictTo!);
        foreach (var e in entries) e.Dispose();
    }

    [Fact]
    public void File_contains_no_secret_in_any_encoding()
    {
        using (CreateWith(Windows())) { }
        var bytes = File.ReadAllBytes(VaultPath);
        var text = Encoding.UTF8.GetString(bytes);
        // Positivkontrolle der Suche: Der Kopf steht im Klartext.
        Assert.Contains(Customer, text);
        foreach (var needle in new[] { Secret, "ZZZ-GEHEIM", @"ZZZQA\\admin", "Domänen-Admin", Password })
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
        Assert.Throws<VaultUnlockException>(() => OpenEntries("ZZZ-falsches-Kennwort"));
        // Ein Tippfehler darf nie zu „neu anlegen“ führen: Anlegen über einen vorhandenen Tresor wird abgelehnt.
        Assert.Throws<IOException>(() => CustomerVaults.Create(Output, Customer, S("ZZZ-falsches-Kennwort")));
        Assert.Equal(before, File.ReadAllBytes(VaultPath));
        Assert.Single(OpenEntries()); // Gegenprobe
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
                // Gleicher Kunde für den Vergleich (Groß-/Kleinschreibung egal), aber andere Kopfzeile: GCM muss es merken.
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
        // Kopf (Verfahren, Aufbau) fällt vor dem Entschlüsseln auf, alles übrige erst an GCM.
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
        // Bei offener Sitzung stimmt das Kennwort: Die Meldung sagt „verändert“, nicht „Kennwort falsch“.
        var ex = Assert.ThrowsAny<IOException>(() => CustomerVaults.Save(session, [Windows("B")], []));
        Assert.IsNotType<VaultUnlockException>(ex);
        Assert.Contains("verändert", ex.Message);
        Assert.Equal(tampered, File.ReadAllBytes(VaultPath));
    }

    [Fact]
    public void Secrets_with_json_special_characters_round_trip()
    {
        const string special = "ZZZ \"Zitat\" \\Pfad\\ <&> ä€😀 +/=";
        using (CreateWith(Windows("A", special))) { }
        var entry = Assert.Single(OpenEntries());
        Assert.Equal(special, Plain(entry.Secret));
        Assert.DoesNotContain("Zitat", File.ReadAllText(VaultPath));
    }

    [Fact]
    public void Second_writer_on_the_same_stick_is_refused_until_the_first_is_done()
    {
        using var session = CreateWith(Windows("A"));
        var before = File.ReadAllBytes(VaultPath);
        using (new FileStream(VaultPath + ".sperre", FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None, 1, FileOptions.DeleteOnClose))
        {
            var ex = Assert.Throws<IOException>(() => CustomerVaults.Save(session, [Windows("B")], []));
            Assert.Contains("anderen ITDoku", ex.Message);
            Assert.Equal(before, File.ReadAllBytes(VaultPath));
        }
        CustomerVaults.Save(session, [Windows("B")], []); // Gegenprobe: danach geht es
        Assert.Equal(2, OpenEntries().Count);
        Assert.False(File.Exists(VaultPath + ".sperre"));
    }

    [Fact]
    public void Lock_file_as_a_junction_is_refused()
    {
        using var session = CreateWith(Windows("A"));
        var target = Path.Combine(_dir, "anderswo");
        Directory.CreateDirectory(target);
        TestJunction.Create(VaultPath + ".sperre", target);
        Assert.Throws<IOException>(() => CustomerVaults.Save(session, [Windows("B")], []));
        Assert.Empty(Directory.GetFileSystemEntries(target));
        Directory.Delete(VaultPath + ".sperre");
        CustomerVaults.Save(session, [Windows("B")], []); // Gegenprobe
    }

    [Fact]
    public void Oversized_file_is_not_read()
    {
        using (CreateWith(Windows("A"))) { }
        var json = File.ReadAllText(VaultPath).TrimEnd();
        // JSON erlaubt Leerraum: knapp unter der Grenze wird gelesen (Gegenprobe), knapp darüber nicht.
        var pad = 1024 * 1024 - Encoding.UTF8.GetByteCount(json) - 1;
        File.WriteAllText(VaultPath, json[..^1] + new string(' ', pad) + "}");
        Assert.Single(OpenEntries());
        File.WriteAllText(VaultPath, json[..^1] + new string(' ', pad + 2) + "}");
        var ex = Assert.Throws<IOException>(() => OpenEntries());
        Assert.Contains("zu groß", ex.Message);
    }

    [Fact]
    public void Delete_refuses_the_vault_of_another_customer_but_removes_a_broken_one()
    {
        CustomerVaults.Create(Output, "ZZZ QA/Kunde", S(Password)).Dispose();
        var path = CustomerVaults.PathIn(RunStore.CustomerDirectory(Output, "ZZZ QA/Kunde"));
        Assert.ThrowsAny<IOException>(() => CustomerVaults.Delete(Output, "ZZZ QA:Kunde"));
        Assert.True(File.Exists(path));
        File.WriteAllText(path + ".0123.tmp", "alt");
        File.WriteAllText(path, "kaputt");
        CustomerVaults.Delete(Output, "ZZZ QA:Kunde"); // beschädigt: löschbar, samt Zwischendateien
        Assert.False(File.Exists(path));
        Assert.False(File.Exists(path + ".0123.tmp"));
    }

    [Fact]
    public void Ssh_key_file_behind_a_junction_is_not_checked()
    {
        var real = Path.Combine(_dir, "schluessel");
        Directory.CreateDirectory(real);
        File.WriteAllText(Path.Combine(real, "zzzqa_ed25519"), "kein echter Schlüssel");
        var link = Path.Combine(_dir, "verknuepft");
        TestJunction.Create(link, real);
        CredentialProfile Profile(string file) => new()
        {
            Name = "ZZZ QA SSH", Kind = CredentialKind.SshKey, UserName = "zzzqa", Purpose = CredentialPurpose.Linux, KeyFile = file,
        };
        Assert.Contains("Verknüpfung", ItDoku.Collectors.Engine.CollectorCatalog.ProfileProblem(Profile(Path.Combine(link, "zzzqa_ed25519"))));
        Assert.Null(ItDoku.Collectors.Engine.CollectorCatalog.ProfileProblem(Profile(Path.Combine(real, "zzzqa_ed25519")))); // Gegenprobe
        Directory.Delete(link);
    }

    [Fact]
    public void Unchanged_file_rewritten_by_the_parser_still_opens()
    {
        // Gegenprobe zu den Veränderungen: Nur neu geschrieben (gleiche Werte), nicht verändert, öffnet es weiter.
        using (CreateWith(Windows())) { }
        File.WriteAllText(VaultPath, JsonNode.Parse(File.ReadAllText(VaultPath))!.ToJsonString());
        Assert.Single(OpenEntries());
    }

    [Fact]
    public void Save_merges_and_keeps_entries_not_in_the_list()
    {
        using var session = CreateWith(Windows("A"), Windows("B"), Windows("C"));
        CustomerVaults.Save(session, [Windows("b", "ZZZ-neu")], ["A"]);
        var entries = OpenEntries();
        Assert.Equal(["C", "b"], entries.Select(e => e.Credential.Name));
        Assert.Equal("ZZZ-neu", Plain(entries[1].Secret));
    }

    [Fact]
    public void Changed_password_elsewhere_blocks_saving_with_the_old_key()
    {
        using var first = CreateWith(Windows("A"));
        var (second, entries) = CustomerVaults.Open(Output, Customer, S(Password));
        foreach (var e in entries) e.Dispose();
        using var changed = CustomerVaults.ChangePassword(second, S("ZZZ-QA-neues-Hauptkennwort"));
        second.Dispose();
        var before = File.ReadAllBytes(VaultPath);
        Assert.Throws<IOException>(() => CustomerVaults.Save(first, [Windows("B")], []));
        Assert.Equal(before, File.ReadAllBytes(VaultPath));
        Assert.Throws<VaultUnlockException>(() => OpenEntries());
        Assert.Equal(["A"], OpenEntries("ZZZ-QA-neues-Hauptkennwort").Select(e => e.Credential.Name)); // Inhalt mitgenommen
        CustomerVaults.Save(changed, [Windows("B")], []); // Gegenprobe: mit dem neuen Schlüssel geht es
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
        // „/“ und „:“ ergeben denselben Ordnernamen.
        var session = CustomerVaults.Create(Output, "ZZZ QA/Kunde", S(Password));
        session.Dispose();
        Assert.Equal(RunStore.CustomerDirectory(Output, "ZZZ QA/Kunde"), RunStore.CustomerDirectory(Output, "ZZZ QA:Kunde"));
        var ex = Assert.ThrowsAny<IOException>(() => CustomerVaults.Open(Output, "ZZZ QA:Kunde", S(Password)));
        Assert.IsNotType<VaultUnlockException>(ex);
        var (own, entries) = CustomerVaults.Open(Output, "ZZZ QA/Kunde", S(Password)); // Gegenprobe
        own.Dispose();
        Assert.Empty(entries);
    }

    [Fact]
    public void Customer_folder_as_a_junction_is_not_used()
    {
        var target = Path.Combine(_dir, "anderswo");
        Directory.CreateDirectory(target);
        Directory.CreateDirectory(Output);
        TestJunction.Create(RunStore.CustomerDirectory(Output, Customer), target);
        Assert.Throws<IOException>(() => CustomerVaults.Create(Output, Customer, S(Password)));
        Assert.Throws<IOException>(() => CustomerVaults.Exists(Output, Customer));
        Assert.Empty(Directory.GetFiles(target));
        Directory.Delete(RunStore.CustomerDirectory(Output, Customer));
        CustomerVaults.Create(Output, Customer, S(Password)).Dispose(); // Gegenprobe: echter Ordner
    }

    [Fact]
    public void Master_password_rules()
    {
        Assert.NotNull(CustomerVaults.PasswordProblem(S("ZZZ-kurz"), S("ZZZ-kurz")));
        Assert.NotNull(CustomerVaults.PasswordProblem(S(Password), S(Password + "x")));
        Assert.Null(CustomerVaults.PasswordProblem(S(Password), S(Password)));
        Assert.Throws<ArgumentException>(() => CustomerVaults.Create(Output, Customer, S("ZZZ-kurz")));
        Assert.False(File.Exists(VaultPath));
    }

    [Fact]
    public void Atomic_write_leaves_no_temp_file_and_can_refuse_to_overwrite()
    {
        var path = Path.Combine(_dir, "datei.json");
        AtomicFile.Write(path, "eins"u8);
        AtomicFile.Write(path, "zwei"u8);
        Assert.Equal("zwei", File.ReadAllText(path));
        // Anlegen eines Tresors: nie ersetzen, auch wenn ihn ein anderes Programm eben erst angelegt hat.
        Assert.ThrowsAny<IOException>(() => AtomicFile.Write(path, "drei"u8, overwrite: false));
        Assert.Equal("zwei", File.ReadAllText(path));
        Assert.Equal([path], Directory.GetFiles(_dir));
        AtomicFile.Write(Path.Combine(_dir, "neu.json"), "vier"u8, overwrite: false); // Gegenprobe: neue Datei geht
    }

    [Fact]
    public void Kdf_parameters_are_fixed()
    {
        // Bewusst keine Einstellung; eine Absenkung muss im Review auffallen.
        Assert.Equal(600_000, CustomerVaults.Iterations);
        Assert.Equal(12, CustomerVaults.MinPasswordLength);
    }

    /// <summary>
    /// Entschlüsselt den Inhalt mit eigener, unabhängiger Umsetzung des Formats, ändert ihn und verschlüsselt ihn korrekt neu –
    /// so wie eine künftige ITDoku-Version schreiben könnte. Prüft nebenbei, dass das Format wie im Datenblatt beschrieben ist.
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
    [InlineData("\"purpose\":\"Windows\"", "\"purpose\":\"Zukunft\"")]
    [InlineData("\"kind\":\"UserPassword\"", "\"kind\":\"Zukunft\"")]
    [InlineData("\"snmpAuth\":\"None\"", "\"snmpAuth\":\"7\"")]
    [InlineData("\"purpose\":\"Windows\",", "")]
    [InlineData("\"name\":\"B\",", "")]
    [InlineData("\"restrictTo\":[\"192.0.2.1\"]", "\"restrictTo\":[\"192.0.2.1\",7]")]
    [InlineData("\"entries\":[", "\"entries\":[7,")]
    public void Entry_this_version_does_not_understand_blocks_opening_and_saving(string from, string to)
    {
        var bound = new VaultEntry(new SavedCredential("B", CredentialKind.UserPassword, @"ZZZQA", CredentialPurpose.Windows, SnmpAuthProtocol.None, SnmpPrivProtocol.None, null, ["192.0.2.1"]), S("ZZZ-B"));
        using var session = CreateWith(Windows("A"), bound);
        RewriteContent(text => text); // Gegenprobe: korrekt neu verschlüsselt, unverändert, öffnet
        Assert.Equal(2, OpenEntries().Count);

        RewriteContent(text =>
        {
            var at = text.IndexOf("\"name\":\"B\"", StringComparison.Ordinal);
            var i = text.IndexOf(from, at, StringComparison.Ordinal);
            if (i < 0) i = text.IndexOf(from, StringComparison.Ordinal); // steht vor dem Eintrag B
            Assert.True(i >= 0, $"{from} nicht im Inhalt");
            return text[..i] + to + text[(i + from.Length)..];
        });
        var changed = File.ReadAllBytes(VaultPath);
        // Nichts übergehen oder ersetzen (ein unbekannter Zweck würde sonst „Alle“) und nichts beim Speichern still verlieren.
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
        // Zweites ITDoku hat X nie gesehen und trotzdem nicht verloren; A hat es ausdrücklich entfernt.
        Assert.Equal(["X", "Y"], OpenEntries().Select(e => e.Credential.Name));
    }
}
