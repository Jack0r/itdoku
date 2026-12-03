using System.Reflection;
using System.Security;
using System.Text.RegularExpressions;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Report.Compare;

namespace ItDoku.Tests;

/// <summary>
/// Kundenprofil (kunde.json) und Laufliste: nie Geheimnisse, nie eine unlesbare oder fremde Datei überschreiben, Läufe nur
/// mit passender run.json (Kunde und Lauf-ID) als gefunden werten. Testdaten anonymisiert (ZZZ QA, 192.0.2.x).
/// </summary>
public sealed class CustomerProfileTests : IDisposable
{
    private const string Customer = "ZZZ QA Kunde";
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "itdoku-profile-" + Guid.NewGuid().ToString("N"));

    public CustomerProfileTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        if (Directory.Exists(_dir)) Directory.Delete(_dir, recursive: true);
    }

    private string Output => Path.Combine(_dir, "Ausgabe");
    private string CustomerDir => RunStore.CustomerDirectory(Output, Customer);
    private string ProfilePath => CustomerProfiles.PathIn(CustomerDir);

    private static readonly DateTimeOffset Start1 = new(2026, 4, 6, 9, 0, 0, TimeSpan.FromHours(2));
    private static readonly DateTimeOffset Start2 = new(2026, 4, 13, 9, 0, 0, TimeSpan.FromHours(2));

    /// <summary>Laufordner mit run.json und (für den Vergleich) einer Rohdatei.</summary>
    private static string MakeRun(string dir, string customer, DateTimeOffset started, Guid? runId)
    {
        Directory.CreateDirectory(Path.Combine(dir, "raw", "srv"));
        File.WriteAllText(Path.Combine(dir, "run.json"), System.Text.Json.JsonSerializer.Serialize(new RunInfo(customer, started, runId), RunStore.Json));
        File.WriteAllText(Path.Combine(dir, "raw", "srv", "windows.json"), "{}");
        return dir;
    }

    // ---------- Speichern und Laden ----------

    [Fact]
    public void Profile_round_trips_and_appears_in_the_customer_list()
    {
        var before = CustomerProfiles.Update(Output, Customer, p =>
        {
            p.Ranges = ["192.0.2.0/24"];
            p.Exclusions = ["192.0.2.99"];
            p.Parallelism = 3;
            p.DevicePlatforms = [new NetworkDeviceEntry("192.0.2.5", "aruba-cx")];
            p.Saved = Start1;
        });
        Assert.Null(before); // neu angelegt

        var loaded = CustomerProfiles.Load(Output, Customer.ToUpperInvariant())!; // Kundenname ohne Rücksicht auf Groß/klein
        Assert.Equal(Customer, loaded.Customer);
        Assert.Equal(["192.0.2.0/24"], loaded.Ranges);
        Assert.Equal(["192.0.2.99"], loaded.Exclusions);
        Assert.Equal(3, loaded.Parallelism);
        Assert.Equal("aruba-cx", loaded.DevicePlatforms.Single().Platform);
        Assert.Equal(CustomerProfile.CurrentVersion, loaded.Version);
        Assert.Empty(Directory.GetFiles(CustomerDir, "*.tmp")); // Zwischendatei ist weg

        // Gegenprobe Kundenliste: Ordner ohne Profil und mit kaputtem Profil erscheinen nicht, das gültige schon.
        Directory.CreateDirectory(Path.Combine(Output, "ZZZ QA ohne Profil"));
        Directory.CreateDirectory(Path.Combine(Output, "ZZZ QA kaputt"));
        File.WriteAllText(Path.Combine(Output, "ZZZ QA kaputt", CustomerProfile.FileName), "{ kaputt");
        Assert.Equal([Customer], CustomerProfiles.Customers(Output));
        Assert.Empty(CustomerProfiles.Customers(Path.Combine(_dir, "gibt-es-nicht")));
    }

    [Fact]
    public void Update_returns_the_previous_state_as_its_own_copy()
    {
        CustomerProfiles.Update(Output, Customer, p => p.Ranges = ["192.0.2.0/24"]);
        var before = CustomerProfiles.Update(Output, Customer, p => p.Ranges = ["198.51.100.0/24"])!;
        Assert.Equal(["192.0.2.0/24"], before.Ranges);
        Assert.Equal(["198.51.100.0/24"], CustomerProfiles.Load(Output, Customer)!.Ranges);
    }

    [Fact]
    public void Missing_profile_loads_as_null()
    {
        Assert.Null(CustomerProfiles.Load(Output, Customer));
    }

    [Fact]
    public void Unreadable_profile_is_never_overwritten()
    {
        Directory.CreateDirectory(CustomerDir);
        const string broken = "{ \"Customer\": \"ZZZ QA Kunde\", \"Runs\": [ kaputt";
        File.WriteAllText(ProfilePath, broken);

        Assert.Throws<IOException>(() => CustomerProfiles.Load(Output, Customer));
        Assert.Throws<IOException>(() => CustomerProfiles.Update(Output, Customer, p => p.Ranges = ["192.0.2.0/24"]));
        Assert.Equal(broken, File.ReadAllText(ProfilePath));

        // Gegenprobe: Eine lesbare Datei wird aktualisiert.
        File.WriteAllText(ProfilePath, "{ \"Customer\": \"ZZZ QA Kunde\" }");
        CustomerProfiles.Update(Output, Customer, p => p.Ranges = ["192.0.2.0/24"]);
        Assert.Equal(["192.0.2.0/24"], CustomerProfiles.Load(Output, Customer)!.Ranges);
    }

    [Fact]
    public void Profile_of_another_customer_in_the_same_folder_is_refused()
    {
        // Zwei Kundennamen können denselben Ordnernamen ergeben (Sonderzeichen werden ersetzt).
        const string a = "ZZZ QA/Kunde", b = "ZZZ QA:Kunde";
        Assert.Equal(RunStore.CustomerDirectory(Output, a), RunStore.CustomerDirectory(Output, b));
        CustomerProfiles.Update(Output, a, p => p.Ranges = ["192.0.2.0/24"]);
        var path = CustomerProfiles.PathIn(RunStore.CustomerDirectory(Output, a));
        var written = File.ReadAllText(path);

        Assert.Throws<IOException>(() => CustomerProfiles.Load(Output, b));
        Assert.Throws<IOException>(() => CustomerProfiles.Update(Output, b, p => p.Ranges = ["198.51.100.0/24"]));
        Assert.Equal(written, File.ReadAllText(path));
        // Gegenprobe: Der eigentliche Kunde lädt und speichert.
        Assert.Equal(a, CustomerProfiles.Load(Output, a)!.Customer);
        CustomerProfiles.Update(Output, a, p => p.Ranges = ["198.51.100.0/24"]);
        Assert.Equal(["198.51.100.0/24"], CustomerProfiles.Load(Output, a)!.Ranges);
    }

    [Fact]
    public void Profile_of_a_newer_version_is_not_overwritten()
    {
        Directory.CreateDirectory(CustomerDir);
        const string newer = "{ \"Version\": 2, \"Customer\": \"ZZZ QA Kunde\", \"Tresor\": { \"Datei\": \"tresor.bin\" } }";
        File.WriteAllText(ProfilePath, newer);
        Assert.NotNull(CustomerProfiles.Load(Output, Customer)); // Anzeigen geht
        Assert.Throws<IOException>(() => CustomerProfiles.Update(Output, Customer, p => p.Ranges = ["192.0.2.0/24"]));
        Assert.Equal(newer, File.ReadAllText(ProfilePath));
        // Gegenprobe: Aufbau 1 wird aktualisiert.
        File.WriteAllText(ProfilePath, "{ \"Version\": 1, \"Customer\": \"ZZZ QA Kunde\" }");
        CustomerProfiles.Update(Output, Customer, p => p.Ranges = ["192.0.2.0/24"]);
        Assert.Equal(["192.0.2.0/24"], CustomerProfiles.Load(Output, Customer)!.Ranges);
        Assert.Empty(Directory.GetFiles(CustomerDir, "*.tmp")); // keine Zwischendatei bleibt liegen
    }

    [Fact]
    public void Hand_edited_profile_with_nulls_loads_with_empty_lists()
    {
        Directory.CreateDirectory(CustomerDir);
        File.WriteAllText(ProfilePath, "{ \"Customer\": \"ZZZ QA Kunde\", \"Ranges\": null, \"Runs\": [ null, { \"Path\": null } ], \"Ups\": null }");
        var p = CustomerProfiles.Load(Output, Customer)!;
        Assert.Empty(p.Ranges);
        Assert.Empty(p.Runs);
        Assert.NotNull(p.Ups);
    }

    // ---------- Keine Geheimnisse ----------

    [Fact]
    public void Profile_never_contains_secrets()
    {
        static SecureString S(string s) => CredentialProfile.ToSecure(s);
        var profiles = new[]
        {
            new CredentialProfile { Name = "Domäne", Kind = CredentialKind.UserPassword, UserName = @"ZZZQA\pruefer", Secret = S("ZZZ-GEHEIM-KENNWORT") },
            new CredentialProfile
            {
                Name = "Switches", Kind = CredentialKind.SnmpV3, UserName = "zzzqa-snmp", Purpose = CredentialPurpose.Network,
                Secret = S("ZZZ-GEHEIM-AUTH"), PrivacySecret = S("ZZZ-GEHEIM-PRIV"), SnmpAuth = SnmpAuthProtocol.Sha256, SnmpPriv = SnmpPrivProtocol.Aes128,
            },
            new CredentialProfile { Name = "Community", Kind = CredentialKind.SnmpCommunity, Secret = S("ZZZ-GEHEIM-COMMUNITY") },
            new CredentialProfile
            {
                Name = "Cisco", Kind = CredentialKind.UserPassword, UserName = "zzzqa-net", Purpose = CredentialPurpose.Network,
                Secret = S("ZZZ-GEHEIM-NETZ"), EnableSecret = S("ZZZ-GEHEIM-ENABLE"), RestrictTo = new HashSet<string> { "192.0.2.2", "192.0.2.1" },
            },
            new CredentialProfile { Name = "Linux", Kind = CredentialKind.SshKey, UserName = "zzzqa", KeyFile = @"Z:\zzzqa\id_ed25519", Secret = S("ZZZ-GEHEIM-PASSPHRASE") },
        };
        CustomerProfiles.Update(Output, Customer, p => p.Credentials = profiles.Select(SavedCredential.From).ToList());
        var text = File.ReadAllText(ProfilePath);

        Assert.DoesNotContain("ZZZ-GEHEIM", text);
        // Positivkontrolle: Die Suche findet, was im Profil stehen soll (sonst bewiese sie nichts).
        Assert.Contains(@"ZZZQA\\pruefer", text);
        Assert.Contains("id_ed25519", text);
        var loaded = CustomerProfiles.Load(Output, Customer)!.Credentials;
        Assert.Equal(["192.0.2.1", "192.0.2.2"], loaded.Single(c => c.Name == "Cisco").RestrictTo);
        Assert.Equal(SnmpPrivProtocol.Aes128, loaded.Single(c => c.Name == "Switches").SnmpPriv);
    }

    [Fact]
    public void Profile_types_have_no_field_for_a_secret()
    {
        // Allowlist statt Kopie des CredentialProfile: Ein neues Geheimnis-Feld dort darf nicht still ins Profil wandern.
        var suspicious = new Regex("Secret|Password|Passwort|Kennwort|Community|Token|Passphrase|Key(?!File)", RegexOptions.IgnoreCase);
        var types = new[] { typeof(CustomerProfile), typeof(SavedCredential), typeof(RunEntry) };
        var props = types.SelectMany(t => t.GetProperties(BindingFlags.Public | BindingFlags.Instance)).ToList();
        Assert.DoesNotContain(props, p => p.PropertyType == typeof(SecureString));
        Assert.DoesNotContain(props, p => suspicious.IsMatch(p.Name));
        // Gegenprobe: Das Muster erkennt die Felder des CredentialProfile.
        Assert.Contains(typeof(CredentialProfile).GetProperties(), p => suspicious.IsMatch(p.Name));
        Assert.Contains(props, p => p.Name == "KeyFile");
    }

    // ---------- Änderungshinweis ----------

    [Fact]
    public void Change_note_names_what_changed()
    {
        var a = new CustomerProfile { Ranges = ["192.0.2.0/24"], Deselected = ["192.0.2.5", "192.0.2.6"] };
        Assert.Contains("angelegt", ProfileChanges.Describe(null, a));
        var same = new CustomerProfile { Ranges = ["192.0.2.0/24"], Deselected = ["192.0.2.6", "192.0.2.5"] }; // Reihenfolge egal
        Assert.Contains("unverändert", ProfileChanges.Describe(a, same));
        var changed = new CustomerProfile { Ranges = ["192.0.2.0/25"], Deselected = ["192.0.2.5", "192.0.2.6"], Parallelism = 2 };
        Assert.Equal(["Zielbereiche", "Einstellungen"], ProfileChanges.Changed(a, changed));
    }

    // ---------- Laufliste ----------

    [Fact]
    public void Run_is_found_only_with_matching_customer_and_run_id()
    {
        var id = Guid.NewGuid();
        var dir = MakeRun(Path.Combine(CustomerDir, "2026-04-06_090000"), Customer, Start1, id);
        var entry = new RunEntry(id, Start1, "2026-04-06_090000");

        Assert.Equal(Path.GetFullPath(dir), RunLocator.FullPath(CustomerDir, entry));
        Assert.True(RunLocator.Matches(dir, Customer, entry));
        // Gegenproben: andere Lauf-ID, anderer Kunde, kein Ordner.
        Assert.False(RunLocator.Matches(dir, Customer, entry with { RunId = Guid.NewGuid() }));
        Assert.False(RunLocator.Matches(dir, "ZZZ QA Anderer", entry));
        Assert.False(RunLocator.Matches(Path.Combine(CustomerDir, "fehlt"), Customer, entry));
        // Ältere Läufe ohne ID: gleiche Startzeit.
        var old = MakeRun(Path.Combine(CustomerDir, "alt"), Customer, Start1, null);
        Assert.True(RunLocator.Matches(old, Customer, new RunEntry(null, Start1, "alt")));
        Assert.False(RunLocator.Matches(old, Customer, new RunEntry(null, Start2, "alt")));
    }

    [Fact]
    public void Paths_are_relative_inside_the_customer_folder_and_full_outside()
    {
        var inside = Path.Combine(CustomerDir, "2026-04-06_090000");
        var outside = Path.Combine(_dir, "Archiv", "2026-04-06_090000");
        Assert.Equal("2026-04-06_090000", RunLocator.StoredPath(CustomerDir, inside));
        Assert.Equal(Path.GetFullPath(outside), RunLocator.StoredPath(CustomerDir, outside));
        // Ein Nachbarordner mit gleichem Anfang ist nicht „im Kundenordner“.
        Assert.True(Path.IsPathRooted(RunLocator.StoredPath(CustomerDir, CustomerDir + " 2\\lauf")));
    }

    [Fact]
    public void Folder_runs_are_added_and_missing_entries_kept()
    {
        var id = Guid.NewGuid();
        MakeRun(Path.Combine(CustomerDir, "2026-04-13_090000"), Customer, Start2, id);
        MakeRun(Path.Combine(CustomerDir, "fremd"), "ZZZ QA Anderer", Start2, Guid.NewGuid());
        // Vor dem Auslesen abgebrochen: nur run.json, keine Rohdaten.
        var aborted = Path.Combine(CustomerDir, "abgebrochen");
        Directory.CreateDirectory(aborted);
        File.WriteAllText(Path.Combine(aborted, "run.json"), System.Text.Json.JsonSerializer.Serialize(new RunInfo(Customer, Start1.AddDays(1), Guid.NewGuid()), RunStore.Json));
        var missing = new RunEntry(Guid.NewGuid(), Start1, @"Z:\weg\2026-04-06_090000");

        var list = RunLocator.WithFolderRuns([missing], CustomerDir, Customer);

        Assert.Equal([id, missing.RunId], list.Select(e => e.RunId)); // jüngster zuerst, fremder Kunde nicht
        Assert.Equal("2026-04-13_090000", list[0].Path);
        // Schon gelistet: kein zweiter Eintrag.
        Assert.Equal(2, RunLocator.WithFolderRuns(list, CustomerDir, Customer).Count);
    }

    [Fact]
    public void Search_finds_a_moved_run_in_a_storage_location()
    {
        var id = Guid.NewGuid();
        var archive = Path.Combine(_dir, "Archiv");
        var moved = MakeRun(Path.Combine(archive, Customer, "2026-04-06_090000"), Customer, Start1, id);
        // Gleiche Startzeit, andere ID: darf nicht verwechselt werden.
        MakeRun(Path.Combine(archive, "kopie-anderer-lauf"), Customer, Start1, Guid.NewGuid());
        var entry = new RunEntry(id, Start1, "2026-04-06_090000");

        // Gegenprobe: ohne Ablageort nicht gefunden.
        Assert.Null(RunLocator.Search(CustomerDir, Customer, entry, []));
        Assert.Equal(moved, RunLocator.Search(CustomerDir, Customer, entry, [archive]));
    }

    [Theory]
    [InlineData(@"\\192.0.2.10\archiv\lauf")]
    [InlineData(@"\\192.0.2.10@SSL\DavWWWRoot\lauf")]
    [InlineData(@"\\?\UNC\192.0.2.10\archiv")]
    [InlineData("//192.0.2.10/archiv")]
    [InlineData(@"\??\UNC\192.0.2.10\archiv")]
    [InlineData(@"\\.\UNC\192.0.2.10\archiv")]
    [InlineData(@"\\192.0.2.10\arch~1\lauf")]
    public void Network_paths_from_the_profile_are_never_touched(string path)
    {
        // Schon das Prüfen wäre eine Anmeldung des Technikers an diesem Host (SMB/WebDAV) ohne Zielbereich-Prüfung.
        Assert.False(LocalPaths.IsLocal(path));
        var entry = new RunEntry(Guid.NewGuid(), Start1, path);
        // Unverändert: GetFullPath löste „~“ über das Dateisystem auf.
        Assert.Equal(path.Trim(), RunLocator.FullPath(CustomerDir, entry));
        Assert.False(RunLocator.Matches(path, Customer, entry));
        Assert.Null(RunLocator.Search(CustomerDir, Customer, entry, [path]));
    }

    [Fact]
    public void A_reachable_run_behind_a_device_path_is_not_accepted()
    {
        // Echte Gegenprobe: Der Lauf ist erreichbar, über \\?\ (Gerätepfad, gleiche Form wie Freigaben) aber nicht zulässig.
        var id = Guid.NewGuid();
        var dir = MakeRun(Path.Combine(CustomerDir, "2026-04-06_090000"), Customer, Start1, id);
        var entry = new RunEntry(id, Start1, dir);
        Assert.True(RunLocator.Matches(dir, Customer, entry));
        Assert.False(RunLocator.Matches(@"\\?\" + Path.GetFullPath(dir), Customer, entry));
    }

    [Fact]
    public void A_run_behind_a_junction_is_not_accepted()
    {
        // Verknüpfungen lassen sich ohne Auflösen nicht sicher beurteilen (Ketten, relative Ziele): jeder Weg darüber gilt als nicht lokal.
        var id = Guid.NewGuid();
        var real = MakeRun(Path.Combine(_dir, "echt", "2026-04-06_090000"), Customer, Start1, id);
        var junction = Path.Combine(_dir, "verknuepft");
        // Junctions gehen ohne Administratorrechte (anders als symbolische Links).
        using (var mklink = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("cmd.exe")
               {
                   ArgumentList = { "/c", "mklink", "/J", junction, Path.Combine(_dir, "echt") },
                   UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true,
               })!)
        {
            mklink.StandardOutput.ReadToEnd();
            mklink.WaitForExit();
            Assert.Equal(0, mklink.ExitCode);
        }
        var through = Path.Combine(junction, "2026-04-06_090000");
        var entry = new RunEntry(id, Start1, through);
        Assert.True(File.Exists(Path.Combine(through, "run.json"))); // erreichbar …
        Assert.False(LocalPaths.IsLocal(through));                   // … aber nicht zulässig
        Assert.False(RunLocator.Matches(through, Customer, entry));
        Assert.Null(RunLocator.Search(CustomerDir, Customer, entry, [junction]));
        Assert.True(RunLocator.Matches(real, Customer, entry)); // Gegenprobe: direkter Weg
        Directory.Delete(junction); // nur die Verknüpfung, nicht ihr Ziel
    }

    [Fact]
    public void Customer_folder_as_a_junction_is_neither_read_nor_written()
    {
        var target = Path.Combine(_dir, "anderswo");
        Directory.CreateDirectory(target);
        File.WriteAllText(Path.Combine(target, CustomerProfile.FileName), "{ \"Customer\": \"ZZZ QA Kunde\" }");
        Directory.CreateDirectory(Output);
        using (var mklink = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("cmd.exe")
               {
                   ArgumentList = { "/c", "mklink", "/J", CustomerDir, target },
                   UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true,
               })!)
        {
            mklink.StandardOutput.ReadToEnd();
            mklink.WaitForExit();
            Assert.Equal(0, mklink.ExitCode);
        }
        Assert.Throws<IOException>(() => CustomerProfiles.Load(Output, Customer));
        Assert.Throws<IOException>(() => CustomerProfiles.Update(Output, Customer, p => p.Ranges = ["192.0.2.0/24"]));
        Assert.Empty(CustomerProfiles.Customers(Output));
        Assert.Equal("{ \"Customer\": \"ZZZ QA Kunde\" }", File.ReadAllText(Path.Combine(target, CustomerProfile.FileName)));
        Directory.Delete(CustomerDir);
        // Gegenprobe: als echter Ordner geht es.
        CustomerProfiles.Update(Output, Customer, p => p.Ranges = ["192.0.2.0/24"]);
        Assert.Equal(["192.0.2.0/24"], CustomerProfiles.Load(Output, Customer)!.Ranges);
    }

    [Fact]
    public void Local_paths_count_as_local()
    {
        // Gegenprobe zu den Netzwerkpfaden: lokale Ordner, auch noch nicht vorhandene, bleiben erlaubt.
        Assert.True(LocalPaths.IsLocal(_dir));
        Assert.True(LocalPaths.IsLocal(Path.Combine(_dir, "gibt-es-noch-nicht", "lauf")));
    }

    [Fact]
    public void Stale_temporary_file_does_not_block_saving()
    {
        Directory.CreateDirectory(CustomerDir);
        File.WriteAllText(ProfilePath + ".tmp", "alt");
        CustomerProfiles.Update(Output, Customer, p => p.Ranges = ["192.0.2.0/24"]);
        Assert.Equal(["192.0.2.0/24"], CustomerProfiles.Load(Output, Customer)!.Ranges);
        Assert.Equal("alt", File.ReadAllText(ProfilePath + ".tmp")); // fremde Datei nicht angefasst
    }

    [Fact]
    public void RunSession_writes_a_run_id()
    {
        using var session = new ItDoku.Collectors.Engine.RunSession(
            new ProjectDefinition { Customer = Customer, OutputDirectory = Output }, new SyncProgress<RunEvent>(_ => { }));
        var info = RunInfo.Read(session.Store.Directory)!;
        Assert.Equal(session.RunId, info.RunId);
        Assert.NotEqual(Guid.Empty, session.RunId);
        // Ältere run.json ohne ID bleibt lesbar.
        File.WriteAllText(Path.Combine(session.Store.Directory, "run.json"), "{ \"Customer\": \"ZZZ QA Kunde\", \"Started\": \"2026-04-06T09:00:00+02:00\" }");
        Assert.Null(RunInfo.Read(session.Store.Directory)!.RunId);
    }

    // ---------- Vergleich mit Läufen aus dem Profil ----------

    [Fact]
    public void Earlier_runs_include_profile_directories_once_and_only_for_this_customer()
    {
        var currentId = Guid.NewGuid();
        var archivedId = Guid.NewGuid();
        var current = MakeRun(Path.Combine(CustomerDir, "2026-04-13_090000"), Customer, Start2, currentId);
        var archived = MakeRun(Path.Combine(_dir, "Archiv", "2026-04-06_090000"), Customer, Start1, archivedId);
        var copy = MakeRun(Path.Combine(_dir, "Kopie", "2026-04-06_090000"), Customer, Start1, archivedId);
        var foreign = MakeRun(Path.Combine(_dir, "Fremd", "2026-04-06_090000"), "ZZZ QA Anderer", Start1, Guid.NewGuid());
        var currentCopy = MakeRun(Path.Combine(_dir, "Kopie", "aktuell"), Customer, Start1, currentId);

        // Gegenprobe: ohne Profil-Ordner nur Nachbarn (keine).
        Assert.Empty(CompareWriter.EarlierRuns(current));
        var runs = CompareWriter.EarlierRuns(current, [archived, copy, foreign, currentCopy, Path.Combine(_dir, "fehlt")]);
        Assert.Equal([Path.GetFullPath(archived)], runs.Select(r => r.Directory));
    }
}
