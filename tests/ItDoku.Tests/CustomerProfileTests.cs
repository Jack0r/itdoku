using System.Reflection;
using System.Security;
using System.Text.RegularExpressions;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Report.Compare;

namespace ItDoku.Tests;

/// <summary>
/// Customer profile (customer.json) and run list: never secrets, never overwrite an unreadable or foreign file, count runs
/// as found only with a matching run.json (customer and run ID). Test data anonymized (ZZZ QA, 192.0.2.x).
/// </summary>
public sealed class CustomerProfileTests : IDisposable
{
    private const string Customer = "ZZZ QA Customer";
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "itdoku-profile-" + Guid.NewGuid().ToString("N"));

    public CustomerProfileTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        if (Directory.Exists(_dir)) Directory.Delete(_dir, recursive: true);
    }

    private string Output => Path.Combine(_dir, "Output");
    private string CustomerDir => RunStore.CustomerDirectory(Output, Customer);
    private string ProfilePath => CustomerProfiles.PathIn(CustomerDir);

    private static readonly DateTimeOffset Start1 = new(2026, 4, 6, 9, 0, 0, TimeSpan.FromHours(2));
    private static readonly DateTimeOffset Start2 = new(2026, 4, 13, 9, 0, 0, TimeSpan.FromHours(2));

    /// <summary>Run folder with run.json and (for the comparison) a raw file.</summary>
    private static string MakeRun(string dir, string customer, DateTimeOffset started, Guid? runId)
    {
        Directory.CreateDirectory(Path.Combine(dir, "raw", "srv"));
        File.WriteAllText(Path.Combine(dir, "run.json"), System.Text.Json.JsonSerializer.Serialize(new RunInfo(customer, started, runId), RunStore.Json));
        File.WriteAllText(Path.Combine(dir, "raw", "srv", "windows.json"), "{}");
        return dir;
    }

    // ---------- Saving and loading ----------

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
        Assert.Null(before); // newly created

        var loaded = CustomerProfiles.Load(Output, Customer.ToUpperInvariant())!; // Customer name regardless of upper/lower case
        Assert.Equal(Customer, loaded.Customer);
        Assert.Equal(["192.0.2.0/24"], loaded.Ranges);
        Assert.Equal(["192.0.2.99"], loaded.Exclusions);
        Assert.Equal(3, loaded.Parallelism);
        Assert.Equal("aruba-cx", loaded.DevicePlatforms.Single().Platform);
        Assert.Equal(CustomerProfile.CurrentVersion, loaded.Version);
        Assert.Empty(Directory.GetFiles(CustomerDir, "*.tmp")); // temporary file is gone

        // Counter-check customer list: folders without a profile and with a broken profile do not appear, the valid one does.
        Directory.CreateDirectory(Path.Combine(Output, "ZZZ QA no profile"));
        Directory.CreateDirectory(Path.Combine(Output, "ZZZ QA broken"));
        File.WriteAllText(Path.Combine(Output, "ZZZ QA broken", CustomerProfile.FileName), "{ broken");
        Assert.Equal([Customer], CustomerProfiles.Customers(Output));
        Assert.Empty(CustomerProfiles.Customers(Path.Combine(_dir, "missing")));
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
        const string broken = "{ \"Customer\": \"ZZZ QA Customer\", \"Runs\": [ broken";
        File.WriteAllText(ProfilePath, broken);

        Assert.Throws<IOException>(() => CustomerProfiles.Load(Output, Customer));
        Assert.Throws<IOException>(() => CustomerProfiles.Update(Output, Customer, p => p.Ranges = ["192.0.2.0/24"]));
        Assert.Equal(broken, File.ReadAllText(ProfilePath));

        // Counter-check: a readable file is updated.
        File.WriteAllText(ProfilePath, "{ \"Customer\": \"ZZZ QA Customer\" }");
        CustomerProfiles.Update(Output, Customer, p => p.Ranges = ["192.0.2.0/24"]);
        Assert.Equal(["192.0.2.0/24"], CustomerProfiles.Load(Output, Customer)!.Ranges);
    }

    [Fact]
    public void Profile_of_another_customer_in_the_same_folder_is_refused()
    {
        // Two customer names can yield the same folder name (special characters are replaced).
        const string a = "ZZZ QA/Customer", b = "ZZZ QA:Customer";
        Assert.Equal(RunStore.CustomerDirectory(Output, a), RunStore.CustomerDirectory(Output, b));
        CustomerProfiles.Update(Output, a, p => p.Ranges = ["192.0.2.0/24"]);
        var path = CustomerProfiles.PathIn(RunStore.CustomerDirectory(Output, a));
        var written = File.ReadAllText(path);

        Assert.Throws<IOException>(() => CustomerProfiles.Load(Output, b));
        Assert.Throws<IOException>(() => CustomerProfiles.Update(Output, b, p => p.Ranges = ["198.51.100.0/24"]));
        Assert.Equal(written, File.ReadAllText(path));
        // Counter-check: the actual customer loads and saves.
        Assert.Equal(a, CustomerProfiles.Load(Output, a)!.Customer);
        CustomerProfiles.Update(Output, a, p => p.Ranges = ["198.51.100.0/24"]);
        Assert.Equal(["198.51.100.0/24"], CustomerProfiles.Load(Output, a)!.Ranges);
    }

    [Fact]
    public void Profile_of_a_newer_version_is_not_overwritten()
    {
        Directory.CreateDirectory(CustomerDir);
        // Always one version above the current one: CurrentVersion rises with every new field (2: DNS servers).
        var newer = $"{{ \"Version\": {CustomerProfile.CurrentVersion + 1}, \"Customer\": \"ZZZ QA Customer\", \"FutureField\": {{ \"File\": \"future.bin\" }} }}";
        File.WriteAllText(ProfilePath, newer);
        Assert.NotNull(CustomerProfiles.Load(Output, Customer)); // Displaying works
        Assert.Throws<IOException>(() => CustomerProfiles.Update(Output, Customer, p => p.Ranges = ["192.0.2.0/24"]));
        Assert.Equal(newer, File.ReadAllText(ProfilePath));
        // Counter-check: format 1 is updated.
        File.WriteAllText(ProfilePath, "{ \"Version\": 1, \"Customer\": \"ZZZ QA Customer\" }");
        CustomerProfiles.Update(Output, Customer, p => p.Ranges = ["192.0.2.0/24"]);
        Assert.Equal(["192.0.2.0/24"], CustomerProfiles.Load(Output, Customer)!.Ranges);
        Assert.Empty(Directory.GetFiles(CustomerDir, "*.tmp")); // no temporary file is left behind
    }

    [Fact]
    public void Hand_edited_profile_with_nulls_loads_with_empty_lists()
    {
        Directory.CreateDirectory(CustomerDir);
        File.WriteAllText(ProfilePath, "{ \"Customer\": \"ZZZ QA Customer\", \"Ranges\": null, \"Runs\": [ null, { \"Path\": null } ], \"Ups\": null }");
        var p = CustomerProfiles.Load(Output, Customer)!;
        Assert.Empty(p.Ranges);
        Assert.Empty(p.Runs);
        Assert.NotNull(p.Ups);
    }

    // ---------- No secrets ----------

    [Fact]
    public void Profile_never_contains_secrets()
    {
        static SecureString S(string s) => CredentialProfile.ToSecure(s);
        var profiles = new[]
        {
            new CredentialProfile { Name = "Domain", Kind = CredentialKind.UserPassword, UserName = @"ZZZQA\pruefer", Secret = S("ZZZ-SECRET-PASSWORD") },
            new CredentialProfile
            {
                Name = "Switches", Kind = CredentialKind.SnmpV3, UserName = "zzzqa-snmp", Purpose = CredentialPurpose.Network,
                Secret = S("ZZZ-SECRET-AUTH"), PrivacySecret = S("ZZZ-SECRET-PRIV"), SnmpAuth = SnmpAuthProtocol.Sha256, SnmpPriv = SnmpPrivProtocol.Aes128,
            },
            new CredentialProfile { Name = "Community", Kind = CredentialKind.SnmpCommunity, Secret = S("ZZZ-SECRET-COMMUNITY") },
            new CredentialProfile
            {
                Name = "Cisco", Kind = CredentialKind.UserPassword, UserName = "zzzqa-net", Purpose = CredentialPurpose.Network,
                Secret = S("ZZZ-SECRET-NET"), EnableSecret = S("ZZZ-SECRET-ENABLE"), RestrictTo = new HashSet<string> { "192.0.2.2", "192.0.2.1" },
            },
            new CredentialProfile { Name = "Linux", Kind = CredentialKind.SshKey, UserName = "zzzqa", KeyFile = @"Z:\zzzqa\id_ed25519", Secret = S("ZZZ-SECRET-PASSPHRASE") },
        };
        CustomerProfiles.Update(Output, Customer, p => p.Credentials = profiles.Select(SavedCredential.From).ToList());
        var text = File.ReadAllText(ProfilePath);

        Assert.DoesNotContain("ZZZ-SECRET", text);
        // Positive control: the search finds what should be in the profile (otherwise it would prove nothing).
        Assert.Contains(@"ZZZQA\\pruefer", text);
        Assert.Contains("id_ed25519", text);
        var loaded = CustomerProfiles.Load(Output, Customer)!.Credentials;
        Assert.Equal(["192.0.2.1", "192.0.2.2"], loaded.Single(c => c.Name == "Cisco").RestrictTo);
        Assert.Equal(SnmpPrivProtocol.Aes128, loaded.Single(c => c.Name == "Switches").SnmpPriv);
    }

    [Fact]
    public void Profile_types_have_no_field_for_a_secret()
    {
        // Allow list instead of a copy of the CredentialProfile: a new secret field there must not silently move into the
        // profile.
        var suspicious = new Regex("Secret|Password|Passwort|Kennwort|Community|Token|Passphrase|Key(?!File)", RegexOptions.IgnoreCase);
        var types = new[] { typeof(CustomerProfile), typeof(SavedCredential), typeof(RunEntry) };
        var props = types.SelectMany(t => t.GetProperties(BindingFlags.Public | BindingFlags.Instance)).ToList();
        Assert.DoesNotContain(props, p => p.PropertyType == typeof(SecureString));
        Assert.DoesNotContain(props, p => suspicious.IsMatch(p.Name));
        // Counter-check: the pattern recognizes the fields of the CredentialProfile.
        Assert.Contains(typeof(CredentialProfile).GetProperties(), p => suspicious.IsMatch(p.Name));
        Assert.Contains(props, p => p.Name == "KeyFile");
    }

    // ---------- Change note ----------

    [Fact]
    public void Change_note_names_what_changed()
    {
        var a = new CustomerProfile { Ranges = ["192.0.2.0/24"], Deselected = ["192.0.2.5", "192.0.2.6"] };
        Assert.Contains("created", ProfileChanges.Describe(null, a));
        var same = new CustomerProfile { Ranges = ["192.0.2.0/24"], Deselected = ["192.0.2.6", "192.0.2.5"] }; // order does not matter
        Assert.Contains("unchanged", ProfileChanges.Describe(a, same));
        var changed = new CustomerProfile { Ranges = ["192.0.2.0/25"], Deselected = ["192.0.2.5", "192.0.2.6"], Parallelism = 2 };
        Assert.Equal(["Target ranges", "Settings"], ProfileChanges.Changed(a, changed));
    }

    // ---------- Run list ----------

    [Fact]
    public void Run_is_found_only_with_matching_customer_and_run_id()
    {
        var id = Guid.NewGuid();
        var dir = MakeRun(Path.Combine(CustomerDir, "2026-04-06_090000"), Customer, Start1, id);
        var entry = new RunEntry(id, Start1, "2026-04-06_090000");

        Assert.Equal(Path.GetFullPath(dir), RunLocator.FullPath(CustomerDir, entry));
        Assert.True(RunLocator.Matches(dir, Customer, entry));
        // Counter-checks: different run ID, different customer, no folder.
        Assert.False(RunLocator.Matches(dir, Customer, entry with { RunId = Guid.NewGuid() }));
        Assert.False(RunLocator.Matches(dir, "ZZZ QA Other", entry));
        Assert.False(RunLocator.Matches(Path.Combine(CustomerDir, "missing"), Customer, entry));
        // Older runs without an ID: same start time.
        var old = MakeRun(Path.Combine(CustomerDir, "alt"), Customer, Start1, null);
        Assert.True(RunLocator.Matches(old, Customer, new RunEntry(null, Start1, "alt")));
        Assert.False(RunLocator.Matches(old, Customer, new RunEntry(null, Start2, "alt")));
    }

    [Fact]
    public void Paths_are_relative_inside_the_customer_folder_and_full_outside()
    {
        var inside = Path.Combine(CustomerDir, "2026-04-06_090000");
        var outside = Path.Combine(_dir, "Archive", "2026-04-06_090000");
        Assert.Equal("2026-04-06_090000", RunLocator.StoredPath(CustomerDir, inside));
        Assert.Equal(Path.GetFullPath(outside), RunLocator.StoredPath(CustomerDir, outside));
        // A neighboring folder with the same beginning is not "in the customer folder".
        Assert.True(Path.IsPathRooted(RunLocator.StoredPath(CustomerDir, CustomerDir + " 2\\run")));
    }

    [Fact]
    public void Folder_runs_are_added_and_missing_entries_kept()
    {
        var id = Guid.NewGuid();
        MakeRun(Path.Combine(CustomerDir, "2026-04-13_090000"), Customer, Start2, id);
        MakeRun(Path.Combine(CustomerDir, "foreign"), "ZZZ QA Other", Start2, Guid.NewGuid());
        // Canceled before reading: only run.json, no raw data.
        var aborted = Path.Combine(CustomerDir, "aborted");
        Directory.CreateDirectory(aborted);
        File.WriteAllText(Path.Combine(aborted, "run.json"), System.Text.Json.JsonSerializer.Serialize(new RunInfo(Customer, Start1.AddDays(1), Guid.NewGuid()), RunStore.Json));
        var missing = new RunEntry(Guid.NewGuid(), Start1, @"Z:\weg\2026-04-06_090000");

        var list = RunLocator.WithFolderRuns([missing], CustomerDir, Customer);

        Assert.Equal([id, missing.RunId], list.Select(e => e.RunId)); // newest first, not a foreign customer
        Assert.Equal("2026-04-13_090000", list[0].Path);
        // Already listed: no second entry.
        Assert.Equal(2, RunLocator.WithFolderRuns(list, CustomerDir, Customer).Count);
    }

    [Fact]
    public void Search_finds_a_moved_run_in_a_storage_location()
    {
        var id = Guid.NewGuid();
        var archive = Path.Combine(_dir, "Archive");
        var moved = MakeRun(Path.Combine(archive, Customer, "2026-04-06_090000"), Customer, Start1, id);
        // Same start time, different ID: must not be confused.
        MakeRun(Path.Combine(archive, "copy-other-run"), Customer, Start1, Guid.NewGuid());
        var entry = new RunEntry(id, Start1, "2026-04-06_090000");

        // Counter-check: without a storage location not found.
        Assert.Null(RunLocator.Search(CustomerDir, Customer, entry, []));
        Assert.Equal(moved, RunLocator.Search(CustomerDir, Customer, entry, [archive]));
    }

    [Theory]
    [InlineData(@"\\192.0.2.10\archive\run")]
    [InlineData(@"\\192.0.2.10@SSL\DavWWWRoot\run")]
    [InlineData(@"\\?\UNC\192.0.2.10\archive")]
    [InlineData("//192.0.2.10/archive")]
    [InlineData(@"\??\UNC\192.0.2.10\archive")]
    [InlineData(@"\\.\UNC\192.0.2.10\archive")]
    [InlineData(@"\\192.0.2.10\arch~1\run")]
    public void Network_paths_from_the_profile_are_never_touched(string path)
    {
        // Even checking would be a logon by the technician to this host (SMB/WebDAV) without the target range check.
        Assert.False(LocalPaths.IsLocal(path));
        var entry = new RunEntry(Guid.NewGuid(), Start1, path);
        // Unchanged: GetFullPath would resolve "~" via the file system.
        Assert.Equal(path.Trim(), RunLocator.FullPath(CustomerDir, entry));
        Assert.False(RunLocator.Matches(path, Customer, entry));
        Assert.Null(RunLocator.Search(CustomerDir, Customer, entry, [path]));
    }

    [Fact]
    public void A_reachable_run_behind_a_device_path_is_not_accepted()
    {
        // Real counter-check: the run is reachable, but not allowed via \\?\ (device path, same form as shares).
        var id = Guid.NewGuid();
        var dir = MakeRun(Path.Combine(CustomerDir, "2026-04-06_090000"), Customer, Start1, id);
        var entry = new RunEntry(id, Start1, dir);
        Assert.True(RunLocator.Matches(dir, Customer, entry));
        Assert.False(RunLocator.Matches(@"\\?\" + Path.GetFullPath(dir), Customer, entry));
    }

    [Fact]
    public void A_run_behind_a_junction_is_not_accepted()
    {
        // Links cannot be judged safely without resolving (chains, relative targets): any path through them counts as not
        // local.
        var id = Guid.NewGuid();
        var real = MakeRun(Path.Combine(_dir, "real", "2026-04-06_090000"), Customer, Start1, id);
        var junction = Path.Combine(_dir, "verknuepft");
        // Junctions work without administrator rights (unlike symbolic links).
        TestJunction.Create(junction, Path.Combine(_dir, "real"));
        var through = Path.Combine(junction, "2026-04-06_090000");
        var entry = new RunEntry(id, Start1, through);
        Assert.True(File.Exists(Path.Combine(through, "run.json"))); // reachable …
        Assert.False(LocalPaths.IsLocal(through));                   // … but not allowed
        Assert.False(RunLocator.Matches(through, Customer, entry));
        Assert.Null(RunLocator.Search(CustomerDir, Customer, entry, [junction]));
        Assert.True(RunLocator.Matches(real, Customer, entry)); // Counter-check: direct path
        Directory.Delete(junction); // only the link, not its target
    }

    [Fact]
    public void Customer_folder_as_a_junction_is_neither_read_nor_written()
    {
        var target = Path.Combine(_dir, "elsewhere");
        Directory.CreateDirectory(target);
        File.WriteAllText(Path.Combine(target, CustomerProfile.FileName), "{ \"Customer\": \"ZZZ QA Customer\" }");
        Directory.CreateDirectory(Output);
        TestJunction.Create(CustomerDir, target);
        Assert.Throws<IOException>(() => CustomerProfiles.Load(Output, Customer));
        Assert.Throws<IOException>(() => CustomerProfiles.Update(Output, Customer, p => p.Ranges = ["192.0.2.0/24"]));
        Assert.Empty(CustomerProfiles.Customers(Output));
        Assert.Equal("{ \"Customer\": \"ZZZ QA Customer\" }", File.ReadAllText(Path.Combine(target, CustomerProfile.FileName)));
        Directory.Delete(CustomerDir);
        // Counter-check: as a real folder it works.
        CustomerProfiles.Update(Output, Customer, p => p.Ranges = ["192.0.2.0/24"]);
        Assert.Equal(["192.0.2.0/24"], CustomerProfiles.Load(Output, Customer)!.Ranges);
    }

    [Fact]
    public void Local_paths_count_as_local()
    {
        // Counter-check to the network paths: local folders, including not yet existing ones, stay allowed.
        Assert.True(LocalPaths.IsLocal(_dir));
        Assert.True(LocalPaths.IsLocal(Path.Combine(_dir, "not-there-yet", "run")));
    }

    [Fact]
    public void Stale_temporary_file_does_not_block_saving()
    {
        Directory.CreateDirectory(CustomerDir);
        File.WriteAllText(ProfilePath + ".tmp", "alt");
        CustomerProfiles.Update(Output, Customer, p => p.Ranges = ["192.0.2.0/24"]);
        Assert.Equal(["192.0.2.0/24"], CustomerProfiles.Load(Output, Customer)!.Ranges);
        Assert.Equal("alt", File.ReadAllText(ProfilePath + ".tmp")); // foreign file not touched
    }

    [Fact]
    public void RunSession_writes_a_run_id()
    {
        using var session = new ItDoku.Collectors.Engine.RunSession(
            new ProjectDefinition { Customer = Customer, OutputDirectory = Output }, new SyncProgress<RunEvent>(_ => { }));
        var info = RunInfo.Read(session.Store.Directory)!;
        Assert.Equal(session.RunId, info.RunId);
        Assert.NotEqual(Guid.Empty, session.RunId);
        // Older run.json without an ID stays readable.
        File.WriteAllText(Path.Combine(session.Store.Directory, "run.json"), "{ \"Customer\": \"ZZZ QA Customer\", \"Started\": \"2026-04-06T09:00:00+02:00\" }");
        Assert.Null(RunInfo.Read(session.Store.Directory)!.RunId);
    }

    // ---------- Comparison with runs from the profile ----------

    [Fact]
    public void Earlier_runs_include_profile_directories_once_and_only_for_this_customer()
    {
        var currentId = Guid.NewGuid();
        var archivedId = Guid.NewGuid();
        var current = MakeRun(Path.Combine(CustomerDir, "2026-04-13_090000"), Customer, Start2, currentId);
        var archived = MakeRun(Path.Combine(_dir, "Archive", "2026-04-06_090000"), Customer, Start1, archivedId);
        var copy = MakeRun(Path.Combine(_dir, "Copy", "2026-04-06_090000"), Customer, Start1, archivedId);
        var foreign = MakeRun(Path.Combine(_dir, "Foreign", "2026-04-06_090000"), "ZZZ QA Other", Start1, Guid.NewGuid());
        var currentCopy = MakeRun(Path.Combine(_dir, "Copy", "up to date"), Customer, Start1, currentId);

        // Counter-check: without a profile folder only neighbors (none).
        Assert.Empty(CompareWriter.EarlierRuns(current));
        var runs = CompareWriter.EarlierRuns(current, [archived, copy, foreign, currentCopy, Path.Combine(_dir, "missing")]);
        Assert.Equal([Path.GetFullPath(archived)], runs.Select(r => r.Directory));
    }
}
