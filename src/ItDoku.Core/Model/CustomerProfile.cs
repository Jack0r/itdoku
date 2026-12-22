using System.Text;
using System.Text.Json;

namespace ItDoku.Core.Model;

/// <summary>
/// Customer profile (customer.json in the customer folder next to the run folders): what a repeat run at the same customer
/// needs again.
/// Deliberately without secrets: credential profiles only with name, kind and user, the technician enters passwords anew for
/// each run.
/// SNMP capture and sudo are missing too: they only apply to the run they were chosen for.
/// </summary>
public sealed class CustomerProfile
{
    public const string FileName = "customer.json";
    /// <summary>
    /// Structure of the file; a later ITDoku recognizes older profiles by it. Increases with every new field: an older ITDoku
    /// would silently lose it when writing back and therefore rejects the profile. 2: the customer's DNS servers.
    /// 3: language.
    /// </summary>
    public const int CurrentVersion = 3;

    public int Version { get; set; } = CurrentVersion;
    public string Customer { get; set; } = "";
    /// <summary>Last saved at the start of a run.</summary>
    public DateTimeOffset? Saved { get; set; }

    /// <summary>Language of the runs: only runs in the same language can be compared.</summary>
    public Language Language { get; set; } = Texts.Current;

    public List<string> Ranges { get; set; } = [];
    public List<string> Exclusions { get; set; } = [];
    public List<string> ManualTargets { get; set; } = [];
    public bool UseDiscovery { get; set; } = true;
    /// <summary>List "address=platform" under "Advanced".</summary>
    public List<NetworkDeviceEntry> NetworkDevices { get; set; } = [];
    /// <summary>The customer's DNS servers (IP addresses) for the device names; empty: Windows resolver as before.</summary>
    public List<string> DnsServers { get; set; } = [];

    public int Parallelism { get; set; } = ProjectDefinition.DefaultParallelism;
    public int ConnectionTimeoutSeconds { get; set; } = new ProjectDefinition().ConnectionTimeoutSeconds;
    public int CollectorTimeoutMinutes { get; set; } = ProjectDefinition.DefaultCollectorTimeoutMinutes;
    public UpsThresholds Ups { get; set; } = new();
    public NetworkMapSettings Map { get; set; } = new();

    /// <summary>Platforms chosen in the row in the Devices step (suggestion for the next run).</summary>
    public List<NetworkDeviceEntry> DevicePlatforms { get; set; } = [];
    /// <summary>Addresses deselected in the last run (suggestion: deselected again).</summary>
    public List<string> Deselected { get; set; } = [];
    /// <summary>All addresses of the last run's device list; what is added afterwards is marked as new by the wizard.</summary>
    public List<string> KnownTargets { get; set; } = [];

    /// <summary>Credential profiles without password, key or community: templates for the next run.</summary>
    public List<SavedCredential> Credentials { get; set; } = [];

    /// <summary>Known runs; entries only disappear when the technician removes them from the list.</summary>
    public List<RunEntry> Runs { get; set; } = [];
    /// <summary>Further storage locations (e.g. archive) where "Search automatically" looks for moved runs.</summary>
    public List<string> RunLocations { get; set; } = [];

    public string ToJson() => JsonSerializer.Serialize(this, RunStore.Json);
}

/// <summary>Credential profile without secret (allow list of the fields, never the <see cref="CredentialProfile"/>
/// itself).</summary>
public sealed record SavedCredential(
    string Name,
    CredentialKind Kind,
    string? UserName,
    CredentialPurpose Purpose,
    SnmpAuthProtocol SnmpAuth,
    SnmpPrivProtocol SnmpPriv,
    string? KeyFile,
    List<string>? RestrictTo)
{
    public static SavedCredential From(CredentialProfile p) =>
        new(p.Name, p.Kind, p.UserName, p.Purpose, p.SnmpAuth, p.SnmpPriv, p.KeyFile, p.RestrictTo?.Order(StringComparer.OrdinalIgnoreCase).ToList());
}

/// <summary>A run of the customer. <see cref="Path"/> relative to the customer folder if the run is inside it, otherwise
/// complete.</summary>
public sealed record RunEntry(Guid? RunId, DateTimeOffset Started, string Path);

/// <summary>Reading and writing customer.json; every change reads the file fresh and writes it anew as a whole.</summary>
public static class CustomerProfiles
{
    private static readonly Lock WriteLock = new();

    public static string PathIn(string customerDirectory) => Path.Combine(customerDirectory, CustomerProfile.FileName);

    /// <summary>Profile of the customer; null if there is none. An unreadable or foreign file is an error
    /// (IOException).</summary>
    public static CustomerProfile? Load(string outputRoot, string customer)
    {
        var dir = RunStore.CustomerDirectory(outputRoot, customer);
        // A customer folder that is a link may point to a share: even File.Exists inside it would be a logon there.
        if (LocalPaths.IsLink(dir)) throw new IOException(Tr($"{dir} is a link: customer profile not read."));
        var path = PathIn(dir);
        var profile = Read(path);
        if (profile is not null && !SameCustomer(profile.Customer, customer))
            throw new IOException(Tr($"{path} belongs to the customer \"{profile.Customer}\" (same folder name)."));
        return profile;
    }

    /// <summary>Customers with a profile in the output folder (folders with customer.json); unreadable ones are
    /// skipped.</summary>
    public static IReadOnlyList<string> Customers(string outputRoot)
    {
        if (string.IsNullOrWhiteSpace(outputRoot) || !Directory.Exists(outputRoot)) return [];
        var names = new List<string>();
        try
        {
            foreach (var dir in new DirectoryInfo(outputRoot).EnumerateDirectories("*", new EnumerationOptions { IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint }))
            {
                try
                {
                    if (Read(PathIn(dir.FullName)) is { Customer: { Length: > 0 } name }) names.Add(name);
                }
                catch (IOException)
                {
                    // A damaged file must not prevent the list of the other customers.
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return [];
        }
        return names.Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.CurrentCultureIgnoreCase).ToList();
    }

    /// <summary>
    /// Reads the profile fresh, applies <paramref name="change"/> and writes it back (via a temporary file).
    /// Returns the state before the change (null for a new profile). An unreadable file is never overwritten, otherwise the
    /// entries of the run list would be silently lost.
    /// </summary>
    public static CustomerProfile? Update(string outputRoot, string customer, Action<CustomerProfile> change)
    {
        var dir = RunStore.CustomerDirectory(outputRoot, customer);
        var path = PathIn(dir);
        lock (WriteLock)
        {
            var before = Load(outputRoot, customer);
            // Saved with a newer ITDoku version: unknown fields would be lost when writing back.
            if (before is { Version: > CustomerProfile.CurrentVersion })
                throw new IOException(Tr($"{path} comes from a newer ITDoku version (schema {before.Version}): not overwritten."));
            // Separate copy: before remains the state before the change.
            var profile = (before is null ? null : Read(path)) ?? new CustomerProfile { Customer = customer };
            change(profile);
            profile.Customer = before?.Customer ?? customer;
            profile.Version = CustomerProfile.CurrentVersion;
            Directory.CreateDirectory(dir);
            AtomicFile.RemoveStaleTemps(dir);
            AtomicFile.WriteText(path, profile.ToJson());
            return before;
        }
    }

    /// <summary>
    /// Takes the details of a just started run into the profile (wizard and command line, within <see cref="Update"/>):
    /// everything from <paramref name="now"/>, known addresses remain known, the run goes to the front of the run list.
    /// </summary>
    public static void RecordRun(CustomerProfile p, CustomerProfile now, Guid runId, DateTimeOffset started, string customerDirectory, string runDirectory)
    {
        p.Language = now.Language;
        p.Ranges = now.Ranges;
        p.Exclusions = now.Exclusions;
        p.ManualTargets = now.ManualTargets;
        p.UseDiscovery = now.UseDiscovery;
        p.NetworkDevices = now.NetworkDevices;
        p.DnsServers = now.DnsServers;
        p.Parallelism = now.Parallelism;
        p.ConnectionTimeoutSeconds = now.ConnectionTimeoutSeconds;
        p.CollectorTimeoutMinutes = now.CollectorTimeoutMinutes;
        p.Ups = now.Ups;
        p.Map = now.Map;
        p.DevicePlatforms = now.DevicePlatforms;
        p.Deselected = now.Deselected;
        // Known stays known: a run with a smaller selection should not show everything as new next time.
        p.KnownTargets = p.KnownTargets.Union(now.KnownTargets, StringComparer.OrdinalIgnoreCase).ToList();
        p.Credentials = now.Credentials;
        var runs = RunLocator.WithFolderRuns(p.Runs, customerDirectory, now.Customer)
            .Where(e => !RunLocator.Same(e, runId, started)).ToList();
        runs.Insert(0, new RunEntry(runId, started, RunLocator.StoredPath(customerDirectory, runDirectory)));
        p.Runs = runs;
        p.Saved = DateTimeOffset.Now;
    }

    private static CustomerProfile? Read(string path)
    {
        if (!File.Exists(path)) return null;
        if (LocalPaths.IsLink(path)) throw new IOException(Tr($"{path} is a link: not read."));
        try
        {
            var profile = JsonSerializer.Deserialize<CustomerProfile>(File.ReadAllText(path), RunStore.Json)
                          ?? throw new IOException(Tr($"{path} is empty."));
            Normalize(profile);
            return profile;
        }
        catch (JsonException ex)
        {
            throw new IOException(Tr($"{path} is not readable ({ex.Message}). The file remains unchanged; check or rename it."), ex);
        }
        catch (UnauthorizedAccessException ex)
        {
            throw new IOException(Tr($"{path}: no access ({ex.Message})."), ex);
        }
    }

    /// <summary>Files edited by hand may contain null lists.</summary>
    private static void Normalize(CustomerProfile p)
    {
        p.Customer ??= "";
        p.Ranges = Clean(p.Ranges);
        p.Exclusions = Clean(p.Exclusions);
        p.ManualTargets = Clean(p.ManualTargets);
        p.Deselected = Clean(p.Deselected);
        p.KnownTargets = Clean(p.KnownTargets);
        p.RunLocations = Clean(p.RunLocations);
        p.DnsServers = Clean(p.DnsServers);
        p.NetworkDevices = p.NetworkDevices?.Where(e => e is { Address: not null, Platform: not null }).ToList() ?? [];
        p.DevicePlatforms = p.DevicePlatforms?.Where(e => e is { Address: not null, Platform: not null }).ToList() ?? [];
        p.Credentials = p.Credentials?.Where(c => c is { Name: not null }).ToList() ?? [];
        p.Runs = p.Runs?.Where(r => r is { Path: not null }).ToList() ?? [];
        p.Ups ??= new UpsThresholds();
        p.Map ??= new NetworkMapSettings();
    }

    internal static List<string> Clean(List<string>? list) => list?.Where(s => !string.IsNullOrWhiteSpace(s)).ToList() ?? [];

    internal static bool SameCustomer(string a, string b) => string.Equals(a.Trim(), b.Trim(), StringComparison.OrdinalIgnoreCase);
}

/// <summary>Message at the start of a run about what has changed in the customer profile.</summary>
public static class ProfileChanges
{
    public static IReadOnlyList<string> Changed(CustomerProfile before, CustomerProfile now)
    {
        var changed = new List<string>();
        void Check(string label, object a, object b)
        {
            if (JsonSerializer.Serialize(a, RunStore.Json) != JsonSerializer.Serialize(b, RunStore.Json)) changed.Add(label);
        }
        Check(Tr("Language"), before.Language, now.Language);
        Check(Tr("Target ranges"), before.Ranges, now.Ranges);
        Check(Tr("Exclusions"), before.Exclusions, now.Exclusions);
        Check(Tr("Manually added systems"), before.ManualTargets, now.ManualTargets);
        Check(Tr("Device discovery"), before.UseDiscovery, now.UseDiscovery);
        Check(Tr("Network device list"), before.NetworkDevices, now.NetworkDevices);
        Check(Tr("DNS server"), before.DnsServers, now.DnsServers);
        Check(Tr("Settings"), Settings(before), Settings(now));
        Check(Tr("Platforms"), Sorted(before.DevicePlatforms), Sorted(now.DevicePlatforms));
        Check(Tr("deselected devices"), Sorted(before.Deselected), Sorted(now.Deselected));
        Check(Tr("Credential profiles"), before.Credentials, now.Credentials);
        return changed;
    }

    public static string Describe(CustomerProfile? before, CustomerProfile now)
    {
        if (before is null) return Tr("Customer profile created (without passwords), run recorded.");
        var changed = Changed(before, now);
        return changed.Count == 0
            ? Tr("Customer profile unchanged, run recorded.")
            : Tr($"Customer profile updated ({string.Join(", ", changed)}), run recorded.");
    }

    private static object Settings(CustomerProfile p) =>
        new { p.Parallelism, p.ConnectionTimeoutSeconds, p.CollectorTimeoutMinutes, p.Ups, p.Map };

    private static List<string> Sorted(IEnumerable<string> list) => list.Order(StringComparer.OrdinalIgnoreCase).ToList();

    private static List<string> Sorted(IEnumerable<NetworkDeviceEntry> list) =>
        list.Select(e => $"{e.Address}={e.Platform}").Order(StringComparer.OrdinalIgnoreCase).ToList();
}
