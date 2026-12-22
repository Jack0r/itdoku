using ItDoku.Core;
using ItDoku.Core.Model;

namespace ItDoku.Collectors.Engine;

/// <summary>Single command-line values that override the customer profile for this run (null: value from the profile).</summary>
public sealed record ProfileOverrides(int? UpsRuntimeMinutes = null, int? UpsLoadPercent = null, int? UpsBatteryAgeYears = null, int? UplinkMacs = null);

/// <summary>
/// Run from the customer profile without the wizard (<c>itdoku-cli run --profile</c>): the profile supplies the project
/// details, the command line adds to lists and overrides single values. What the technician decided in the wizard still
/// applies: deselection and platform chosen per device. Pure (no file or network access), hence testable.
/// </summary>
public static class ProfileRun
{
    /// <summary>
    /// Project for the run: ranges, exclusions and device list from profile and command line (a command-line entry replaces the
    /// profile's for the same address; a Wi-Fi controller entry only a Wi-Fi entry, as in the duplicate check), parallelism and
    /// time limits from the profile, thresholds from the command line, otherwise from the profile. SNMP capture, sudo and
    /// RVTools apply per run only and never come from the profile.
    /// </summary>
    /// <param name="cli">Command-line details (output folder, lists, capture, sudo, RVTools).</param>
    public static ProjectDefinition Project(CustomerProfile profile, ProjectDefinition cli, ProfileOverrides overrides) => new()
    {
        Customer = profile.Customer,
        OutputDirectory = cli.OutputDirectory,
        Ranges = Merge(profile.Ranges, cli.Ranges),
        Exclusions = Merge(profile.Exclusions, cli.Exclusions),
        NetworkDevices = [.. cli.NetworkDevices, .. profile.NetworkDevices.Where(e => !cli.NetworkDevices.Any(c => SameSlot(c, e)))],
        // --dns replaces the profile's servers (order = order of querying) instead of adding to them.
        DnsServers = cli.DnsServers.Count > 0 ? [.. cli.DnsServers] : [.. profile.DnsServers],
        Parallelism = profile.Parallelism,
        ConnectionTimeoutSeconds = profile.ConnectionTimeoutSeconds,
        CollectorTimeoutMinutes = profile.CollectorTimeoutMinutes,
        Ups = new UpsThresholds
        {
            RuntimeMinutes = overrides.UpsRuntimeMinutes ?? profile.Ups.RuntimeMinutes,
            LoadPercent = overrides.UpsLoadPercent ?? profile.Ups.LoadPercent,
            BatteryAgeYears = overrides.UpsBatteryAgeYears ?? profile.Ups.BatteryAgeYears,
        },
        Map = new NetworkMapSettings { UplinkMacs = overrides.UplinkMacs ?? profile.Map.UplinkMacs },
        SnmpCapture = cli.SnmpCapture,
        LinuxSudo = cli.LinuxSudo,
        RvToolsFiles = [.. cli.RvToolsFiles],
    };

    /// <summary>Manually added systems: from the profile and from the command line (--target).</summary>
    public static List<string> ManualTargets(CustomerProfile profile, IEnumerable<string> cliTargets) => Merge(profile.ManualTargets, cliTargets);

    /// <summary>
    /// Discovery runs if the profile provides for it or the command line adds a range, and there is a range at all. Unlike
    /// without a profile, --target does not turn discovery off: it adds manually added systems.
    /// </summary>
    /// <param name="ranges">
    /// The ranges as entered (profile plus command line), before <see cref="RunPlanning.Validate"/>: for a pure localhost run
    /// the check adds 127.0.0.1 as the target range; no discovery is done in it (otherwise the same machine would be in the run
    /// twice), and it does not belong in the profile either.
    /// </param>
    public static bool Discover(CustomerProfile profile, IReadOnlyCollection<string> ranges, IReadOnlyCollection<string> cliRanges) =>
        ranges.Count > 0 && (profile.UseDiscovery || cliRanges.Count > 0);

    /// <summary>
    /// Addresses deselected in the wizard. As there, deselection applies only to discovered devices: manually added systems and
    /// device list entries are an explicit choice and are read.
    /// </summary>
    public static List<string> Deselected(CustomerProfile profile, IReadOnlyCollection<string> manualTargets, ProjectDefinition project) =>
        profile.Deselected
            .Where(a => !manualTargets.Any(m => DeviceList.SameAddress(m, a)) && !project.NetworkDevices.Any(e => DeviceList.SameAddress(e.Address, a)))
            .ToList();

    /// <summary>Discovered ones without the deselected, plus the manually added systems (each address only once).</summary>
    public static IReadOnlyList<Target> Targets(IReadOnlyList<Target> discovered, IReadOnlyCollection<string> manualTargets, IReadOnlyCollection<string> deselected)
    {
        var list = discovered.Where(t => !deselected.Any(d => DeviceList.SameAddress(d, t.Address))).ToList();
        foreach (var t in RunPlanning.ManualTargets(manualTargets))
            if (!list.Any(x => DeviceList.SameAddress(x.Address, t.Address))) list.Add(t);
        return list;
    }

    /// <summary>
    /// The project's device list plus the platforms chosen per device in the wizard – these only for devices that are read in
    /// this run (otherwise the list would bring a device that is no longer found back into the run), and as in the wizard only
    /// known platforms without port or identifier: from a changed file any device would otherwise silently become a firewall or
    /// controller with a freely chosen port, to which their keys would then go.
    /// </summary>
    public static List<NetworkDeviceEntry> Devices(ProjectDefinition project, CustomerProfile profile, IReadOnlyList<Target> targets) =>
    [
        .. project.NetworkDevices,
        .. profile.DevicePlatforms.Where(e => DeviceList.Ids.Contains(e.Platform.Trim(), StringComparer.OrdinalIgnoreCase)
                                              && targets.Any(t => DeviceList.SameAddress(t.Address, e.Address))
                                              && !project.NetworkDevices.Any(n => DeviceList.SameAddress(n.Address, e.Address))),
    ];

    /// <summary>
    /// Addresses of this run as in the wizard's device list: discovered (also deselected), manually added and those of the
    /// device list. Afterwards they count as known.
    /// </summary>
    public static List<string> Known(IReadOnlyList<Target> discovered, IReadOnlyCollection<string> manualTargets, ProjectDefinition project)
    {
        var known = new List<string>();
        foreach (var a in discovered.Select(t => t.Address).Concat(manualTargets).Concat(project.NetworkDevices.Select(e => e.Address)).Select(a => a.Trim()))
            if (!known.Any(k => DeviceList.SameAddress(k, a))) known.Add(a);
        return known;
    }

    /// <summary>Addresses the profile does not know yet (without a known list, i.e. with the first profile, nothing is
    /// "new").</summary>
    public static List<string> NewAddresses(CustomerProfile profile, IEnumerable<string> known) =>
        profile.KnownTargets.Count == 0
            ? []
            : known.Where(a => !profile.KnownTargets.Any(k => DeviceList.SameAddress(k, a))).ToList();

    /// <summary>
    /// Templates for devices in general and device-bound ones. Device-bound ones are not used without the wizard: a different
    /// device may meanwhile be at the same address, and nobody can mark devices here.
    /// </summary>
    public static (List<SavedCredential> Usable, List<SavedCredential> Bound) Templates(IEnumerable<SavedCredential> templates)
    {
        var usable = new List<SavedCredential>();
        var bound = new List<SavedCredential>();
        foreach (var t in templates) (t.RestrictTo is { Count: > 0 } ? bound : usable).Add(t);
        return (usable, bound);
    }

    /// <summary>
    /// Which vault entries are used: those not device-bound for which there is no profile of the same name yet (one from the
    /// command line applies to this run). The device-bound ones are only named.
    /// </summary>
    public static (List<VaultEntry> Use, List<string> Bound) FromVault(IEnumerable<VaultEntry> entries, IEnumerable<string> present)
    {
        var names = new HashSet<string>(present, StringComparer.OrdinalIgnoreCase);
        var use = new List<VaultEntry>();
        var bound = new List<string>();
        foreach (var e in entries)
        {
            if (e.Credential.RestrictTo is { Count: > 0 }) bound.Add(e.Credential.Name);
            else if (names.Add(e.Credential.Name)) use.Add(e);
        }
        return (use, bound);
    }

    /// <summary>
    /// Templates whose secret is prompted for: the usable ones without a profile of the same name. <paramref name="present"/>
    /// are the profiles already complete (command line and successfully taken from the vault); a vault entry that did not work
    /// does not count, its template is then prompted for.
    /// </summary>
    public static List<SavedCredential> ToPrompt(IEnumerable<SavedCredential> usable, IEnumerable<string> present)
    {
        var names = new HashSet<string>(present, StringComparer.OrdinalIgnoreCase);
        return usable.Where(t => !names.Contains(t.Name)).ToList();
    }

    /// <summary>
    /// Listed firewalls and Wi-Fi controllers that would not be read with these profiles (they are only read when listed and
    /// would otherwise be silently missing from the document).
    /// </summary>
    public static IEnumerable<string> UnreadListings(IReadOnlyList<NetworkDeviceEntry> devices, IReadOnlyList<CredentialProfile> profiles)
    {
        foreach (var entry in devices)
        {
            var name = Firewall.FirewallPlatforms.Parse(entry.Platform)?.Platform.Name ?? Wlan.WlanPlatforms.Parse(entry.Platform)?.Platform.Name;
            if (name is null) continue;
            var target = DeviceList.Apply([new Target { Address = entry.Address.Trim() }], [entry]);
            if (CollectorCatalog.Plan(target, profiles).Count == 0)
                yield return Tr($"{entry.Address} ({name}) is not read without a matching credential profile.");
        }
    }

    /// <summary>
    /// Templates for writing back: unlike in the wizard there is no "Remove" here, so all previous ones stay (also passed-over
    /// and device-bound ones); the profiles of this run are added or replace those of the same name.
    /// </summary>
    public static List<SavedCredential> MergeTemplates(IEnumerable<SavedCredential> existing, IEnumerable<CredentialProfile> used)
    {
        var result = existing.ToList();
        foreach (var p in used)
        {
            var saved = SavedCredential.From(p);
            var index = result.FindIndex(t => string.Equals(t.Name, p.Name, StringComparison.OrdinalIgnoreCase));
            // A profile of the same name without device binding does not replace a bound template: its addresses would
            // otherwise be lost.
            if (index >= 0 && result[index].RestrictTo is { Count: > 0 } && saved.RestrictTo is not { Count: > 0 }) continue;
            if (index >= 0) result[index] = saved;
            else result.Add(saved);
        }
        return result;
    }

    /// <summary>
    /// State for writing back into the profile (<see cref="CustomerProfiles.RecordRun"/>) as in the wizard: project details of
    /// this run including command-line additions. Deselection and platforms per device stay as chosen in the wizard (nobody
    /// chooses anew here).
    /// </summary>
    /// <param name="ranges">Ranges as entered (see <see cref="Discover"/>), not the project with 127.0.0.1 added.</param>
    /// <param name="known">Addresses of this run (<see cref="Known"/>).</param>
    public static CustomerProfile Snapshot(CustomerProfile profile, ProjectDefinition project, IReadOnlyCollection<string> ranges,
        IReadOnlyCollection<string> manualTargets, bool discover, IEnumerable<string> known, IEnumerable<CredentialProfile> used) => new()
    {
        Customer = profile.Customer,
        Ranges = [.. ranges],
        Exclusions = [.. project.Exclusions],
        ManualTargets = [.. manualTargets],
        UseDiscovery = profile.UseDiscovery || discover,
        NetworkDevices = [.. project.NetworkDevices],
        DnsServers = [.. project.DnsServers],
        Parallelism = project.Parallelism,
        ConnectionTimeoutSeconds = project.ConnectionTimeoutSeconds,
        CollectorTimeoutMinutes = project.CollectorTimeoutMinutes,
        Ups = project.Ups,
        Map = project.Map,
        DevicePlatforms = [.. profile.DevicePlatforms],
        Deselected = [.. profile.Deselected],
        KnownTargets = [.. known],
        Credentials = MergeTemplates(profile.Credentials, used),
    };

    private static bool SameSlot(NetworkDeviceEntry a, NetworkDeviceEntry b) =>
        DeviceList.SameAddress(a.Address, b.Address) && (Wlan.WlanPlatforms.Parse(a.Platform) is null) == (Wlan.WlanPlatforms.Parse(b.Platform) is null);

    private static List<string> Merge(IEnumerable<string> first, IEnumerable<string> second)
    {
        var result = new List<string>();
        foreach (var item in first.Concat(second).Select(s => s.Trim()).Where(s => s.Length > 0))
            if (!result.Contains(item, StringComparer.OrdinalIgnoreCase)) result.Add(item);
        return result;
    }
}
