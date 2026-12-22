using System.Text.RegularExpressions;
using ItDoku.Collectors.Discovery;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Core.Scope;
using ItDoku.Transports;

namespace ItDoku.Collectors.Engine;

/// <summary>
/// Rules for a run that UI and command line must apply in the same way (one place, so that the two do not diverge).
/// </summary>
public static class RunPlanning
{
    /// <summary>Default output folder: next to the program (portable, e.g. on the USB stick).</summary>
    public static string DefaultOutputDirectory => Path.Combine(AppContext.BaseDirectory, "Output");

    /// <summary>
    /// Checks the project details and adds the target range for pure localhost runs.
    /// Returns the error messages (empty = fine); does not throw, so that the UI can show them.
    /// </summary>
    public static IReadOnlyList<string> Validate(ProjectDefinition project, IReadOnlyCollection<string> manualTargets)
    {
        var errors = new List<string>();
        if (string.IsNullOrWhiteSpace(project.Customer))
            errors.Add(Tr("Customer name is missing."));
        if (string.IsNullOrWhiteSpace(project.OutputDirectory))
            errors.Add(Tr("Output folder is missing."));

        var rangesValid = true;
        foreach (var text in project.Ranges.Concat(project.Exclusions))
        {
            try
            {
                IpRange.Parse(text);
            }
            catch (FormatException ex)
            {
                errors.Add(ex.Message);
                rangesValid = false;
            }
        }

        foreach (var file in project.RvToolsFiles)
        {
            if (!string.Equals(Path.GetExtension(file), ".xlsx", StringComparison.OrdinalIgnoreCase))
                errors.Add(Tr($"The RVTools export must be an .xlsx file: {Path.GetFileName(file)}"));
            else if (IsNetworkPath(file))
                errors.Add(Tr($"The RVTools export is on the network (share or network drive): {Path.GetFileName(file)}. Copy it "
                              + $"locally or to the USB stick first."));
            else if (!File.Exists(file))
                errors.Add(Tr($"RVTools export not found: {Path.GetFileName(file)}"));
        }

        // Import only: no target range and no system needed, there is then no connection.
        var importOnly = project.RvToolsFiles.Count > 0 && manualTargets.Count == 0;
        if (project.Ranges.Count == 0 && !importOnly)
        {
            // Without a target range only the own machine is allowed; anything else would be unchecked.
            if (manualTargets.Count == 0 || manualTargets.Any(t => !IsAllowedWithoutRange(t)))
                errors.Add(Tr("Specify at least one target range (e.g. 10.0.0.0/24). Without a range, only this computer (localhost) "
                              + "is possible."));
            else
                project.Ranges.Add("127.0.0.1");
        }

        // DNS servers must be IP addresses in the target range; with faulty ranges this could not be checked.
        if (project.DnsServers.Count > 0 && rangesValid && !importOnly)
            errors.AddRange(DnsNames.Usable(ScopePolicy.Parse(project.Ranges, project.Exclusions, project.AllowPublicRanges), project.DnsServers).Problems);

        if (project.Parallelism is < 1 or > 64)
            errors.Add(Tr("Concurrent queries: 1 to 64."));
        if (project.ConnectionTimeoutSeconds is < 1 or > 600)
            errors.Add(Tr("Time limit per connection: 1 to 600 seconds."));
        if (project.CollectorTimeoutMinutes is < 1 or > 240)
            errors.Add(Tr("Time limit per system: 1 to 240 minutes."));
        errors.AddRange(project.Ups.Problems());
        errors.AddRange(project.Map.Problems());
        foreach (var entry in project.NetworkDevices)
            if (DeviceList.EntryProblem(entry.Address, entry.Platform) is { } deviceProblem)
                errors.Add(deviceProblem);
        // A Wi-Fi controller entry does not change the target kind and may stand next to another entry of the same address
        // (e.g. Cisco 9800: network device and controller); otherwise one entry per address.
        if (project.NetworkDevices.GroupBy(e => (e.Address.Trim().ToUpperInvariant(), Wlan.WlanPlatforms.Parse(e.Platform) is not null))
                .FirstOrDefault(g => g.Count() > 1) is { } twice)
            errors.Add(Tr($"Device {twice.First().Address.Trim()} is listed twice."));
        return errors;
    }

    /// <summary>
    /// Command-line hints: listed firewalls and Wi-Fi controllers for which no profile is given (they would otherwise be
    /// silently missing from the document). keyPlatforms: platforms with an API key (--firewall-key, --wlan-key); userPurpose:
    /// purpose of --user, null without.
    /// </summary>
    public static IEnumerable<string> ListingsWithoutProfile(IEnumerable<NetworkDeviceEntry> entries, IReadOnlyCollection<string> keyPlatforms,
        CredentialPurpose? userPurpose, string? userName = null)
    {
        foreach (var entry in entries)
        {
            if (Firewall.FirewallPlatforms.Parse(entry.Platform) is { } fw)
            {
                var key = fw.Platform.CredentialKind == CredentialKind.ApiKey;
                if (key ? !keyPlatforms.Contains(fw.Platform.Id) : userPurpose != CredentialPurpose.Firewall)
                    yield return Tr($"{entry.Address} ({fw.Platform.Name}) is not read without a matching profile ({(key ? $"--firewall-key {fw.Platform.Id}" : Tr("--user with --purpose firewall"))}).");
            }
            else if (Wlan.WlanPlatforms.Parse(entry.Platform) is { } wl && !keyPlatforms.Contains(wl.Platform.Id))
            {
                // Not every controller accepts both: Omada only keys or client ID:secret, Aruba only user and password.
                var password = wl.Platform.CredentialKinds.Contains(CredentialKind.UserPassword);
                var key = wl.Platform.CredentialKinds.Contains(CredentialKind.ApiKey);
                if (!password || userPurpose != CredentialPurpose.Wlan)
                    yield return Tr($"{entry.Address} ({wl.Platform.Name}) is not read without a matching profile ({string.Join(Tr(" or "), new[] { key ? $"--wlan-key {wl.Platform.Id}" : null, password ? Tr("--user with --purpose wlan") : null }.OfType<string>())}).");
                // The 9800 only gets users that Basic transmits cleanly; otherwise it would be silently missing.
                else if (wl.Platform.Api == Transports.Http.WlanApiKind.CiscoRestconf && Transports.Http.SafeCiscoRestconfApi.UserProblem(userName) is { } problem)
                    yield return Tr($"{entry.Address} ({wl.Platform.Name}) is not read with this profile: {problem}");
            }
        }
    }

    /// <summary>
    /// "address=platform" list (lines, commas, semicolons, spaces) into entries. Entries without "=" yield an empty platform,
    /// which <see cref="Validate"/> reports as an error.
    /// </summary>
    public static List<NetworkDeviceEntry> ParseNetworkDevices(string? text) =>
        SplitList(Regex.Replace(text ?? "", @"[ \t]*=[ \t]*", "=")).Select(e =>
        {
            var at = e.IndexOf('=', StringComparison.Ordinal);
            return at < 0 ? new NetworkDeviceEntry(e, "") : new NetworkDeviceEntry(e[..at].Trim(), PlatformText(e[(at + 1)..].Trim()));
        }).ToList();

    /// <summary>Platform and port in lower case; a controller identifier after "@" (Omada ID) stays as it is.</summary>
    private static string PlatformText(string platform)
    {
        var at = platform.IndexOf('@', StringComparison.Ordinal);
        return at < 0 ? platform.ToLowerInvariant() : platform[..at].ToLowerInvariant() + platform[at..];
    }

    /// <summary>
    /// Manually entered targets (name or IP). Without discovery we only know that it is meant to be Windows (the only collector
    /// so far); the target range is checked on connecting.
    /// </summary>
    public static IReadOnlyList<Target> ManualTargets(IEnumerable<string> entries) =>
        entries.Select(e => e.Trim())
            .Where(e => e.Length > 0)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Select(e => new Target { Address = e, Kind = TargetKind.Windows })
            .ToArray();

    /// <summary>
    /// Share, device path or mapped network drive: merely checking the file would be a connection (with the operator's logon)
    /// without a target range check.
    /// </summary>
    public static bool IsNetworkPath(string path) => LocalPaths.IsNetworkPath(path);

    /// <summary>Target that is allowed even without a target range: only the own machine.</summary>
    public static bool IsAllowedWithoutRange(string target) => ScopedResolver.IsLocalName(target.Trim());

    /// <summary>
    /// Multi-line input (lines, commas, semicolons, spaces) into individual entries.
    /// "10.0.0.5 - 10.0.0.40" stays one range (spaces around the hyphen are removed).
    /// </summary>
    public static List<string> SplitList(string? text) =>
        Regex.Replace(text ?? "", @"[ \t]*-[ \t]*", "-")
            .Split(['\r', '\n', ',', ';', ' ', '\t'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
}
