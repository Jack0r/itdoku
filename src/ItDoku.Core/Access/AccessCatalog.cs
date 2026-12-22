using ItDoku.Core.Model;

namespace ItDoku.Core.Access;

/// <summary>Why a query failed, as far as a remedy can be derived from it (stored in the raw data).</summary>
public enum CollectProblem
{
    /// <summary>Logon rejected (user, password, key or approval on the device).</summary>
    Rejected,
    /// <summary>Logged on, but without permissions.</summary>
    AccessDenied,
    /// <summary>No profile was suitable (e.g. two-factor account, key for a different API).</summary>
    NotSuitable,
    /// <summary>No connection or a connection timeout.</summary>
    Unreachable,
    /// <summary>Time limit per system exceeded.</summary>
    TimeLimit,
    /// <summary>Certificate or SSH host key differs from the saved one.</summary>
    IdentityChanged,
}

/// <summary>
/// One "Accounts and permissions" entry: which account a system needs, how to set it up and what helps in case of rejection or
/// missing permissions. <see cref="Setup"/> appears verbatim in the data sheet (a test keeps the two identical).
/// </summary>
/// <param name="Account">Short description of the account for the list ("needs: …") and the form.</param>
/// <param name="Purpose">Purpose of the profile; null if the kind determines it (token, SNMP).</param>
/// <param name="Platforms">Platform IDs (device list) the entry applies to; empty means "per collector".</param>
/// <param name="Collectors">Collector names whose queries this entry explains.</param>
/// <param name="Rejected">Additional hint if the logon is rejected.</param>
/// <param name="Denied">Hint if permissions are missing; otherwise <paramref name="Account"/> applies.</param>
/// <param name="OnlyOwnPurpose">An "All systems" profile does not go here (vCenter requires the purpose
/// "Virtualization").</param>
public sealed record AccessGuide(
    string Key, string Title, string Account, CredentialPurpose? Purpose, CredentialKind[] Kinds,
    string[] Platforms, string[] Collectors, string? Ports, string? Rejected, string? Denied, string Setup, bool OnlyOwnPurpose = false);

/// <summary>A remedy and the queries it applies to.</summary>
public sealed record AccessFix(string Text, string Affected);

/// <summary>
/// One place for role, permissions, setup and remedy per system: the "needs: …" hint in the device list, hints in the form, the
/// "Remedy" column in the query log and the list in the results step all read from here.
/// </summary>
public static partial class AccessCatalog
{
    public static AccessGuide? ByKey(string? key) => key is null ? null : All.FirstOrDefault(g => g.Key == key);

    /// <summary>Entry for a platform of the device list (e.g. "fortigate"), otherwise null.</summary>
    public static AccessGuide? ForPlatform(string? platform) =>
        platform is null ? null : All.FirstOrDefault(g => g.Platforms.Contains(platform, StringComparer.OrdinalIgnoreCase));

    /// <summary>
    /// Entry for a query: the collector's only one, otherwise the one with a matching platform, otherwise the general one
    /// (without platforms). Without a matching entry null: a guessed entry (e.g. FortiGate for an unknown firewall) would give
    /// a wrong remedy.
    /// </summary>
    public static AccessGuide? Find(string collector, string? platform)
    {
        var candidates = All.Where(g => g.Collectors.Contains(collector)).ToList();
        if (candidates.Count == 1) return candidates[0];
        return candidates.FirstOrDefault(g => platform is not null && g.Platforms.Contains(platform, StringComparer.OrdinalIgnoreCase))
               ?? candidates.FirstOrDefault(g => g.Platforms.Length == 0);
    }

    /// <summary>Setup as running text for the user interface (without the data sheet's Markdown formatting).</summary>
    public static string PlainSetup(AccessGuide guide) =>
        guide.Setup.Replace("`", "", StringComparison.Ordinal).Replace("**", "", StringComparison.Ordinal);

    /// <summary>What the system needs, in one line: account and, where it matters, the purpose of the profile.</summary>
    public static string Need(AccessGuide guide) =>
        // For Windows "All systems" is enough too; there the purpose would only be ballast.
        guide.Purpose is { } p && p != CredentialPurpose.Windows ? Tr($"{guide.Account}, purpose \"{CredentialPurposes.Label(p)}\"") : guide.Account;

    /// <summary>Remedy for a failed query; null if the kind of error suggests nothing specific.</summary>
    public static string? Fix(CollectorOutput output) =>
        output.Status is CollectStatus.Failed or CollectStatus.Skipped && output.Problem is { } problem ? Fix(problem, ByKey(output.AccessGuide)) : null;

    /// <summary>
    /// Remedies of a run for the results step: the same remedy once, with the affected queries ("system (area)", at most
    /// <paramref name="maxAffected"/>, then "and n more"), sorted by system.
    /// </summary>
    public static IReadOnlyList<AccessFix> Fixes(IEnumerable<CollectorOutput> outputs, int maxAffected = 8) =>
        [.. outputs.OrderBy(o => o.HostName ?? o.Target, StringComparer.OrdinalIgnoreCase)
            .Select(o => (Output: o, Fix: Fix(o)))
            .Where(x => x.Fix is not null)
            .GroupBy(x => x.Fix!)
            .Select(g =>
            {
                var affected = g.Select(x => $"{x.Output.HostName ?? x.Output.Target} ({x.Output.Collector})").Distinct().ToList();
                var text = string.Join(", ", affected.Take(maxAffected));
                return new AccessFix(g.Key, affected.Count > maxAffected ? Tr($"{text} and {affected.Count - maxAffected} more") : text);
            })];

    public static string Fix(CollectProblem problem, AccessGuide? guide) => problem switch
    {
        // If the entry has its own text (SNMP, token, key), "user and password" does not fit.
        CollectProblem.Rejected => guide is null
            ? Tr("Check user and password (or key).")
            : Tr($"{guide.Rejected ?? Tr("Check user and password (or key).")} Required: {Need(guide)}."),
        CollectProblem.AccessDenied => guide is null
            ? Tr("Give the account read permissions on the system.")
            : guide.Denied ?? Tr($"Give the account the required role: {guide.Account}."),
        CollectProblem.NotSuitable => guide is null
            ? Tr("Create a suitable profile.")
            : Tr($"Create a suitable profile: {Need(guide)}."),
        CollectProblem.Unreachable => guide?.Ports is { } ports
            ? Tr($"Check reachability and the firewall between this computer and the system (ports {ports}).")
            : Tr("Check reachability and the firewall between this computer and the system."),
        CollectProblem.TimeLimit => Tr("The system responds slowly: in the Project step, increase the \"Time limit per system\" "
                                       + "under \"Advanced\"."),
        CollectProblem.IdentityChanged => Tr("Certificate or SSH host key has changed. If this is intended (e.g. new certificate), "
                                             + "forget the entry under \"Stored certificates and SSH host keys\" in the Project step "
                                             + "under \"Advanced\" (or itdoku-cli forget); otherwise clarify the cause."),
        _ => "",
    };

    /// <summary>
    /// Entries a new profile fits: same kind, matching purpose ("All systems" applies to Windows, BMC and ESXi, not to
    /// vCenter), for API keys only the selected platform.
    /// </summary>
    public static IReadOnlyList<AccessGuide> ForProfile(CredentialKind kind, CredentialPurpose purpose, string? platform = null) =>
        All.Where(g => g.Kinds.Contains(kind)
                       && (g.Purpose is null || g.Purpose == purpose
                           || (purpose == CredentialPurpose.All && !g.OnlyOwnPurpose && g.Purpose is CredentialPurpose.Windows or CredentialPurpose.Bmc or CredentialPurpose.Virtualization))
                       && (platform is null || g.Platforms.Contains(platform, StringComparer.OrdinalIgnoreCase)))
           .ToList();

    /// <summary>Rules of a profile kind: where the profile goes and what to consider (hints in the form).</summary>
    public static IReadOnlyList<string> KindNotes(CredentialKind kind, CredentialPurpose purpose) => kind switch
    {
        CredentialKind.UserPassword => purpose == CredentialPurpose.Network ? [PasswordNote, NetworkNote] : [PasswordNote],
        CredentialKind.SshKey => purpose == CredentialPurpose.Network ? [SshKeyNote, NetworkNote] : [SshKeyNote],
        CredentialKind.ApiKey => [Tr("The key only goes to devices for which the matching platform is selected in the list (or that "
                                     + "are entered under \"Advanced\", e.g. 10.0.0.1=fortigate), only via HTTPS and only with fixed "
                                     + "read requests. Create a key with read permissions only.")],
        CredentialKind.ApiToken => [Tr("The token only goes to systems that present themselves as Proxmox VE during discovery (port "
                                       + "8006). A device on the network can fake this, so create a token that may only read: user "
                                       + "(e.g. itdoku@pve) with the PVEAuditor role on \"/\", token with privilege separation and the "
                                       + "same role on the token.")],
        CredentialKind.SnmpV3 => [Tr($"{SnmpNote} Create a v3 user with read permissions (read view) and authPriv on the device.")],
        CredentialKind.SnmpCommunity => [SnmpNote],
        _ => [],
    };

    private static string SnmpNote => Tr("SNMP profiles only go to network devices and systems that discovery has not identified as Windows, hypervisor or "
           + "management board, SNMPv3 before SNMPv2c. Read only (GET).");

    private static string PasswordNote => Tr("Set accounts without a domain (e.g. root) to the purpose of their system: if rejected on Windows servers, they would be "
           + "disabled for the whole run. Set Linux accounts to \"Linux only (SSH)\" and switch accounts to \"Network devices only "
           + "(SSH)\"; \"All systems\" never goes out via SSH. Only accounts with a domain and the purpose \"Virtualization only\" go "
           + "to vCenter, only accounts without a domain to ESXi and management boards. Passwords for storage systems only go to "
           + "entered systems or to systems detected via SNMP with a host key from an earlier run, for firewalls and WLAN controllers "
           + "only to devices with a selected platform.");

    private static string SshKeyNote => Tr("SSH profiles for Linux only go to systems that discovery found with a Linux SSH banner, those for network devices only "
           + "to detected switches and routers, those for storage systems only to entered systems or systems detected via SNMP. On "
           + "first contact the host key is saved (per customer); a different key later aborts. A key is safer than a password: on "
           + "first contact the server is not yet confirmed.");

    private static string NetworkNote => Tr("Network devices: only switches and routers with a selected platform, or those that SNMP or their SSH banner identify. "
           + "ITDoku sends only fixed show/display commands. Preferably use an account that may already read the configuration (e.g. "
           + "privilege 15 or a read-only role). The enable password only goes to devices with a selected platform or those whose host "
           + "key is known from an earlier run, at most once per connection, and after two rejections to no further device.");
}
