using ItDoku.Collectors.ActiveDirectory;
using ItDoku.Collectors.Linux;
using ItDoku.Collectors.NetCli;
using ItDoku.Collectors.StorageCli;
using ItDoku.Collectors.Proxmox;
using ItDoku.Collectors.Redfish;
using ItDoku.Collectors.Snmp;
using ItDoku.Collectors.Veeam;
using ItDoku.Collectors.Vsphere;
using ItDoku.Collectors.Windows;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Transports.Ssh;

namespace ItDoku.Collectors.Engine;

/// <summary>All available collectors and their assignment to targets and credential profiles.</summary>
public static class CollectorCatalog
{
    public static IReadOnlyList<ICollector> All { get; } = [new WindowsCollector(), new AdCollector(), new VeeamCollector(), new RedfishCollector(), new VcenterCollector(), new EsxiCollector(), new ProxmoxCollector(), new SnmpCollector(), new LinuxCollector(), new NetCliCollector(), new StorageCliCollector(), new StorageApi.StorageApiCollector(), new Firewall.FirewallCollector(), new Wlan.WlanCollector()];

    /// <summary>
    /// Whether a profile may go to this collector (and this target): matching kind, matching purpose, accepted by the collector
    /// and on domain controllers only as a domain account. Without a target: whether it could go to any target of this
    /// collector.
    /// </summary>
    public static bool Fits(ICollector collector, CredentialProfile profile, Target? target = null) =>
        collector.CredentialKinds.Contains(profile.Kind)
        && (profile.Purpose == CredentialPurpose.All || profile.Purpose == collector.Purpose)
        && collector.Accepts(profile)
        && (target is null || collector.Accepts(profile, target) && profile.AppliesTo(target.Address))
        // A DC has no local accounts: "admin" or ".\admin" would hit the domain account of the same name there (failed attempt,
        // possibly lockout) and disable the profile for the servers it was meant for. Applies to every collector on the DC
        // except
        // Wi-Fi controllers: the controller manages its accounts itself (self-hosted often on the only server, i.e. the DC).
        && !(target is not null && IsDomainController(target) && profile.Kind == CredentialKind.UserPassword && !CollectionRunner.IsDomainAccount(profile)
             && collector.Purpose != CredentialPurpose.Wlan);

    /// <summary>Kerberos (88) and LDAP (389) open. Without discovery the ports are unknown; the rule then does not
    /// apply.</summary>
    public static bool IsDomainController(Target target) => target.OpenPorts.Contains(88) && target.OpenPorts.Contains(389);

    /// <summary>
    /// Whether a profile would be used anywhere at all (e.g. not for a domain account for BMCs only).
    /// Wizard and command line reject such profiles instead of silently falling back to the signed-in account.
    /// </summary>
    public static bool IsUsable(CredentialProfile profile) => All.Any(c => Fits(c, profile));

    /// <summary>
    /// Check when creating a profile (wizard and command line): error text or null. A vSphere SSO account (default domain
    /// vsphere.local) with a different purpose would only go to Windows, be rejected there and disabled.
    /// </summary>
    public static string? ProfileProblem(CredentialProfile profile)
    {
        if (profile.Kind is CredentialKind.SnmpV3 or CredentialKind.SnmpCommunity)
            return SnmpProfiles.Problem(profile) ?? (IsUsable(profile) ? null : UnusableProfileText(profile.Purpose));
        if (profile.HasEnableSecret && profile.Purpose != CredentialPurpose.Network)
            return Tr("An enable password exists only for profiles for network devices.");
        if (profile.HasEnableSecret && !DeviceShell.IsSendableSecret(profile.RevealEnableSecret()))
            return Tr("The enable password may only contain printable ASCII characters (no umlauts, no line breaks).");
        if (profile.Kind == CredentialKind.SshKey)
        {
            if (profile.Purpose is not (CredentialPurpose.Linux or CredentialPurpose.Network or CredentialPurpose.Storage))
                return Tr("SSH keys are only sent to Linux, network devices or storage systems (purpose \"Linux only\", \"Network "
                          + "devices only\" or \"Storage systems only\").");
            if (string.IsNullOrWhiteSpace(profile.UserName)) return Tr("User for the SSH key is missing.");
            // As with RVTools: merely checking a file on the network would be a logon without a target range check. A
            // link on the way (junction, symbolic link) can also point to a share; since the vault the path is
            // checked even without the technician doing anything (on opening).
            if (profile.KeyFile is not null && !LocalPaths.IsLocal(profile.KeyFile))
                return Tr("The SSH key file is on the network or behind a link (share, network drive, junction). Copy it locally or "
                          + "to the USB stick first.");
            if (profile.KeyFile is null || !File.Exists(profile.KeyFile)) return Tr($"SSH key file not found: {profile.KeyFile}");
            return null;
        }
        if (profile.Purpose == CredentialPurpose.Wlan)
        {
            if (profile.Kind is not (CredentialKind.ApiKey or CredentialKind.UserPassword))
                return Tr("WLAN controller profiles are an API key or user and password.");
            if (profile.Kind == CredentialKind.ApiKey && Wlan.WlanPlatforms.KeyPlatform(profile) is null)
                return Tr($"Which WLAN controller is the key for? Possible: "
                          + $"{string.Join(", ", Wlan.WlanPlatforms.KeyPlatforms.Select(p => p.Id))}.");
            // A key by the rules of its platform; user and password (UniFi, Aruba) by the same rules.
            return Wlan.WlanPlatforms.KeyPlatform(profile)?.Api == Transports.Http.WlanApiKind.Omada
                ? Transports.Http.SafeOmadaApi.SecretProblem(profile)
                : Transports.Http.SafeUniFiApi.SecretProblem(profile);
        }
        if (profile.Kind == CredentialKind.ApiKey || profile.Purpose == CredentialPurpose.Firewall)
        {
            if (profile.Kind is not (CredentialKind.ApiKey or CredentialKind.UserPassword))
                return Tr("Firewall profiles are an API key (FortiGate, Palo Alto) or user and password (Sophos).");
            if (profile.Purpose != CredentialPurpose.Firewall)
                return Tr("API keys are only sent to listed firewalls or WLAN controllers (purpose \"Firewalls only (API)\" or "
                          + "\"WLAN controllers only (API)\").");
            if (profile.Kind == CredentialKind.ApiKey && Firewall.FirewallPlatforms.KeyPlatform(profile) is null)
                return Tr($"Which firewall is the key for? Possible: "
                          + $"{string.Join(", ", Firewall.FirewallPlatforms.KeyPlatforms.Select(p => p.Id))}.");
            if (profile.Kind == CredentialKind.UserPassword && (string.IsNullOrWhiteSpace(profile.UserName) || profile.UserName.Any(char.IsControl)))
                return Tr("User for the firewall is missing or contains control characters.");
            // Without a secret (command line before the prompt) only kind and purpose; with a secret the same check as on
            // connecting.
            return profile.Secret is null ? null : Transports.Http.SafeFirewallApi.SecretProblem(profile.RevealSecret());
        }
        if (profile.Kind == CredentialKind.ApiToken)
            return ProxmoxTokens.IdProblem(profile.UserName) ?? (IsUsable(profile) ? null : UnusableProfileText(profile.Purpose));
        var user = profile.UserName?.Trim() ?? "";
        if ((user.EndsWith("@vsphere.local", StringComparison.OrdinalIgnoreCase) || user.StartsWith(@"vsphere.local\", StringComparison.OrdinalIgnoreCase))
            && profile.Purpose != CredentialPurpose.Virtualization)
            return Tr("Create vSphere accounts (…@vsphere.local) with the purpose \"Virtualization only\": only then are they sent "
                      + "to the vCenter, and Windows servers do not try them.");
        return IsUsable(profile) ? null : UnusableProfileText(profile.Purpose);
    }

    /// <summary>Error text for a profile that does not satisfy <see cref="IsUsable"/>, depending on the chosen
    /// purpose.</summary>
    public static string UnusableProfileText(CredentialPurpose purpose) => purpose switch
    {
        CredentialPurpose.Bmc => Tr("This profile would not be used anywhere: domain accounts and local Windows accounts (.\\name) "
                                    + "are never sent to management boards."),
        CredentialPurpose.Virtualization => Tr("This profile would not be used anywhere: local Windows accounts (.\\name) are never "
                                               + "sent to vCenter or ESXi."),
        _ => Tr("This profile would not be used anywhere."),
    };

    /// <summary>
    /// Plans the jobs: per target every matching collector, with all profiles of a matching kind in the order set by the
    /// technician. If a profile restricted to certain devices matches, only the restricted ones go to this target (exception
    /// per device): a general profile with another password would otherwise be rejected there first, disabled for the whole run
    /// and count as a failed attempt at the customer.
    /// </summary>
    public static IReadOnlyList<CollectJob> Plan(IEnumerable<Target> targets, IReadOnlyList<CredentialProfile> profiles, IEnumerable<ICollector>? collectors = null)
    {
        var list = (collectors ?? All).ToArray();
        var jobs = new List<CollectJob>();
        // Query targets entered twice only once (otherwise duplicate logons and raw data).
        foreach (var target in targets.Where(t => !t.Excluded).DistinctBy(t => t.Address.Trim(), StringComparer.OrdinalIgnoreCase))
        {
            foreach (var c in list.Where(c => c.AppliesTo(target)))
            {
                var fitting = profiles.Where(p => Fits(c, p, target)).ToArray();
                if (fitting.Any(p => p.RestrictTo is not null)) fitting = fitting.Where(p => p.RestrictTo is not null).ToArray();
                IReadOnlyList<CredentialProfile?> creds = c.Order(fitting).ToArray();
                // Windows without its own profile: use the signed-in account (Kerberos).
                if (creds.Count == 0 && c.CredentialKinds.Contains(CredentialKind.CurrentUser)) creds = [null];
                if (creds.Count == 0) continue;
                jobs.Add(new CollectJob(target, c, creds));
            }
        }
        return jobs;
    }
}
