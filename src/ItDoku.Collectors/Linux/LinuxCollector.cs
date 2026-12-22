using ItDoku.Collectors.Engine;
using ItDoku.Collectors.NetCli;
using ItDoku.Collectors.StorageCli;
using ItDoku.Collectors.Proxmox;
using ItDoku.Collectors.Vsphere;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Transports;
using ItDoku.Transports.Ssh;

namespace ItDoku.Collectors.Linux;

/// <summary>
/// Linux over SSH: a fixed, bundled script (Scripts/Linux.sh) via "sh -s", whose checksum is fixed here. Only profiles with the
/// purpose "Linux" (and SSH keys) go here, never those for "all systems": otherwise the Windows password would be sent to every
/// machine with port 22 open. Only where discovery has seen a Linux SSH banner; fixed targets (--target) have no detection and
/// get no profile.
/// </summary>
public sealed class LinuxCollector : ICollector
{
    /// <summary>
    /// SHA256 of the script as it is transferred. If the script changes, a test fails and the new value is deliberately entered
    /// here (a single place where every change stands out in review).
    /// </summary>
    public const string ScriptSha256 = "bce90b0d9f44e0bc8f258c020a5c53f8b214bc884e15fb2a80d7e15c9f07d871";

    public const int Port = 22;

    public string Name => "linux";
    public string DisplayName => "Linux";
    public CollectorCategory Category => CollectorCategory.Linux;
    public CredentialPurpose Purpose => CredentialPurpose.Linux;
    public IReadOnlySet<CredentialKind> CredentialKinds { get; } = new HashSet<CredentialKind> { CredentialKind.UserPassword, CredentialKind.SshKey };

    public bool AppliesTo(Target target) =>
        IsLinuxBanner(target.Fingerprint("ssh.banner"))
        && target.Kind is not (TargetKind.Windows or TargetKind.Bmc or TargetKind.NetworkDevice or TargetKind.Storage)
        // ESXi also has OpenSSH, but no POSIX environment for the script; the vSphere collector handles it.
        && !target.Fingerprints.ContainsKey(VsphereFingerprints.ApiType)
        // The Proxmox collector describes Proxmox nodes (otherwise the host would appear twice in the document and on the map).
        && !target.Fingerprints.ContainsKey(ProxmoxFingerprints.Server);

    /// <summary>Keys before passwords: on first contact (unverified server) a key discloses no secret.</summary>
    public IEnumerable<CredentialProfile> Order(IEnumerable<CredentialProfile> profiles) =>
        profiles.OrderBy(p => p.Kind == CredentialKind.SshKey ? 0 : 1);

    /// <inheritdoc />
    public bool StopAfterRejection => true;

    /// <summary>Only after SNMP: only then is it known whether there is a switch behind an OpenSSH banner (Aruba CX, Dell
    /// OS10).</summary>
    public string? RunsAfter => "snmp";

    /// <summary>Network devices and storage systems (list, SNMP, banner) get no Linux password; the SSH CLI reads them.
    /// Nimble reports an OpenSSH banner like a Linux server.</summary>
    public string? SkipReason(Target target, RunShared shared) =>
        NetPlatforms.Detect(target, shared.Published(NetPlatforms.SnmpPublishedKey)) is { } found
            ? Tr($"Network device ({found.Platform.Name}, source: {found.Source}): no Linux access; read only via the SSH CLI "
                 + $"(profile \"Network devices only\")")
            : StoragePlatforms.Detect(target, shared.Published(StoragePlatforms.SnmpPublishedKey)) is { } storage
                ? Tr($"Storage system ({storage.Platform.Name}, source: {storage.Source}): no Linux access; read only via the SSH CLI "
                     + $"(profile \"Storage systems only\")")
                : Firewall.FirewallPlatforms.DetectedBySnmp(target, shared.Published(Firewall.FirewallPlatforms.SnmpPublishedKey))
                    ? Tr("Firewall (detected via SNMP): no Linux access; firewalls are read only via their API (add it to the device "
                         + "list)")
                    : null;

    /// <summary>Only profiles explicitly created for Linux (see class description).</summary>
    public bool Accepts(CredentialProfile profile) => profile.Purpose == CredentialPurpose.Linux;

    /// <summary>
    /// OpenSSH, not the Windows edition. Not Dropbear: those are mostly routers, NAS and network devices (discovery classifies
    /// them that way), and the Linux password should not go there.
    /// </summary>
    internal static bool IsLinuxBanner(string? banner) =>
        banner is { Length: <= 255 }
        && banner.Contains("OpenSSH", StringComparison.OrdinalIgnoreCase) && !banner.Contains("for_Windows", StringComparison.OrdinalIgnoreCase);

    public async Task CollectAsync(CollectContext ctx, CancellationToken ct)
    {
        var credential = ctx.Credential ?? throw new InvalidOperationException(Tr("Linux needs a profile with the purpose \"Linux\"."));
        var script = RemoteScript.Load(CollectorsAssembly.Assembly, "Linux.sh");
        if (!string.Equals(script.ShellSha256, ScriptSha256, StringComparison.Ordinal))
            throw new ReadOnlyViolationException(Tr("The Linux script differs from the verified version; it is not executed."));

        ctx.Step(Tr("SSH connection"));
        using var ssh = await SafeSsh.ConnectAsync(ctx.Transport, ctx.Target.Address, Port, credential, [], ctx.Transport.SshHostKeys, ct)
            .ConfigureAwait(false);
        // An already known host key confirms the server; on first contact (TOFU) it is as unverified as a self-signed
        // certificate: the profile then does not count as confirmed.
        if (ssh.HostKeyKnown) ctx.MarkAuthenticated();
        else ctx.MarkLoginAccepted();

        ctx.Step(ctx.LinuxSudo ? Tr("Linux script (with sudo -n)") : Tr("Linux script"));
        var text = await ssh.RunScriptAsync(script, ct, ctx.LinuxSudo ? "sudo" : null).ConfigureAwait(false);
        var data = LinuxParser.Parse(text, DateTimeOffset.Now);
        ctx.Output.Data["linux"] = data;
        if (!LinuxParser.IsComplete(text))
        {
            ctx.Output.Warnings.Add(Tr("Output of the Linux script is incomplete (time limit or abort on the server)."));
            ctx.Output.Status = CollectStatus.Partial;
        }
    }
}
