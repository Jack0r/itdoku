using System.Text.Json.Nodes;
using ItDoku.Collectors.Engine;
using ItDoku.Collectors.Proxmox;
using ItDoku.Collectors.Vsphere;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Transports;
using ItDoku.Transports.Ssh;

namespace ItDoku.Collectors.NetCli;

/// <summary>
/// Switches and routers via SSH CLI (Cisco IOS/IOS-XE, Aruba CX, ProCurve/ArubaOS-Switch, HPE Comware, Dell OS10).
/// Only profiles with the purpose "Network devices only (SSH)". The project list, SNMP or an unambiguous SSH banner decides
/// which platform a target has; without a match the target is not contacted. Only the fixed commands of the platform are sent
/// (<see cref="NetPlatform.Commands"/>); the configuration is redacted immediately (<see cref="ConfigRedactor"/>).
/// </summary>
public sealed class NetCliCollector : ICollector
{
    public const int Port = 22;

    public string Name => "netcli";
    public string DisplayName => Tr("Network device (SSH CLI)");
    public CollectorCategory Category => CollectorCategory.Network;
    public CredentialPurpose Purpose => CredentialPurpose.Network;
    public IReadOnlySet<CredentialKind> CredentialKinds { get; } = new HashSet<CredentialKind> { CredentialKind.UserPassword, CredentialKind.SshKey };

    public bool AppliesTo(Target target) =>
        (target.Fingerprint("ssh.banner") is { } banner && !banner.Contains("for_Windows", StringComparison.OrdinalIgnoreCase)
         || target.Fingerprint(NetPlatforms.ListedFingerprint) is not null)
        && target.Kind is not (TargetKind.Windows or TargetKind.Bmc or TargetKind.Hypervisor)
        && !target.Fingerprints.ContainsKey(VsphereFingerprints.ApiType)
        && !target.Fingerprints.ContainsKey(ProxmoxFingerprints.Server);

    /// <summary>Only profiles explicitly created for network devices (no "all systems", no Linux profile).</summary>
    public bool Accepts(CredentialProfile profile) => profile.Purpose == CredentialPurpose.Network;

    /// <summary>Keys before passwords (as for Linux).</summary>
    public IEnumerable<CredentialProfile> Order(IEnumerable<CredentialProfile> profiles) =>
        profiles.OrderBy(p => p.Kind == CredentialKind.SshKey ? 0 : 1);

    /// <summary>TACACS+/RADIUS lock accounts like a server: after a rejection, no further profile on this device.</summary>
    public bool StopAfterRejection => true;

    /// <summary>After SNMP: its identifier decides the platform of devices without an unambiguous banner.</summary>
    public string? RunsAfter => "snmp";

    public string? SkipReason(Target target, RunShared shared) =>
        target.Fingerprint(Firewall.FirewallPlatforms.ListedFingerprint) is not null
            ? Tr("listed as a firewall (read via its API)")
            : target.Fingerprint(NetPlatforms.ListedFingerprint) is null
        && StorageCli.StoragePlatforms.Detect(target, shared.Published(StorageCli.StoragePlatforms.SnmpPublishedKey)) is { } storage
            ? Tr($"Storage system ({storage.Platform.Name}): read via the storage CLI")
            : NetPlatforms.Detect(target, shared.Published(NetPlatforms.SnmpPublishedKey)) is null
                ? Tr("no supported network device detected (project list, SNMP or SSH banner)")
                : null;

    public async Task CollectAsync(CollectContext ctx, CancellationToken ct)
    {
        var credential = ctx.Credential ?? throw new InvalidOperationException(Tr("Network devices need a profile with the purpose \"Network "
                                                                         + "devices only\"."));
        var (platform, source) = NetPlatforms.Detect(ctx.Target, ctx.Published(NetPlatforms.SnmpPublishedKey))
                                 ?? throw new InvalidOperationException(Tr("Platform not detected"));
        ctx.Step(Tr($"SSH connection ({platform.Name})"));
        using var ssh = await SafeSsh.ConnectAsync(ctx.Transport, ctx.Target.Address, Port, credential,
            SshCommandPolicy.Compile(platform.AllowPatterns), ctx.Transport.SshHostKeys, ct).ConfigureAwait(false);
        if (ssh.HostKeyKnown) ctx.MarkAuthenticated();
        else ctx.MarkLoginAccepted();

        // The enable password only goes to devices that are listed or whose host key is known from an earlier run: the device
        // itself supplies banner and SNMP identifier, so a fake "Cisco" would otherwise get it on first contact.
        var enableTrusted = source == NetPlatforms.SourceListed || ssh.HostKeyKnown;
        await ReadAsync(ctx, platform, source, credential, enableTrusted, ssh.HostKeyFingerprint ?? "", c => ssh.OpenDeviceShellAsync(c), ct).ConfigureAwait(false);
    }

    /// <summary>At most this many rejected enable attempts per profile and run (TACACS+/RADIUS count failed attempts, lock,
    /// raise alarms).</summary>
    internal const int MaxEnableRejections = 2;

    internal const string EnableRejectedKey = "netcli.enable-rejected";

    /// <summary>Everything after logon: shell, enable, commands, configuration. A separate method so that tests can simulate a
    /// device.</summary>
    /// <param name="enableTrusted">Whether the enable password may go to this device (listed or host key known).</param>
    /// <param name="hostKey">Fingerprint of the host key: the same serial number alone does not make two addresses one
    /// device.</param>
    internal static async Task ReadAsync(CollectContext ctx, NetPlatform platform, string source, CredentialProfile credential, bool enableTrusted,
        string hostKey, Func<CancellationToken, Task<DeviceShell>> openShell, CancellationToken ct)
    {
        var shell = await openShell(ct).ConfigureAwait(false);
        try
        {
            string enable;
            var rejections = ctx.Published(EnableRejectedKey).Keys.Count(k => k.EndsWith("|" + credential.Name, StringComparison.Ordinal));
            if (shell.Privileged || platform.Id == NetPlatforms.Comware) enable = Tr("not needed");
            else if (!platform.SupportsEnable || !credential.HasEnableSecret) enable = Tr("not used");
            else if (!enableTrusted)
            {
                enable = Tr("not sent");
                ctx.Output.Warnings.Add(Tr("enable password not sent: device detected only via SSH banner or SNMP and the host key "
                                           + "is new. Add the device to the list of network devices or repeat the run (the host key is "
                                           + "then known)."));
            }
            else if (rejections >= MaxEnableRejections)
            {
                enable = Tr("not attempted");
                ctx.Output.Warnings.Add(Tr($"enable password of \"{credential.Name}\" rejected on {rejections} devices; not tried "
                                           + $"again here (account lockout)."));
            }
            else
            {
                ctx.Step("enable");
                if (await shell.EnableAsync(credential.RevealEnableSecret, ct).ConfigureAwait(false)) enable = "ok";
                else
                {
                    // The query may still be open: close the session and start again without enable.
                    enable = Tr("rejected");
                    ctx.Publish(EnableRejectedKey, ctx.Target.Address + "|" + credential.Name);
                    ctx.Output.Warnings.Add(Tr("enable password rejected; read without privileged level (the configuration is then "
                                               + "usually missing)."));
                    shell.Dispose();
                    shell = await openShell(ct).ConfigureAwait(false);
                }
            }

            foreach (var command in platform.Setup)
                await shell.RunAsync(command, ct).ConfigureAwait(false);

            var outputs = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var read in platform.Reads)
            {
                ctx.Step(read.Command);
                var text = await shell.RunAsync(read.Command, ct).ConfigureAwait(false);
                if (!IsRejected(text)) outputs[read.Key] = text;
                else if (!read.Optional) ctx.Output.Warnings.Add(Tr($"\"{read.Command}\" not executed (permissions or unknown "
                                                                    + $"command)."));
            }

            // Read and document several addresses of the same device only once.
            var identity = NetCliParser.Parse(platform, outputs, null, shell.Prompt)["system"];
            var key = "netcli:" + (Str(identity, "serial") ?? Str(identity, "baseMac") ?? ctx.Target.Address) + "|" + hostKey;
            var read2 = await ctx.OnceAsync(key, async () =>
            {
                ctx.Step(platform.ConfigCommand);
                string? redacted = null;
                var redactions = 0;
                var raw = await shell.RunAsync(platform.ConfigCommand, ct).ConfigureAwait(false);
                if (IsRejected(raw) || raw.Split('\n').Length < 5)
                    ctx.Output.Warnings.Add(Tr("Configuration not readable (the account needs the privileged level or read "
                                               + "permissions on the configuration)."));
                else
                    (redacted, redactions) = ConfigRedactor.Redact(raw);
                raw = null; // only pass on the redacted version from here on

                var data = NetCliParser.Parse(platform, outputs, redacted, shell.Prompt);
                data["platform"] = platform.Id;
                data["vendor"] = platform.Vendor;
                data["family"] = platform.Family;
                data["detectedBy"] = source;
                data["privileged"] = shell.Privileged;
                data["enable"] = enable;
                if (redacted is not null)
                    data["config"] = new JsonObject
                    {
                        ["command"] = platform.ConfigCommand,
                        ["text"] = redacted,
                        ["lines"] = redacted.Split('\n').Length,
                        ["redactions"] = redactions,
                    };
                ctx.Output.Data["netcli"] = data;
                // A WLAN controller additionally in the common WLAN model (chapter WLAN controllers).
                // An unexpected format costs only the WLAN part, not the device in the Network devices chapter.
                if (platform.Id == NetPlatforms.Cisco9800Cli)
                {
                    try
                    {
                        ctx.Output.Data["wlan"] = Wlan.CiscoCliReader.Read(outputs, redacted, data["system"]!.AsObject(), ctx.Output.Warnings);
                    }
                    catch (Exception ex) when (ex is FormatException or OverflowException or ArgumentException or InvalidOperationException
                        or KeyNotFoundException or IndexOutOfRangeException)
                    {
                        ctx.Output.Warnings.Add(Tr($"WLAN part could not be evaluated ({ex.GetType().Name}); the controller is listed "
                                                   + $"only under network devices."));
                    }
                }
                ctx.Publish(ReadByKey, key, replace: true);
                return true;
            }).ConfigureAwait(false);
            if (!read2)
            {
                var reader = ctx.Published(ReadByKey).GetValueOrDefault(key) ?? Tr("another address");
                ctx.Output.Data.Clear();
                ctx.Output.Status = CollectStatus.Covered;
                ctx.Output.Warnings.Add(Tr($"Documented via {reader} (same device)"));
            }
        }
        finally
        {
            shell.Dispose();
        }
    }

    internal const string ReadByKey = "netcli.read-by";

    /// <summary>Typical rejections: Cisco/Dell "% Invalid input", "% Authorization failed", ProCurve "Invalid input", Comware
    /// "% Unrecognized command".</summary>
    internal static bool IsRejected(string output)
    {
        var head = output.Length > 400 ? output[..400] : output;
        return head.Contains("% Invalid input", StringComparison.OrdinalIgnoreCase)
               || head.Contains("% Authorization failed", StringComparison.OrdinalIgnoreCase)
               || head.Contains("% Unrecognized command", StringComparison.OrdinalIgnoreCase)
               || head.Contains("% Permission denied", StringComparison.OrdinalIgnoreCase)
               || head.Contains("Permission denied", StringComparison.OrdinalIgnoreCase) && head.Length < 200
               || head.TrimStart().StartsWith("Invalid input", StringComparison.OrdinalIgnoreCase)
               || head.Contains("% Access denied", StringComparison.OrdinalIgnoreCase)
               || head.TrimStart().StartsWith("% Error:", StringComparison.OrdinalIgnoreCase); // Dell OS10
    }

    private static string? Str(JsonNode? node, string key) => node?[key]?.GetValue<string>();
}
