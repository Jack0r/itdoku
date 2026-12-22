using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using ItDoku.Collectors.Engine;
using ItDoku.Collectors.NetCli;
using ItDoku.Collectors.Proxmox;
using ItDoku.Collectors.Vsphere;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Transports;
using ItDoku.Transports.Ssh;

namespace ItDoku.Collectors.StorageCli;

/// <summary>Reply to a command: text and, if it was not executed, why (exit status, timeout).</summary>
internal readonly record struct CliReply(string Text, string? Problem = null);

/// <summary>
/// Storage systems via SSH CLI (HPE MSA, Dell PowerVault ME, HPE Nimble/Alletra 6000, Fujitsu ETERNUS DX/AF). Only profiles
/// with the purpose "Storage systems only (SSH)". The platform comes from the project list or from SNMP; without a match the
/// target is not queried. Only the platform's fixed "show"/"--list" commands are sent (<see cref="StoragePlatform.Commands"/>).
/// </summary>
public sealed partial class StorageCliCollector : ICollector
{
    public const int Port = 22;

    /// <summary>Upper limit for all outputs of one system together (the transport layer limits additionally apply per
    /// command).</summary>
    internal const int MaxTotalChars = 32 * 1024 * 1024;

    public string Name => "storagecli";
    public string DisplayName => Tr("Storage system (SSH CLI)");
    public CollectorCategory Category => CollectorCategory.Storage;
    public CredentialPurpose Purpose => CredentialPurpose.Storage;
    public IReadOnlySet<CredentialKind> CredentialKinds { get; } = new HashSet<CredentialKind> { CredentialKind.UserPassword, CredentialKind.SshKey };

    /// <summary>
    /// SSH targets other than Windows and hypervisors. Management boards are not excluded: discovery classifies storage systems
    /// with Redfish (e.g. PowerVault ME5) as BMC; without detection as a storage system <see cref="SkipReason"/> skips them.
    /// </summary>
    public bool AppliesTo(Target target) =>
        (target.Fingerprint("ssh.banner") is { } banner && !banner.Contains("for_Windows", StringComparison.OrdinalIgnoreCase)
         || target.Fingerprint(StoragePlatforms.ListedFingerprint) is not null)
        && target.Kind is not (TargetKind.Windows or TargetKind.Hypervisor)
        && !target.Fingerprints.ContainsKey(VsphereFingerprints.ApiType)
        && !target.Fingerprints.ContainsKey(ProxmoxFingerprints.Server);

    /// <summary>Only profiles explicitly created for storage systems (no "all systems", no Linux or network profile).</summary>
    public bool Accepts(CredentialProfile profile) => profile.Purpose == CredentialPurpose.Storage;

    public IEnumerable<CredentialProfile> Order(IEnumerable<CredentialProfile> profiles) =>
        profiles.OrderBy(p => p.Kind == CredentialKind.SshKey ? 0 : 1);

    /// <summary>Storage accounts are often tied to LDAP/AD: after a rejection, no further profile on this system.</summary>
    public bool StopAfterRejection => true;

    /// <summary>After SNMP: its identification decides the platform of systems that are not listed.</summary>
    public string? RunsAfter => "snmp";

    public string? SkipReason(Target target, RunShared shared) =>
        target.Fingerprint(NetPlatforms.ListedFingerprint) is not null || target.Fingerprint(Firewall.FirewallPlatforms.ListedFingerprint) is not null
            ? Tr("listed as a network device")
            : StoragePlatforms.Detect(target, shared.Published(StoragePlatforms.SnmpPublishedKey)) is null
                ? Tr("no supported storage system detected (project list or SNMP)")
                : null;

    /// <summary>
    /// A password only to listed systems or those whose host key is known from an earlier run: any device can report an SNMP
    /// identification, and storage accounts are often AD accounts. SSH keys reveal no secret.
    /// </summary>
    internal static bool PasswordAllowed(string source, bool hostKeyKnownBeforeRun) => source == NetPlatforms.SourceListed || hostKeyKnownBeforeRun;

    internal static string PasswordWithheld => Tr("Password not sent: system detected only via SNMP and host key is new. Add the system to the device list (e.g. "
           + "10.0.0.50=hpe-msa) or use a profile with an SSH key.");

    public async Task CollectAsync(CollectContext ctx, CancellationToken ct)
    {
        var credential = ctx.Credential ?? throw new InvalidOperationException(Tr("Storage systems need a profile with the purpose \"Storage "
                                                                         + "systems only\"."));
        var (platform, source) = StoragePlatforms.Detect(ctx.Target, ctx.Published(StoragePlatforms.SnmpPublishedKey))
                                 ?? throw new InvalidOperationException(Tr("Platform not detected"));
        if (credential.Kind == CredentialKind.UserPassword && !PasswordAllowed(source, ctx.Transport.SshHostKeys.KnownBeforeRun(ctx.Target.Address)))
        {
            ctx.Output.Status = CollectStatus.Skipped;
            ctx.Output.Warnings.Add(PasswordWithheld);
            return;
        }
        ctx.Step(Tr($"SSH connection ({platform.Name})"));
        using var ssh = await SafeSsh.ConnectAsync(ctx.Transport, ctx.Target.Address, Port, credential,
            SshCommandPolicy.Compile(platform.AllowPatterns), ctx.Transport.SshHostKeys, ct).ConfigureAwait(false);
        if (ssh.HostKeyKnown) ctx.MarkAuthenticated();
        else ctx.MarkLoginAccepted();
        var hostKey = ssh.HostKeyFingerprint ?? "";

        if (platform.Access == StorageAccess.Exec)
        {
            await ReadAsync(ctx, platform, source, hostKey, async (command, c) => FromExec(await ssh.RunAsync(command, c).ConfigureAwait(false)), ct)
                .ConfigureAwait(false);
            return;
        }
        using var shell = await ssh.OpenDeviceShellAsync(ct, platform.PromptRegex).ConfigureAwait(false);
        await ReadAsync(ctx, platform, source, hostKey, async (command, c) => new CliReply(await shell.RunAsync(command, c).ConfigureAwait(false)), ct)
            .ConfigureAwait(false);
    }

    /// <summary>Exec (Nimble): exit other than 0 or timeout means "not executed", with the beginning of the error
    /// output.</summary>
    internal static CliReply FromExec(SshExecResult r) =>
        r.TimedOut ? new CliReply(r.Output, Tr("timeout"))
        : r.ExitStatus is not 0 ? new CliReply(r.Output, $"Exit {r.ExitStatus}" + (NetCliParser.Text(r.Error) is { } e ? ": " + e : ""))
        : new CliReply(r.Output);

    internal const string ReadByKey = "storagecli.read-by";

    /// <summary>Everything after logon: commands, evaluation, duplicates. Separate method so that tests can replay a
    /// system.</summary>
    /// <param name="hostKey">Fingerprint of the host key: the same serial number alone does not make two addresses one
    /// system.</param>
    internal static async Task ReadAsync(CollectContext ctx, StoragePlatform platform, string source, string hostKey,
        Func<string, CancellationToken, Task<CliReply>> run, CancellationToken ct)
    {
        var outputs = new Dictionary<string, string>(StringComparer.Ordinal);
        var raw = new JsonArray();
        long total = 0;
        foreach (var read in platform.Reads)
        {
            ctx.Step(read.Command);
            var reply = await run(read.Command, ct).ConfigureAwait(false);
            total += reply.Text.Length;
            if (total > MaxTotalChars)
                throw new InvalidOperationException(Tr($"Outputs total more than {MaxTotalChars / (1024 * 1024)} MB; query aborted."));
            if (reply.Problem is not null || IsRejected(reply.Text))
            {
                ctx.Output.Warnings.Add(Tr($"\"{read.Command}\" not run ({reply.Problem ?? Tr("permissions or command unknown")})."));
                continue;
            }
            outputs[read.Key] = reply.Text;
            // Take along raw outputs redacted: the evaluation does not cover every firmware, the file remains readable for
            // reference.
            raw.Add(new JsonObject { ["command"] = read.Command, ["text"] = Redact(reply.Text) });
        }
        if (outputs.Count == 0)
            throw new InvalidOperationException(Tr("No command run; the account needs read permissions on the CLI (e.g. role "
                                                   + "\"monitor\")."));

        var data = StorageCliParser.Parse(platform, outputs);
        // Free text of the system (events, health reason) goes into the document: redact like the raw outputs.
        foreach (var e in data["events"]!.AsArray())
            if (Str(e, "text") is { } text) e!["text"] = Redact(text);
        if (Str(data["system"], "healthReason") is { } reason) data["system"]!["healthReason"] = Redact(reason);

        var key = IdentityKey(data, ctx.Target.Address, hostKey);
        var first = await ctx.OnceAsync(key, () =>
        {
            data["platform"] = platform.Id;
            data["vendor"] = platform.Vendor;
            data["family"] = platform.Family;
            data["detectedBy"] = source;
            data["outputs"] = raw;
            ctx.Output.Data["storagecli"] = data;
            ctx.Publish(ReadByKey, key, replace: true);
            return Task.FromResult(true);
        }).ConfigureAwait(false);
        if (!first)
        {
            var reader = ctx.Published(ReadByKey).GetValueOrDefault(key) ?? Tr("another address");
            ctx.Output.Data.Clear();
            ctx.Output.Status = CollectStatus.Covered;
            ctx.Output.Warnings.Add(Tr($"Documented via {reader} (same system)"));
        }
    }

    /// <summary>
    /// Identity of a system: serial number and host key (a different device can report the same serial number alone).
    /// Exception: if the address is one of the controller addresses that the system itself reports (MSA/ME with one address and
    /// one host key per controller), the serial number is enough.
    /// </summary>
    internal static string IdentityKey(JsonObject data, string address, string hostKey)
    {
        var serial = Str(data["system"], "serial");
        if (serial is null) return "storagecli:" + address + "|" + hostKey;
        var ownController = data["controllers"]!.AsArray().Any(c => Str(c, "ip") is { } ip && DeviceList.SameAddress(ip, address));
        return "storagecli:" + serial + "|" + (ownController ? "controller" : hostKey);
    }

    /// <summary>
    /// Redaction of the outputs: the rules of the network devices and additionally "key: value", "key = value" and "key
    /// [value]", as storage CLIs display settings (e.g. "SNMP community: …", "CHAP Secret [ … ]").
    /// </summary>
    internal static string Redact(string text)
    {
        text = StorageCliParser.CapLines(text);
        var (redacted, _) = ConfigRedactor.Redact(text);
        // The redaction of configurations ends with a line break; outputs and single texts stay as they were.
        if (!text.EndsWith('\n') && redacted.EndsWith('\n')) redacted = redacted[..^1];
        return SecretField().Replace(redacted, m => m.Groups["value"].Value.Trim().Length == 0 || m.Groups["value"].Value.Contains(ConfigRedactor.Mark, StringComparison.Ordinal)
            ? m.Value
            : m.Groups["key"].Value + m.Groups["sep"].Value + ConfigRedactor.Mark + m.Groups["close"].Value);
    }

    [GeneratedRegex(@"(?<key>\b(?:password|\w*passwort|\w*kennwort|geheimnis|passwd|passphrase|secret|community|chap|private[ _-]?key|auth(?:entication)?[ _-]?key|priv(?:acy)?[ _-]?key|api[ _-]?key|token)\b[^:=\[\]\n]{0,40}?)(?<sep>\s*(?::|=)[ \t]*|\s*\[\s*)(?<value>[^\]\n]*?)(?<close>\s*\]|[ \t]*$)",
        RegexOptions.IgnoreCase | RegexOptions.Multiline | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 1000)]
    private static partial Regex SecretField();

    /// <summary>Rejections: MSA/ME "Error: …", Nimble "ERROR: …", ETERNUS "Error: E0019 …", shell "command not found".</summary>
    internal static bool IsRejected(string output)
    {
        var head = (output.Length > 400 ? output[..400] : output).TrimStart();
        return head.StartsWith("Error:", StringComparison.OrdinalIgnoreCase)
               || head.StartsWith("ERROR ", StringComparison.Ordinal)
               || head.Contains("Unrecognized command", StringComparison.OrdinalIgnoreCase)
               || head.Contains("command not found", StringComparison.OrdinalIgnoreCase) && head.Length < 200
               || head.Contains("Permission denied", StringComparison.OrdinalIgnoreCase) && head.Length < 200
               || head.Contains("not authorized", StringComparison.OrdinalIgnoreCase) && head.Length < 200;
    }

    private static string? Str(JsonNode? node, string key) => node?[key] is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;
}
