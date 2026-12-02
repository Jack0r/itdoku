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

/// <summary>Antwort auf einen Befehl: Text und, falls er nicht ausgeführt wurde, warum (Exit-Status, Zeitlimit).</summary>
internal readonly record struct CliReply(string Text, string? Problem = null);

/// <summary>
/// Speichersysteme per SSH-CLI (HPE MSA, Dell PowerVault ME, HPE Nimble/Alletra 6000, Fujitsu ETERNUS DX/AF). Nur Profile mit
/// dem Zweck „Nur Speichersysteme (SSH)“. Die Plattform kommt aus der Projektliste oder aus SNMP; ohne Treffer wird das Ziel
/// nicht angefragt. Gesendet werden nur die festen „show“-/„--list“-Befehle der Plattform (<see cref="StoragePlatform.Commands"/>).
/// </summary>
public sealed partial class StorageCliCollector : ICollector
{
    public const int Port = 22;

    /// <summary>Obergrenze aller Ausgaben eines Systems zusammen (je Befehl gelten zusätzlich die Grenzen der Transport-Schicht).</summary>
    internal const int MaxTotalChars = 32 * 1024 * 1024;

    public string Name => "storagecli";
    public string DisplayName => "Speichersystem (SSH-CLI)";
    public CollectorCategory Category => CollectorCategory.Storage;
    public CredentialPurpose Purpose => CredentialPurpose.Storage;
    public IReadOnlySet<CredentialKind> CredentialKinds { get; } = new HashSet<CredentialKind> { CredentialKind.UserPassword, CredentialKind.SshKey };

    /// <summary>
    /// SSH-Ziele außer Windows und Hypervisoren. Management-Boards nicht ausgeschlossen: Speichersysteme mit Redfish (z. B.
    /// PowerVault ME5) stuft die Suche als BMC ein; ohne Erkennung als Speichersystem lässt <see cref="SkipReason"/> sie aus.
    /// </summary>
    public bool AppliesTo(Target target) =>
        (target.Fingerprint("ssh.banner") is { } banner && !banner.Contains("for_Windows", StringComparison.OrdinalIgnoreCase)
         || target.Fingerprint(StoragePlatforms.ListedFingerprint) is not null)
        && target.Kind is not (TargetKind.Windows or TargetKind.Hypervisor)
        && !target.Fingerprints.ContainsKey(VsphereFingerprints.ApiType)
        && !target.Fingerprints.ContainsKey(ProxmoxFingerprints.Server);

    /// <summary>Nur ausdrücklich für Speichersysteme angelegte Profile (kein „alle Systeme“, kein Linux- oder Netzwerkprofil).</summary>
    public bool Accepts(CredentialProfile profile) => profile.Purpose == CredentialPurpose.Storage;

    public IEnumerable<CredentialProfile> Order(IEnumerable<CredentialProfile> profiles) =>
        profiles.OrderBy(p => p.Kind == CredentialKind.SshKey ? 0 : 1);

    /// <summary>Speicher-Konten hängen oft an LDAP/AD: nach einer Ablehnung an diesem System kein weiteres Profil.</summary>
    public bool StopAfterRejection => true;

    /// <summary>Nach SNMP: Dessen Kennung entscheidet über die Plattform nicht eingetragener Systeme.</summary>
    public string? RunsAfter => "snmp";

    public string? SkipReason(Target target, RunShared shared) =>
        target.Fingerprint(NetPlatforms.ListedFingerprint) is not null || target.Fingerprint(Firewall.FirewallPlatforms.ListedFingerprint) is not null
            ? "als Netzwerkgerät eingetragen"
            : StoragePlatforms.Detect(target, shared.Published(StoragePlatforms.SnmpPublishedKey)) is null
                ? "kein unterstütztes Speichersystem erkannt (Projektliste oder SNMP)"
                : null;

    /// <summary>
    /// Ein Kennwort nur an eingetragene Systeme oder solche, deren Host-Schlüssel aus einem früheren Lauf bekannt ist: Eine
    /// SNMP-Kennung kann jedes Gerät melden, und Speicher-Konten sind oft AD-Konten. SSH-Schlüssel geben kein Geheimnis preis.
    /// </summary>
    internal static bool PasswordAllowed(string source, bool hostKeyKnownBeforeRun) => source == NetPlatforms.SourceListed || hostKeyKnownBeforeRun;

    internal const string PasswordWithheld =
        "Kennwort nicht gesendet: System nur über SNMP erkannt und Host-Schlüssel neu. System in die Liste der Geräte eintragen "
        + "(z. B. 10.0.0.50=hpe-msa) oder ein Profil mit SSH-Schlüssel verwenden.";

    public async Task CollectAsync(CollectContext ctx, CancellationToken ct)
    {
        var credential = ctx.Credential ?? throw new InvalidOperationException("Speichersysteme brauchen ein Profil mit dem Zweck „Nur Speichersysteme“.");
        var (platform, source) = StoragePlatforms.Detect(ctx.Target, ctx.Published(StoragePlatforms.SnmpPublishedKey))
                                 ?? throw new InvalidOperationException("Plattform nicht erkannt");
        if (credential.Kind == CredentialKind.UserPassword && !PasswordAllowed(source, ctx.Transport.SshHostKeys.KnownBeforeRun(ctx.Target.Address)))
        {
            ctx.Output.Status = CollectStatus.Skipped;
            ctx.Output.Warnings.Add(PasswordWithheld);
            return;
        }
        ctx.Step($"SSH-Verbindung ({platform.Name})");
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

    /// <summary>Exec (Nimble): Exit ungleich 0 oder Zeitlimit heißt „nicht ausgeführt“, mit dem Anfang der Fehlerausgabe.</summary>
    internal static CliReply FromExec(SshExecResult r) =>
        r.TimedOut ? new CliReply(r.Output, "Zeitlimit")
        : r.ExitStatus is not 0 ? new CliReply(r.Output, $"Exit {r.ExitStatus}" + (NetCliParser.Text(r.Error) is { } e ? ": " + e : ""))
        : new CliReply(r.Output);

    internal const string ReadByKey = "storagecli.read-by";

    /// <summary>Alles nach der Anmeldung: Befehle, Auswertung, Doppelte. Eigene Methode, damit Tests ein System nachspielen.</summary>
    /// <param name="hostKey">Fingerabdruck des Host-Schlüssels: Gleiche Seriennummer allein macht zwei Adressen nicht zu einem System.</param>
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
                throw new InvalidOperationException($"Ausgaben zusammen größer als {MaxTotalChars / (1024 * 1024)} MB; Abfrage abgebrochen.");
            if (reply.Problem is not null || IsRejected(reply.Text))
            {
                ctx.Output.Warnings.Add($"„{read.Command}“ nicht ausgeführt ({reply.Problem ?? "Rechte oder Befehl unbekannt"}).");
                continue;
            }
            outputs[read.Key] = reply.Text;
            // Rohausgaben geschwärzt mitnehmen: Die Auswertung erfasst nicht jede Firmware, die Datei bleibt nachlesbar.
            raw.Add(new JsonObject { ["command"] = read.Command, ["text"] = Redact(reply.Text) });
        }
        if (outputs.Count == 0)
            throw new InvalidOperationException("Kein Befehl ausgeführt; das Konto braucht Leserechte auf der CLI (z. B. Rolle „monitor“).");

        var data = StorageCliParser.Parse(platform, outputs);
        // Freitexte des Systems (Ereignisse, Zustandsgrund) gehen ins Dokument: wie die Rohausgaben schwärzen.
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
            var reader = ctx.Published(ReadByKey).GetValueOrDefault(key) ?? "eine andere Adresse";
            ctx.Output.Data.Clear();
            ctx.Output.Status = CollectStatus.Covered;
            ctx.Output.Warnings.Add($"Wird über {reader} dokumentiert (gleiches System)");
        }
    }

    /// <summary>
    /// Kennzeichen eines Systems: Seriennummer und Host-Schlüssel (eine gleiche Seriennummer allein kann ein anderes Gerät melden).
    /// Ausnahme: Ist die Adresse eine der Controller-Adressen, die das System selbst meldet (MSA/ME mit einer Adresse und einem
    /// Host-Schlüssel je Controller), genügt die Seriennummer.
    /// </summary>
    internal static string IdentityKey(JsonObject data, string address, string hostKey)
    {
        var serial = Str(data["system"], "serial");
        if (serial is null) return "storagecli:" + address + "|" + hostKey;
        var ownController = data["controllers"]!.AsArray().Any(c => Str(c, "ip") is { } ip && DeviceList.SameAddress(ip, address));
        return "storagecli:" + serial + "|" + (ownController ? "controller" : hostKey);
    }

    /// <summary>
    /// Schwärzung der Ausgaben: die Regeln der Netzwerkgeräte und zusätzlich „Schlüssel: Wert“, „Schlüssel = Wert“ und
    /// „Schlüssel [Wert]“, wie Speicher-CLIs Einstellungen anzeigen (z. B. „SNMP community: …“, „CHAP Secret [ … ]“).
    /// </summary>
    internal static string Redact(string text)
    {
        text = StorageCliParser.CapLines(text);
        var (redacted, _) = ConfigRedactor.Redact(text);
        // Die Schwärzung der Konfigurationen schließt mit einem Zeilenende ab; Ausgaben und Einzeltexte bleiben, wie sie waren.
        if (!text.EndsWith('\n') && redacted.EndsWith('\n')) redacted = redacted[..^1];
        return SecretField().Replace(redacted, m => m.Groups["value"].Value.Trim().Length == 0 || m.Groups["value"].Value.Contains(ConfigRedactor.Mark, StringComparison.Ordinal)
            ? m.Value
            : m.Groups["key"].Value + m.Groups["sep"].Value + ConfigRedactor.Mark + m.Groups["close"].Value);
    }

    [GeneratedRegex(@"(?<key>\b(?:password|passwort|kennwort|passwd|passphrase|secret|community|chap|private[ _-]?key|auth(?:entication)?[ _-]?key|priv(?:acy)?[ _-]?key|api[ _-]?key|token)\b[^:=\[\]\n]{0,40}?)(?<sep>\s*(?::|=)[ \t]*|\s*\[\s*)(?<value>[^\]\n]*?)(?<close>\s*\]|[ \t]*$)",
        RegexOptions.IgnoreCase | RegexOptions.Multiline | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 1000)]
    private static partial Regex SecretField();

    /// <summary>Ablehnungen: MSA/ME „Error: …“, Nimble „ERROR: …“, ETERNUS „Error: E0019 …“, Shell „command not found“.</summary>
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
