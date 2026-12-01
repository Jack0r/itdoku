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
/// Switches und Router per SSH-CLI (Cisco IOS/IOS-XE, Aruba-CX, ProCurve/ArubaOS-Switch, HPE Comware, Dell OS10).
/// Nur Profile mit dem Zweck „Nur Netzwerkgeräte (SSH)“. Welche Plattform ein Ziel hat, entscheidet die Projektliste, SNMP
/// oder ein eindeutiger SSH-Banner; ohne Treffer wird das Ziel nicht angefragt. Gesendet werden nur die festen Befehle der
/// Plattform (<see cref="NetPlatform.Commands"/>); die Konfiguration wird sofort geschwärzt (<see cref="ConfigRedactor"/>).
/// </summary>
public sealed class NetCliCollector : ICollector
{
    public const int Port = 22;

    public string Name => "netcli";
    public string DisplayName => "Netzwerkgerät (SSH-CLI)";
    public CollectorCategory Category => CollectorCategory.Network;
    public CredentialPurpose Purpose => CredentialPurpose.Network;
    public IReadOnlySet<CredentialKind> CredentialKinds { get; } = new HashSet<CredentialKind> { CredentialKind.UserPassword, CredentialKind.SshKey };

    public bool AppliesTo(Target target) =>
        (target.Fingerprint("ssh.banner") is { } banner && !banner.Contains("for_Windows", StringComparison.OrdinalIgnoreCase)
         || target.Fingerprint(NetPlatforms.ListedFingerprint) is not null)
        && target.Kind is not (TargetKind.Windows or TargetKind.Bmc or TargetKind.Hypervisor)
        && !target.Fingerprints.ContainsKey(VsphereFingerprints.ApiType)
        && !target.Fingerprints.ContainsKey(ProxmoxFingerprints.Server);

    /// <summary>Nur ausdrücklich für Netzwerkgeräte angelegte Profile (kein „alle Systeme“, kein Linux-Profil).</summary>
    public bool Accepts(CredentialProfile profile) => profile.Purpose == CredentialPurpose.Network;

    /// <summary>Schlüssel vor Kennwörtern (wie bei Linux).</summary>
    public IEnumerable<CredentialProfile> Order(IEnumerable<CredentialProfile> profiles) =>
        profiles.OrderBy(p => p.Kind == CredentialKind.SshKey ? 0 : 1);

    /// <summary>TACACS+/RADIUS sperren Konten wie ein Server: nach einer Ablehnung an diesem Gerät kein weiteres Profil.</summary>
    public bool StopAfterRejection => true;

    /// <summary>Nach SNMP: Dessen Kennung entscheidet über die Plattform von Geräten ohne eindeutigen Banner.</summary>
    public string? RunsAfter => "snmp";

    public string? SkipReason(Target target, RunShared shared) =>
        target.Fingerprint(Firewall.FirewallPlatforms.ListedFingerprint) is not null
            ? "als Firewall eingetragen (wird über ihre API gelesen)"
            : target.Fingerprint(NetPlatforms.ListedFingerprint) is null
        && StorageCli.StoragePlatforms.Detect(target, shared.Published(StorageCli.StoragePlatforms.SnmpPublishedKey)) is { } storage
            ? $"Speichersystem ({storage.Platform.Name}): wird über die Speicher-CLI gelesen"
            : NetPlatforms.Detect(target, shared.Published(NetPlatforms.SnmpPublishedKey)) is null
                ? "kein unterstütztes Netzwerkgerät erkannt (Projektliste, SNMP oder SSH-Banner)"
                : null;

    public async Task CollectAsync(CollectContext ctx, CancellationToken ct)
    {
        var credential = ctx.Credential ?? throw new InvalidOperationException("Netzwerkgeräte brauchen ein Profil mit dem Zweck „Nur Netzwerkgeräte“.");
        var (platform, source) = NetPlatforms.Detect(ctx.Target, ctx.Published(NetPlatforms.SnmpPublishedKey))
                                 ?? throw new InvalidOperationException("Plattform nicht erkannt");
        ctx.Step($"SSH-Verbindung ({platform.Name})");
        using var ssh = await SafeSsh.ConnectAsync(ctx.Transport, ctx.Target.Address, Port, credential,
            SshCommandPolicy.Compile(platform.AllowPatterns), ctx.Transport.SshHostKeys, ct).ConfigureAwait(false);
        if (ssh.HostKeyKnown) ctx.MarkAuthenticated();
        else ctx.MarkLoginAccepted();

        // Das enable-Kennwort nur an Geräte, die eingetragen sind oder deren Host-Schlüssel aus einem früheren Lauf bekannt
        // ist: Banner und SNMP-Kennung liefert das Gerät selbst, ein nachgeahmter „Cisco“ bekäme es sonst beim ersten Kontakt.
        var enableTrusted = source == NetPlatforms.SourceListed || ssh.HostKeyKnown;
        await ReadAsync(ctx, platform, source, credential, enableTrusted, ssh.HostKeyFingerprint ?? "", c => ssh.OpenDeviceShellAsync(c), ct).ConfigureAwait(false);
    }

    /// <summary>Höchstens so viele abgelehnte enable-Versuche je Profil und Lauf (TACACS+/RADIUS zählen Fehlversuche, sperren, alarmieren).</summary>
    internal const int MaxEnableRejections = 2;

    internal const string EnableRejectedKey = "netcli.enable-rejected";

    /// <summary>Alles nach der Anmeldung: Shell, enable, Befehle, Konfiguration. Eigene Methode, damit Tests ein Gerät nachspielen.</summary>
    /// <param name="enableTrusted">Ob das enable-Kennwort an dieses Gerät darf (eingetragen oder Host-Schlüssel bekannt).</param>
    /// <param name="hostKey">Fingerabdruck des Host-Schlüssels: Gleiche Seriennummer allein macht zwei Adressen nicht zu einem Gerät.</param>
    internal static async Task ReadAsync(CollectContext ctx, NetPlatform platform, string source, CredentialProfile credential, bool enableTrusted,
        string hostKey, Func<CancellationToken, Task<DeviceShell>> openShell, CancellationToken ct)
    {
        var shell = await openShell(ct).ConfigureAwait(false);
        try
        {
            string enable;
            var rejections = ctx.Published(EnableRejectedKey).Keys.Count(k => k.EndsWith("|" + credential.Name, StringComparison.Ordinal));
            if (shell.Privileged || platform.Id == NetPlatforms.Comware) enable = "nicht nötig";
            else if (!platform.SupportsEnable || !credential.HasEnableSecret) enable = "nicht verwendet";
            else if (!enableTrusted)
            {
                enable = "nicht gesendet";
                ctx.Output.Warnings.Add("enable-Kennwort nicht gesendet: Gerät nur über SSH-Banner bzw. SNMP erkannt und Host-Schlüssel neu. "
                                        + "Gerät in die Liste der Netzwerkgeräte eintragen oder den Lauf wiederholen (Host-Schlüssel dann bekannt).");
            }
            else if (rejections >= MaxEnableRejections)
            {
                enable = "nicht versucht";
                ctx.Output.Warnings.Add($"enable-Kennwort von „{credential.Name}“ an {rejections} Geräten abgelehnt; hier nicht mehr versucht (Kontosperre).");
            }
            else
            {
                ctx.Step("enable");
                if (await shell.EnableAsync(credential.RevealEnableSecret, ct).ConfigureAwait(false)) enable = "ok";
                else
                {
                    // Die Abfrage steht womöglich noch offen: Sitzung schließen und ohne enable neu beginnen.
                    enable = "abgelehnt";
                    ctx.Publish(EnableRejectedKey, ctx.Target.Address + "|" + credential.Name);
                    ctx.Output.Warnings.Add("enable-Kennwort abgelehnt; ohne privilegierte Stufe gelesen (Konfiguration fehlt dann meist).");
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
                else if (!read.Optional) ctx.Output.Warnings.Add($"„{read.Command}“ nicht ausgeführt (Rechte oder Befehl unbekannt).");
            }

            // Mehrere Adressen desselben Geräts nur einmal lesen und dokumentieren.
            var identity = NetCliParser.Parse(platform, outputs, null, shell.Prompt)["system"];
            var key = "netcli:" + (Str(identity, "serial") ?? Str(identity, "baseMac") ?? ctx.Target.Address) + "|" + hostKey;
            var read2 = await ctx.OnceAsync(key, async () =>
            {
                ctx.Step(platform.ConfigCommand);
                string? redacted = null;
                var redactions = 0;
                var raw = await shell.RunAsync(platform.ConfigCommand, ct).ConfigureAwait(false);
                if (IsRejected(raw) || raw.Split('\n').Length < 5)
                    ctx.Output.Warnings.Add("Konfiguration nicht lesbar (das Konto braucht die privilegierte Stufe bzw. Leserechte auf die Konfiguration).");
                else
                    (redacted, redactions) = ConfigRedactor.Redact(raw);
                raw = null; // nur noch die geschwärzte Fassung weiterreichen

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
                // Ein WLAN-Controller zusätzlich im gemeinsamen WLAN-Modell (Kapitel WLAN-Controller).
                // Ein unerwartetes Format kostet nur den WLAN-Teil, nicht das Gerät im Kapitel Netzwerkgeräte.
                if (platform.Id == NetPlatforms.Cisco9800Cli)
                {
                    try
                    {
                        ctx.Output.Data["wlan"] = Wlan.CiscoCliReader.Read(outputs, redacted, data["system"]!.AsObject(), ctx.Output.Warnings);
                    }
                    catch (Exception ex) when (ex is FormatException or OverflowException or ArgumentException or InvalidOperationException
                        or KeyNotFoundException or IndexOutOfRangeException)
                    {
                        ctx.Output.Warnings.Add($"WLAN-Teil nicht auswertbar ({ex.GetType().Name}); der Controller steht nur unter Netzwerkgeräte.");
                    }
                }
                ctx.Publish(ReadByKey, key, replace: true);
                return true;
            }).ConfigureAwait(false);
            if (!read2)
            {
                var reader = ctx.Published(ReadByKey).GetValueOrDefault(key) ?? "eine andere Adresse";
                ctx.Output.Data.Clear();
                ctx.Output.Status = CollectStatus.Covered;
                ctx.Output.Warnings.Add($"Wird über {reader} dokumentiert (gleiches Gerät)");
            }
        }
        finally
        {
            shell.Dispose();
        }
    }

    internal const string ReadByKey = "netcli.read-by";

    /// <summary>Typische Ablehnungen: Cisco/Dell „% Invalid input“, „% Authorization failed“, ProCurve „Invalid input“, Comware „% Unrecognized command“.</summary>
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
