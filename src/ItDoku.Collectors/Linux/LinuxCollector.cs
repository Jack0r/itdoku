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
/// Linux über SSH: ein festes, mitgeliefertes Skript (Scripts/Linux.sh) per „sh -s“, dessen Prüfsumme hier feststeht. Nur
/// Profile mit dem Zweck „Linux“ (und SSH-Schlüssel) gehen hierher, nie solche für „alle Systeme“: Das Windows-Kennwort
/// ginge sonst an jeden Rechner mit offenem Port 22. Nur wo die Suche ein Linux-SSH-Banner gesehen hat; feste Ziele
/// (--target) haben keine Erkennung und bekommen kein Profil.
/// </summary>
public sealed class LinuxCollector : ICollector
{
    /// <summary>
    /// SHA256 des Skripts, wie es übertragen wird. Ändert sich das Skript, schlägt ein Test fehl, und der neue Wert wird
    /// bewusst hier eingetragen (eine Stelle, an der jede Änderung im Review auffällt).
    /// </summary>
    public const string ScriptSha256 = "eb7a41e2de9eb6d34bedd0349e742fb55660007cb2f8620f1b273870c0a52f46";

    public const int Port = 22;

    public string Name => "linux";
    public string DisplayName => "Linux";
    public CollectorCategory Category => CollectorCategory.Linux;
    public CredentialPurpose Purpose => CredentialPurpose.Linux;
    public IReadOnlySet<CredentialKind> CredentialKinds { get; } = new HashSet<CredentialKind> { CredentialKind.UserPassword, CredentialKind.SshKey };

    public bool AppliesTo(Target target) =>
        IsLinuxBanner(target.Fingerprint("ssh.banner"))
        && target.Kind is not (TargetKind.Windows or TargetKind.Bmc or TargetKind.NetworkDevice or TargetKind.Storage)
        // ESXi hat ebenfalls OpenSSH, aber keine POSIX-Umgebung für das Skript; dafür gibt es den vSphere-Collector.
        && !target.Fingerprints.ContainsKey(VsphereFingerprints.ApiType)
        // Proxmox-Knoten beschreibt der Proxmox-Collector (sonst stünde der Host doppelt im Dokument und auf der Karte).
        && !target.Fingerprints.ContainsKey(ProxmoxFingerprints.Server);

    /// <summary>Schlüssel vor Kennwörtern: Beim ersten Kontakt (ungeprüfter Server) gibt ein Schlüssel kein Geheimnis preis.</summary>
    public IEnumerable<CredentialProfile> Order(IEnumerable<CredentialProfile> profiles) =>
        profiles.OrderBy(p => p.Kind == CredentialKind.SshKey ? 0 : 1);

    /// <inheritdoc />
    public bool StopAfterRejection => true;

    /// <summary>Erst nach SNMP: Erst dann ist bekannt, ob hinter einem OpenSSH-Banner ein Switch steckt (Aruba-CX, Dell OS10).</summary>
    public string? RunsAfter => "snmp";

    /// <summary>Netzwerkgeräte und Speichersysteme (Liste, SNMP, Banner) bekommen kein Linux-Kennwort; sie liest die SSH-CLI.
    /// Nimble meldet einen OpenSSH-Banner wie ein Linux-Server.</summary>
    public string? SkipReason(Target target, RunShared shared) =>
        NetPlatforms.Detect(target, shared.Published(NetPlatforms.SnmpPublishedKey)) is { } found
            ? $"Netzwerkgerät ({found.Platform.Name}, erkannt über {found.Source}): kein Linux-Zugang; wird nur über die SSH-CLI gelesen (Profil „Nur Netzwerkgeräte“)"
            : StoragePlatforms.Detect(target, shared.Published(StoragePlatforms.SnmpPublishedKey)) is { } storage
                ? $"Speichersystem ({storage.Platform.Name}, erkannt über {storage.Source}): kein Linux-Zugang; wird nur über die SSH-CLI gelesen (Profil „Nur Speichersysteme“)"
                : Firewall.FirewallPlatforms.DetectedBySnmp(target, shared.Published(Firewall.FirewallPlatforms.SnmpPublishedKey))
                    ? "Firewall (erkannt über SNMP): kein Linux-Zugang; Firewalls werden nur über ihre API gelesen (in die Geräteliste eintragen)"
                    : null;

    /// <summary>Nur ausdrücklich für Linux angelegte Profile (siehe Klassenbeschreibung).</summary>
    public bool Accepts(CredentialProfile profile) => profile.Purpose == CredentialPurpose.Linux;

    /// <summary>
    /// OpenSSH, nicht die Windows-Ausgabe. Dropbear nicht: Das sind meist Router, NAS und Netzwerkgeräte (die Suche stuft sie
    /// so ein), und das Linux-Kennwort soll dort nicht hin.
    /// </summary>
    internal static bool IsLinuxBanner(string? banner) =>
        banner is { Length: <= 255 }
        && banner.Contains("OpenSSH", StringComparison.OrdinalIgnoreCase) && !banner.Contains("for_Windows", StringComparison.OrdinalIgnoreCase);

    public async Task CollectAsync(CollectContext ctx, CancellationToken ct)
    {
        var credential = ctx.Credential ?? throw new InvalidOperationException("Linux braucht ein Profil mit dem Zweck „Linux“.");
        var script = RemoteScript.Load(CollectorsAssembly.Assembly, "Linux.sh");
        if (!string.Equals(script.ShellSha256, ScriptSha256, StringComparison.Ordinal))
            throw new ReadOnlyViolationException("Linux-Skript weicht von der geprüften Fassung ab; es wird nicht ausgeführt.");

        ctx.Step("SSH-Verbindung");
        using var ssh = await SafeSsh.ConnectAsync(ctx.Transport, ctx.Target.Address, Port, credential, [], ctx.Transport.SshHostKeys, ct)
            .ConfigureAwait(false);
        // Ein schon bekannter Host-Schlüssel bestätigt den Server; beim ersten Kontakt (TOFU) ist er ungeprüft wie ein
        // selbstsigniertes Zertifikat: Das Profil gilt dann nicht als bestätigt.
        if (ssh.HostKeyKnown) ctx.MarkAuthenticated();
        else ctx.MarkLoginAccepted();

        ctx.Step(ctx.LinuxSudo ? "Linux-Skript (mit sudo -n)" : "Linux-Skript");
        var text = await ssh.RunScriptAsync(script, ct, ctx.LinuxSudo ? "sudo" : null).ConfigureAwait(false);
        var data = LinuxParser.Parse(text, DateTimeOffset.Now);
        ctx.Output.Data["linux"] = data;
        if (!LinuxParser.IsComplete(text))
        {
            ctx.Output.Warnings.Add("Ausgabe des Linux-Skripts unvollständig (Zeitlimit oder Abbruch auf dem Server).");
            ctx.Output.Status = CollectStatus.Partial;
        }
    }
}
