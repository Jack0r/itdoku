using ItDoku.Core.Model;
using ItDoku.Transports;
using ItDoku.Transports.Http;
using ItDoku.Transports.Ssh;

namespace ItDoku.Collectors.Engine;

/// <summary>Ein gespeicherter Fingerabdruck: TLS-Zertifikat (Adresse:Port) oder SSH-Host-Schlüssel (Adresse).</summary>
public sealed record KnownPeer(string Kind, string Key, string Fingerprint)
{
    public const string Tls = "TLS-Zertifikat";
    public const string Ssh = "SSH-Host-Schlüssel";
}

/// <summary>
/// Gespeicherte Zertifikate und Host-Schlüssel eines Kunden anzeigen und vergessen (Oberfläche und CLI über dieselbe Stelle).
/// Vergessen heißt: Beim nächsten Kontakt gilt das Gerät wieder als neu und wird ungeprüft gespeichert. Nur, wenn der Wechsel
/// bekannt ist (Firmware-Update, neues Zertifikat, HA-Partner); sonst bleibt der Abbruch der richtige Schutz.
/// </summary>
public static class KnownPeers
{
    public static IReadOnlyList<KnownPeer> List(string outputRoot, string customer)
    {
        var dir = RunStore.CustomerDirectory(outputRoot, customer);
        return
        [
            .. TofuStore.ReadEntries(TlsCertificateStore.PathIn(dir)).Select(e => new KnownPeer(KnownPeer.Tls, e.Key, e.Value)),
            .. TofuStore.ReadEntries(SshHostKeyStore.PathIn(dir)).Select(e => new KnownPeer(KnownPeer.Ssh, e.Key, e.Value)),
        ];
    }

    /// <returns>Zahl der vergessenen Einträge.</returns>
    public static int Forget(string outputRoot, string customer, IEnumerable<KnownPeer> peers)
    {
        var dir = RunStore.CustomerDirectory(outputRoot, customer);
        var list = peers.ToList();
        return TofuStore.Forget(TlsCertificateStore.PathIn(dir), list.Where(p => p.Kind == KnownPeer.Tls).Select(p => p.Key))
               + TofuStore.Forget(SshHostKeyStore.PathIn(dir), list.Where(p => p.Kind == KnownPeer.Ssh).Select(p => p.Key));
    }

    /// <summary>
    /// Einträge zu einer Angabe aus der CLI: „Adresse:Port“ trifft genau ein Zertifikat, eine bloße Adresse alle Zertifikate
    /// dieser Adresse und ihren SSH-Host-Schlüssel.
    /// </summary>
    public static IReadOnlyList<KnownPeer> Matching(IReadOnlyList<KnownPeer> peers, string target)
    {
        var t = target.Trim();
        // Genau nur bei Zertifikaten (Adresse:Port); eine bloße Adresse ist auch der Schlüssel des SSH-Eintrags und meint alles.
        var exact = peers.Where(p => p.Kind == KnownPeer.Tls && string.Equals(p.Key, t, StringComparison.OrdinalIgnoreCase)).ToList();
        if (exact.Count > 0) return exact;
        var host = TlsCertificateStore.NormalizeHost(t);
        return [.. peers.Where(p => p.Kind == KnownPeer.Tls
            ? p.Key.StartsWith(host + ":", StringComparison.OrdinalIgnoreCase)
            : string.Equals(p.Key, t.Trim('[', ']'), StringComparison.OrdinalIgnoreCase))];
    }
}
