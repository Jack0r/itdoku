using ItDoku.Core.Model;
using ItDoku.Transports;
using ItDoku.Transports.Http;
using ItDoku.Transports.Ssh;

namespace ItDoku.Collectors.Engine;

/// <summary>A stored fingerprint: TLS certificate (address:port) or SSH host key (address).</summary>
public sealed record KnownPeer(string Kind, string Key, string Fingerprint)
{
    public static string Tls => Tr("TLS certificate");
    public static string Ssh => Tr("SSH host key");
}

/// <summary>
/// Show and forget a customer's stored certificates and host keys (UI and CLI through the same place).
/// Forgetting means: on the next contact the device counts as new again and is stored unverified. Only if the change is known
/// (firmware update, new certificate, HA partner); otherwise aborting remains the right protection.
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

    /// <returns>Number of forgotten entries.</returns>
    public static int Forget(string outputRoot, string customer, IEnumerable<KnownPeer> peers)
    {
        var dir = RunStore.CustomerDirectory(outputRoot, customer);
        var list = peers.ToList();
        return TofuStore.Forget(TlsCertificateStore.PathIn(dir), list.Where(p => p.Kind == KnownPeer.Tls).Select(p => p.Key))
               + TofuStore.Forget(SshHostKeyStore.PathIn(dir), list.Where(p => p.Kind == KnownPeer.Ssh).Select(p => p.Key));
    }

    /// <summary>
    /// Entries for a CLI argument: "address:port" matches exactly one certificate, a bare address all certificates of this
    /// address and its SSH host key.
    /// </summary>
    public static IReadOnlyList<KnownPeer> Matching(IReadOnlyList<KnownPeer> peers, string target)
    {
        var t = target.Trim();
        // Exact only for certificates (address:port); a bare address is also the key of the SSH entry and means everything.
        var exact = peers.Where(p => p.Kind == KnownPeer.Tls && string.Equals(p.Key, t, StringComparison.OrdinalIgnoreCase)).ToList();
        if (exact.Count > 0) return exact;
        var host = TlsCertificateStore.NormalizeHost(t);
        return [.. peers.Where(p => p.Kind == KnownPeer.Tls
            ? p.Key.StartsWith(host + ":", StringComparison.OrdinalIgnoreCase)
            : string.Equals(p.Key, t.Trim('[', ']'), StringComparison.OrdinalIgnoreCase))];
    }
}
