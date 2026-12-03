using System.Net;
using ItDoku.Collectors.Engine;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Core.Scope;

namespace ItDoku.Collectors.Discovery;

/// <summary>Vorgeschlagener DNS-Server. <see cref="Problem"/>: warum er so nicht gefragt würde (außerhalb der Bereiche).</summary>
public sealed record DnsSuggestion(string Address, string Reason, string? Problem);

/// <summary>
/// Vorschläge für die DNS-Server des Kunden, ohne eine einzige Abfrage: In AD-Domänen sind die Domänencontroller die
/// maßgeblichen DNS-Server (sie kennen die internen Zonen), danach andere Systeme mit DNS-Port, zuletzt die privaten
/// DNS-Server dieses Rechners (über DHCP vom Kunden, oft ein Router mit Weiterleitung).
/// </summary>
public static class DnsSuggestions
{
    public const int MaxSuggestions = 10;

    /// <param name="scope">Zielbereich wie eingegeben; null, wenn die Bereiche (noch) nicht lesbar sind.</param>
    /// <param name="local">Private DNS-Server der Netzwerkkarten dieses Rechners.</param>
    /// <param name="known">Geräte aus der Suche oder einem früheren Lauf (mit offenen Ports).</param>
    /// <param name="listed">Schon eingetragene Server: werden nicht noch einmal vorgeschlagen.</param>
    public static IReadOnlyList<DnsSuggestion> Suggest(ScopePolicy? scope, IEnumerable<IPAddress> local, IEnumerable<Target> known, IEnumerable<string> listed)
    {
        var taken = new HashSet<IPAddress>(listed.Select(s => IPAddress.TryParse(s.Trim(), out var ip) ? IpRange.Normalize(ip) : null).OfType<IPAddress>());
        var found = new Dictionary<IPAddress, (int Rank, string Reason)>();
        void Add(IPAddress ip, int rank, string reason)
        {
            ip = IpRange.Normalize(ip);
            if (taken.Contains(ip) || IPAddress.IsLoopback(ip)) return;
            // Die beste Quelle zählt (ein DC, der auch an der Netzwerkkarte steht, bleibt ein DC).
            if (!found.TryGetValue(ip, out var had) || rank < had.Rank) found[ip] = (rank, reason);
        }
        foreach (var t in known)
        {
            if (t.Excluded || !IPAddress.TryParse(t.Address, out var ip)) continue;
            var name = TargetFacts.NameOf(t) is { } n && n != t.Address ? $" {n}" : "";
            // Läufe vor ITDoku mit DNS-Port in der Suche kennen Port 53 nicht: Ein DC (Kerberos und LDAP) zählt auch ohne ihn.
            if (CollectorCatalog.IsDomainController(t))
                Add(ip, 0, $"Domänencontroller{name} (Kerberos und LDAP offen{(t.OpenPorts.Contains(53) ? ", DNS-Port offen" : "")})");
            else if (t.OpenPorts.Contains(53)) Add(ip, 1, $"DNS-Port offen{name}");
        }
        foreach (var ip in local) Add(ip, 2, "DNS-Server dieses Rechners");
        return found.OrderBy(f => f.Value.Rank).ThenBy(f => f.Key.GetAddressBytes(), ByteOrder.Instance)
            .Take(MaxSuggestions)
            .Select(f => new DnsSuggestion(f.Key.ToString(), f.Value.Reason, Problem(scope, f.Key)))
            .ToList();
    }

    private static string? Problem(ScopePolicy? scope, IPAddress ip) =>
        scope is null ? "Zielbereiche prüfen"
        : scope.Check(ip) is { Allowed: false } d ? $"{d.Reason} (Bereich ergänzen)"
        : null;

    private sealed class ByteOrder : IComparer<byte[]>
    {
        public static readonly ByteOrder Instance = new();

        public int Compare(byte[]? x, byte[]? y)
        {
            if (x is null || y is null) return Comparer<byte[]?>.Default.Compare(x, y);
            if (x.Length != y.Length) return x.Length.CompareTo(y.Length);
            for (var i = 0; i < x.Length; i++)
                if (x[i] != y[i]) return x[i].CompareTo(y[i]);
            return 0;
        }
    }
}
