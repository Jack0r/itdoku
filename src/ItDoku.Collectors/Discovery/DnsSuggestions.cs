using System.Net;
using ItDoku.Collectors.Engine;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Core.Scope;

namespace ItDoku.Collectors.Discovery;

/// <summary>Suggested DNS server. <see cref="Problem"/>: why it would not be asked as it is (outside the ranges).</summary>
public sealed record DnsSuggestion(string Address, string Reason, string? Problem);

/// <summary>
/// Suggestions for the customer's DNS servers, without a single query: in AD domains the domain controllers are the
/// authoritative DNS servers (they know the internal zones), then other systems with a DNS port, last the private DNS servers
/// of this machine (from the customer via DHCP, often a router with forwarding).
/// </summary>
public static class DnsSuggestions
{
    public const int MaxSuggestions = 10;

    /// <param name="scope">Target range as entered; null if the ranges cannot be read (yet).</param>
    /// <param name="local">Private DNS servers of this machine's network cards.</param>
    /// <param name="known">Devices from discovery or an earlier run (with open ports).</param>
    /// <param name="listed">Servers already entered: are not suggested again.</param>
    public static IReadOnlyList<DnsSuggestion> Suggest(ScopePolicy? scope, IEnumerable<IPAddress> local, IEnumerable<Target> known, IEnumerable<string> listed)
    {
        var taken = new HashSet<IPAddress>(listed.Select(s => IPAddress.TryParse(s.Trim(), out var ip) ? IpRange.Normalize(ip) : null).OfType<IPAddress>());
        var found = new Dictionary<IPAddress, (int Rank, string Reason)>();
        void Add(IPAddress ip, int rank, string reason)
        {
            ip = IpRange.Normalize(ip);
            if (taken.Contains(ip) || IPAddress.IsLoopback(ip)) return;
            // The best source counts (a DC that is also set on the network card remains a DC).
            if (!found.TryGetValue(ip, out var had) || rank < had.Rank) found[ip] = (rank, reason);
        }
        foreach (var t in known)
        {
            if (t.Excluded || !IPAddress.TryParse(t.Address, out var ip)) continue;
            var name = TargetFacts.NameOf(t) is { } n && n != t.Address ? $" {n}" : "";
            // Runs from before ITDoku had the DNS port in discovery do not know port 53: a DC (Kerberos and LDAP) counts even
            // without it.
            if (CollectorCatalog.IsDomainController(t))
                Add(ip, 0, Tr($"Domain controller{name} (Kerberos and LDAP open{(t.OpenPorts.Contains(53) ? Tr(", DNS port open") : "")})"));
            else if (t.OpenPorts.Contains(53)) Add(ip, 1, Tr($"DNS port open{name}"));
        }
        foreach (var ip in local) Add(ip, 2, Tr("DNS server of this computer"));
        return found.OrderBy(f => f.Value.Rank).ThenBy(f => f.Key.GetAddressBytes(), ByteOrder.Instance)
            .Take(MaxSuggestions)
            .Select(f => new DnsSuggestion(f.Key.ToString(), f.Value.Reason, Problem(scope, f.Key)))
            .ToList();
    }

    private static string? Problem(ScopePolicy? scope, IPAddress ip) =>
        scope is null ? Tr("Check the target ranges")
        : scope.Check(ip) is { Allowed: false } d ? Tr($"{d.Reason} (add the range)")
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
