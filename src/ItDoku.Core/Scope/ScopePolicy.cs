using System.Net;

namespace ItDoku.Core.Scope;

public readonly record struct ScopeDecision(bool Allowed, string Reason);

/// <summary>
/// Zentrale Zielbereich-Sperre: Jede Verbindung der App wird vor dem Aufbau hiergegen geprüft.
/// Erlaubt ist nur, was in einem freigegebenen Bereich liegt, nicht ausgeschlossen ist und
/// (ohne ausdrückliche Freigabe) keine öffentliche Adresse ist. Damit kann auch ein
/// Tippfehler in einem Bereich keine Verbindung ins Internet auslösen.
/// </summary>
public sealed class ScopePolicy
{
    private static readonly IpRange[] PrivateRanges =
    [
        IpRange.Parse("10.0.0.0/8"),
        IpRange.Parse("172.16.0.0/12"),
        IpRange.Parse("192.168.0.0/16"),
        IpRange.Parse("100.64.0.0/10"),   // Carrier-Grade-NAT, intern genutzt
        IpRange.Parse("169.254.0.0/16"),  // Link-Local
        IpRange.Parse("127.0.0.0/8"),
        IpRange.Parse("::1/128"),
        IpRange.Parse("fc00::/7"),        // Unique Local
        IpRange.Parse("fe80::/10"),       // Link-Local
    ];

    public IReadOnlyList<IpRange> Include { get; }
    public IReadOnlyList<IpRange> Exclude { get; }

    /// <summary>
    /// Manche Unternehmen nutzen intern öffentliche Adressbereiche. Nur dann bewusst einschalten;
    /// auch dann gilt weiterhin, dass die Adresse in einem freigegebenen Bereich liegen muss.
    /// </summary>
    public bool AllowPublic { get; }

    public ScopePolicy(IEnumerable<IpRange> include, IEnumerable<IpRange>? exclude = null, bool allowPublic = false)
    {
        Include = include.ToArray();
        Exclude = (exclude ?? []).ToArray();
        AllowPublic = allowPublic;
    }

    public static ScopePolicy Parse(IEnumerable<string> include, IEnumerable<string>? exclude = null, bool allowPublic = false) =>
        new(include.Select(IpRange.Parse), (exclude ?? []).Select(IpRange.Parse), allowPublic);

    public ScopeDecision Check(IPAddress address)
    {
        var ip = IpRange.Normalize(address);
        if (!Include.Any(r => r.Contains(ip)))
            return new(false, $"{ip} liegt außerhalb der freigegebenen Bereiche");
        var ex = Exclude.FirstOrDefault(r => r.Contains(ip));
        if (ex is not null)
            return new(false, $"{ip} ist ausgeschlossen ({ex})");
        if (!AllowPublic && !IsPrivate(ip))
            return new(false, $"{ip} ist eine öffentliche Adresse (öffentliche Bereiche sind nicht freigegeben)");
        return new(true, "erlaubt");
    }

    public static bool IsPrivate(IPAddress address)
    {
        var ip = IpRange.Normalize(address);
        return PrivateRanges.Any(r => r.Contains(ip));
    }
}

/// <summary>Eine Verbindung wurde verweigert, weil das Ziel außerhalb des Zielbereichs liegt.</summary>
public sealed class ScopeViolationException(string message) : Exception(message);
