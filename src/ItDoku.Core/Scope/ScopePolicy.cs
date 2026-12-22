using System.Net;

namespace ItDoku.Core.Scope;

public readonly record struct ScopeDecision(bool Allowed, string Reason);

/// <summary>
/// Central target range guard: every connection of the app is checked against it before it is established.
/// Allowed is only what lies in an approved range, is not excluded and
/// (without explicit approval) is not a public address. This way even a
/// typo in a range cannot trigger a connection to the internet.
/// </summary>
public sealed class ScopePolicy
{
    private static readonly IpRange[] PrivateRanges =
    [
        IpRange.Parse("10.0.0.0/8"),
        IpRange.Parse("172.16.0.0/12"),
        IpRange.Parse("192.168.0.0/16"),
        IpRange.Parse("100.64.0.0/10"),   // Carrier-grade NAT, used internally
        IpRange.Parse("169.254.0.0/16"),  // Link-Local
        IpRange.Parse("127.0.0.0/8"),
        IpRange.Parse("::1/128"),
        IpRange.Parse("fc00::/7"),        // Unique Local
        IpRange.Parse("fe80::/10"),       // Link-Local
    ];

    public IReadOnlyList<IpRange> Include { get; }
    public IReadOnlyList<IpRange> Exclude { get; }

    /// <summary>
    /// Some companies use public address ranges internally. Only then switch this on deliberately;
    /// even then the address must still lie in an approved range.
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
            return new(false, Tr($"{ip} is outside the allowed ranges"));
        var ex = Exclude.FirstOrDefault(r => r.Contains(ip));
        if (ex is not null)
            return new(false, Tr($"{ip} is excluded ({ex})"));
        if (!AllowPublic && !IsPrivate(ip))
            return new(false, Tr($"{ip} is a public address (public ranges are not allowed)"));
        return new(true, Tr("allowed"));
    }

    public static bool IsPrivate(IPAddress address)
    {
        var ip = IpRange.Normalize(address);
        return PrivateRanges.Any(r => r.Contains(ip));
    }
}

/// <summary>A connection was refused because the target lies outside the target range.</summary>
public sealed class ScopeViolationException(string message) : Exception(message);
