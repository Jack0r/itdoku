using System.Net;
using System.Net.Sockets;
using System.Numerics;

namespace ItDoku.Core.Scope;

/// <summary>
/// Ein IP-Bereich aus einer Eingabe wie "10.0.0.0/24", "10.0.0.5-10.0.0.20" oder "10.0.0.7".
/// IPv4 und IPv6; IPv4-gemappte IPv6-Adressen werden als IPv4 behandelt.
/// </summary>
public sealed class IpRange
{
    private readonly byte[] _start;
    private readonly byte[] _end;

    public AddressFamily Family { get; }
    public bool IsIPv4 => Family == AddressFamily.InterNetwork;
    public string Text { get; }
    /// <summary>Präfixlänge bei CIDR-Eingabe, sonst null.</summary>
    public int? Prefix { get; }

    private IpRange(byte[] start, byte[] end, AddressFamily family, string text, int? prefix)
    {
        _start = start;
        _end = end;
        Family = family;
        Text = text;
        Prefix = prefix;
    }

    public static IpRange Parse(string text)
    {
        if (TryParse(text, out var range)) return range!;
        // Häufiger Tippfehler: Host-Adresse statt Netzadresse. Nicht still erweitern, sondern nachfragen.
        var parts = text.Trim().Split('/');
        if (parts.Length == 2 && StrictParse(parts[0]) is { } ip && int.TryParse(parts[1], out var p))
            throw new FormatException($"'{text}' ist keine Netzadresse. Gemeint ist vermutlich {Network(ip, p)}/{p}.");
        throw new FormatException($"Ungültiger IP-Bereich: '{text}'");
    }

    /// <summary>
    /// Nur eindeutige Schreibweisen: IPv4 als vier Dezimalzahlen ohne führende Nullen
    /// (IPAddress.TryParse akzeptiert sonst "10" oder "192.168.1" und Oktal-/Hex-Formen).
    /// </summary>
    private static IPAddress? StrictParse(string text)
    {
        var t = text.Trim();
        if (!IPAddress.TryParse(t, out var ip)) return null;
        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            var parts = t.Split('.');
            if (parts.Length != 4) return null;
            if (parts.Any(p => p.Length == 0 || p.Length > 3 || !p.All(char.IsAsciiDigit) || p.Length > 1 && p[0] == '0'))
                return null;
        }
        return ip;
    }

    private static IPAddress Network(IPAddress ip, int prefix)
    {
        var bytes = Normalize(ip).GetAddressBytes();
        for (var i = 0; i < bytes.Length; i++)
        {
            var maskBits = Math.Clamp(prefix - i * 8, 0, 8);
            bytes[i] &= (byte)(maskBits == 0 ? 0 : 0xFF << (8 - maskBits));
        }
        return new IPAddress(bytes);
    }

    public static bool TryParse(string? text, out IpRange? range)
    {
        range = null;
        if (string.IsNullOrWhiteSpace(text)) return false;
        var t = text.Trim();

        if (t.Contains('/'))
        {
            var parts = t.Split('/');
            if (parts.Length != 2 || StrictParse(parts[0]) is not { } net || !int.TryParse(parts[1], out var prefix))
                return false;
            // Host-Bits gesetzt (10.1.2.3/8): kein gültiger Bereich, siehe Parse.
            if (!Network(net, prefix).Equals(Normalize(net)) && prefix >= 0 && prefix <= Normalize(net).GetAddressBytes().Length * 8)
                return false;
            net = Normalize(net);
            var bytes = net.GetAddressBytes();
            var bits = bytes.Length * 8;
            if (prefix < 0 || prefix > bits) return false;
            var start = new byte[bytes.Length];
            var end = new byte[bytes.Length];
            for (var i = 0; i < bytes.Length; i++)
            {
                var maskBits = Math.Clamp(prefix - i * 8, 0, 8);
                var mask = (byte)(maskBits == 0 ? 0 : 0xFF << (8 - maskBits));
                start[i] = (byte)(bytes[i] & mask);
                end[i] = (byte)(start[i] | ~mask);
            }
            range = new IpRange(start, end, net.AddressFamily, t, prefix);
            return true;
        }

        if (t.Contains('-'))
        {
            var parts = t.Split('-', 2);
            if (StrictParse(parts[0]) is not { } a || StrictParse(parts[1]) is not { } b)
                return false;
            a = Normalize(a);
            b = Normalize(b);
            if (a.AddressFamily != b.AddressFamily) return false;
            var sa = a.GetAddressBytes();
            var sb = b.GetAddressBytes();
            if (Compare(sa, sb) > 0) return false;
            range = new IpRange(sa, sb, a.AddressFamily, t, null);
            return true;
        }

        if (StrictParse(t) is not { } single) return false;
        single = Normalize(single);
        var sbytes = single.GetAddressBytes();
        range = new IpRange(sbytes, (byte[])sbytes.Clone(), single.AddressFamily, t, null);
        return true;
    }

    public static IPAddress Normalize(IPAddress ip) => ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;

    public bool Contains(IPAddress ip)
    {
        ip = Normalize(ip);
        if (ip.AddressFamily != Family) return false;
        var b = ip.GetAddressBytes();
        return Compare(b, _start) >= 0 && Compare(b, _end) <= 0;
    }

    public BigInteger Count => ToBig(_end) - ToBig(_start) + 1;

    /// <summary>
    /// Alle Host-Adressen (nur IPv4). Bei CIDR bis /30 ohne Netz- und Broadcast-Adresse.
    /// </summary>
    public IEnumerable<IPAddress> EnumerateHosts()
    {
        if (Family != AddressFamily.InterNetwork)
            throw new NotSupportedException("Aufzählen ist nur für IPv4-Bereiche möglich.");
        var start = ToUInt(_start);
        var end = ToUInt(_end);
        if (Prefix is <= 30)
        {
            start++;
            end--;
        }
        for (var v = start; v <= end && v >= start; v++)
        {
            yield return new IPAddress(new[] { (byte)(v >> 24), (byte)(v >> 16), (byte)(v >> 8), (byte)v });
            if (v == uint.MaxValue) yield break;
        }
    }

    public override string ToString() => Text;

    private static uint ToUInt(byte[] b) => (uint)(b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3]);

    private static BigInteger ToBig(byte[] b) => new(b, isUnsigned: true, isBigEndian: true);

    private static int Compare(byte[] a, byte[] b)
    {
        for (var i = 0; i < a.Length; i++)
        {
            var c = a[i].CompareTo(b[i]);
            if (c != 0) return c;
        }
        return 0;
    }
}
