namespace ItDoku.Core.Net;

/// <summary>
/// Reihenfolge von Adressen in Liste, Suche und Dokument: IPv4 numerisch, dann IPv6, dann Namen (ohne Rücksicht auf
/// Groß-/Kleinschreibung). Eine Stelle für alle, damit Oberfläche und Dokument gleich sortieren.
/// </summary>
public static class AddressSort
{
    public static readonly IComparer<string> Comparer = Comparer<string>.Create(Compare);

    public static int Compare(string a, string b)
    {
        var (ka, kb) = (Key(a), Key(b));
        var c = ka.Rank.CompareTo(kb.Rank);
        if (c != 0) return c;
        for (var i = 0; i < Math.Min(ka.Bytes.Length, kb.Bytes.Length); i++)
        {
            c = ka.Bytes[i].CompareTo(kb.Bytes[i]);
            if (c != 0) return c;
        }
        return string.Compare(a.Trim(), b.Trim(), StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Derselbe Vergleich als Text (für die sortierte, gruppierte Ansicht der Oberfläche).</summary>
    public static string SortKey(string address)
    {
        var (rank, bytes) = Key(address);
        return $"{rank}{Convert.ToHexString(bytes)}|{address.Trim().ToLowerInvariant()}";
    }

    // IPv4 hat 4 Byte; AddressFamily (System.Net.Sockets) bleibt bewusst außen vor (Architekturtest der ViewModels).
    private static (int Rank, byte[] Bytes) Key(string address) =>
        System.Net.IPAddress.TryParse(address.Trim(), out var ip)
            ? (ip.GetAddressBytes().Length == 4 ? 0 : 1, ip.GetAddressBytes())
            : (2, []);
}
