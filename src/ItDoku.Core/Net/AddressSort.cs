namespace ItDoku.Core.Net;

/// <summary>
/// Order of addresses in list, discovery and document: IPv4 numerically, then IPv6, then names (ignoring case). One place for
/// all, so that UI and document sort the same way.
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

    /// <summary>The same comparison as text (for the UI's sorted, grouped view).</summary>
    public static string SortKey(string address)
    {
        var (rank, bytes) = Key(address);
        return $"{rank}{Convert.ToHexString(bytes)}|{address.Trim().ToLowerInvariant()}";
    }

    // IPv4 has 4 bytes; AddressFamily (System.Net.Sockets) is deliberately left out (architecture test of the ViewModels).
    private static (int Rank, byte[] Bytes) Key(string address) =>
        System.Net.IPAddress.TryParse(address.Trim(), out var ip)
            ? (ip.GetAddressBytes().Length == 4 ? 0 : 1, ip.GetAddressBytes())
            : (2, []);
}
