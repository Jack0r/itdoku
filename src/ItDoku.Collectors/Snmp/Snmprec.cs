using System.Globalization;
using System.Text;
using ItDoku.Transports.Snmp;

namespace ItDoku.Collectors.Snmp;

/// <summary>
/// Schreibt Werte im snmprec-Format des SNMP-Simulators snmpsim: je Zeile „OID|Typ|Wert“, Typ als BER-Kennung (2 Integer32,
/// 4 Octet-String, 6 OID, 64 IpAddress, 65 Counter32, 66 Gauge32, 67 TimeTicks, 70 Counter64), nicht lesbare Octet-Strings
/// hexadezimal („4x“). snmpsim verlangt nach OID sortierte Zeilen ohne doppelte OID; Kommentare sind nicht dokumentiert
/// und stehen deshalb nicht in der Datei.
/// </summary>
internal static class Snmprec
{
    private static readonly Dictionary<string, int> Tags = new(StringComparer.Ordinal)
    {
        ["Integer32"] = 2,
        ["OctetString"] = 4,
        ["ObjectIdentifier"] = 6,
        ["IPAddress"] = 64,
        ["Counter32"] = 65,
        ["Gauge32"] = 66,
        ["Unsigned32"] = 66,
        ["TimeTicks"] = 67,
        ["Counter64"] = 70,
    };

    /// <summary>Ob ein Wert dieses Typs geschrieben werden kann (Opaque und Unbekanntes nicht: der Wert liegt nur als Text vor).</summary>
    public static bool IsSupported(string type) => Tags.ContainsKey(type);

    public static string Write(IEnumerable<SnmpValue> values)
    {
        // Numerisch sortiert (1.3.6.1.2.1.2 vor 1.3.6.1.2.1.10), bei doppelter OID gilt der letzte Wert.
        var byOid = new Dictionary<string, SnmpValue>(StringComparer.Ordinal);
        foreach (var v in values)
            if (IsSupported(v.Type)) byOid[v.Oid] = v;
        var sb = new StringBuilder();
        foreach (var v in byOid.Values.OrderBy(v => Arcs(v.Oid), OidOrder.Instance))
            sb.Append(v.Oid).Append('|').Append(Field(v)).Append('\n');
        return sb.ToString();
    }

    private static string Field(SnmpValue v)
    {
        var tag = Tags[v.Type];
        if (tag != 4) return $"{tag.ToString(CultureInfo.InvariantCulture)}|{v.Value}";
        var bytes = v.Raw ?? Encoding.UTF8.GetBytes(v.Value);
        return IsPlain(bytes) ? "4|" + Encoding.ASCII.GetString(bytes) : "4x|" + Convert.ToHexStringLower(bytes);
    }

    /// <summary>Klartext nur für druckbares ASCII ohne Trennzeichen und ohne Leerzeichen am Rand (snmpsim könnte sie kürzen).</summary>
    private static bool IsPlain(byte[] bytes) =>
        bytes.All(b => b is >= 0x20 and <= 0x7E && b != (byte)'|')
        && (bytes.Length == 0 || (bytes[0] != (byte)' ' && bytes[^1] != (byte)' '));

    private static uint[] Arcs(string oid) => oid.Split('.').Select(p => uint.Parse(p, NumberStyles.None, CultureInfo.InvariantCulture)).ToArray();

    private sealed class OidOrder : IComparer<uint[]>
    {
        public static readonly OidOrder Instance = new();

        public int Compare(uint[]? x, uint[]? y)
        {
            for (var i = 0; i < Math.Min(x!.Length, y!.Length); i++)
                if (x[i] != y[i]) return x[i].CompareTo(y[i]);
            return x.Length.CompareTo(y.Length);
        }
    }
}
