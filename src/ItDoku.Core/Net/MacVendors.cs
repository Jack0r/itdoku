using System.Collections.Frozen;
using System.Text;

namespace ItDoku.Core.Net;

/// <summary>
/// MAC addresses as text (form "AA-BB-CC-DD-EE-FF") and vendor of the network card from the built-in IEEE list
/// (mac-vendors.tsv, generated with build/update-oui.ps1). The list is only read from the program file: no download, no file on
/// the customer computer.
/// </summary>
public static class MacVendors
{
    /// <summary>Displayed "vendor" for locally administered addresses: they have no vendor (random MAC, some VMs).</summary>
    public static string LocallyAdministered => Tr("locally administered (no vendor)");

    private const string RegistrationAuthority = "IEEE Registration Authority";

    private static readonly Lazy<(FrozenDictionary<string, string> Map, string? Date)> Table = new(Load);

    /// <summary>Uniform form "AA-BB-CC-DD-EE-FF" for 6 bytes in a common notation, otherwise null.</summary>
    public static string? Normalize(string? mac)
    {
        if (string.IsNullOrWhiteSpace(mac)) return null;
        var hex = new StringBuilder(12);
        foreach (var c in mac.Trim())
        {
            if (Uri.IsHexDigit(c)) hex.Append(char.ToUpperInvariant(c));
            else if (c is not ('-' or ':' or '.' or ' ')) return null;
        }
        if (hex.Length != 12) return null;
        return string.Join('-', Enumerable.Range(0, 6).Select(i => hex.ToString(i * 2, 2)));
    }

    /// <summary>Text for 6 bytes, otherwise null.</summary>
    public static string? Format(ReadOnlySpan<byte> bytes) =>
        bytes.Length == 6 ? string.Join('-', bytes.ToArray().Select(b => b.ToString("X2"))) : null;

    /// <summary>
    /// Address of a single network card: not 00-00-00-00-00-00, no group or broadcast address (lowest bit of the first byte).
    /// Other neighbour table entries (multicast, incomplete) are not a device.
    /// </summary>
    public static bool IsUnicast(string? mac) =>
        Normalize(mac) is { } m && m != "00-00-00-00-00-00" && (Convert.ToByte(m[..2], 16) & 0x01) == 0;

    /// <summary>Second lowest bit of the first byte: assigned by the device itself (random MAC), not by a vendor.</summary>
    public static bool IsLocallyAdministered(string mac) => (Convert.ToByte(Normalize(mac)![..2], 16) & 0x02) != 0;

    /// <summary>
    /// Vendor of the network card, longest matching prefix first (36, 28, then 24 bits). Locally administered addresses: <see
    /// cref="LocallyAdministered"/>. Unknown, only registered as an IEEE block, or invalid: null.
    /// </summary>
    public static string? Vendor(string? mac)
    {
        if (!IsUnicast(mac)) return null;
        var hex = Normalize(mac)!.Replace("-", "", StringComparison.Ordinal);
        if (IsLocallyAdministered(hex)) return LocallyAdministered;
        foreach (var length in (int[])[9, 7, 6])
            if (Table.Value.Map.TryGetValue(hex[..length], out var vendor))
                // Blocks that the IEEE splits into smaller prefixes: without a matching smaller prefix the vendor is unknown.
                return vendor == RegistrationAuthority ? null : vendor;
        return null;
    }

    /// <summary>Number of built-in prefixes.</summary>
    public static int Count => Table.Value.Map.Count;

    /// <summary>Date of the list ("as of 2026-12-03") from its header line, otherwise null.</summary>
    public static string? ListDate => Table.Value.Date;

    private static (FrozenDictionary<string, string>, string?) Load()
    {
        using var stream = typeof(MacVendors).Assembly.GetManifestResourceStream("ItDoku.Core.mac-vendors.tsv")
            ?? throw new InvalidOperationException(Tr("Vendor list missing from the program file"));
        using var reader = new StreamReader(stream, Encoding.UTF8);
        var table = new Dictionary<string, string>(StringComparer.Ordinal);
        string? date = null;
        while (reader.ReadLine() is { } line)
        {
            if (line.StartsWith('#'))
            {
                if (System.Text.RegularExpressions.Regex.Match(line, @"as of (\d{4}-\d{2}-\d{2})") is { Success: true } m) date = m.Groups[1].Value;
                continue;
            }
            var tab = line.IndexOf('\t');
            if (tab is 6 or 7 or 9) table[line[..tab]] = line[(tab + 1)..];
        }
        return (table.ToFrozenDictionary(StringComparer.Ordinal), date);
    }
}
