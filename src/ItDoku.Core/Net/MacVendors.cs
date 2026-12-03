using System.Collections.Frozen;
using System.Text;

namespace ItDoku.Core.Net;

/// <summary>
/// MAC-Adressen als Text (Form „AA-BB-CC-DD-EE-FF“) und Hersteller der Netzwerkkarte aus der eingebauten Liste der IEEE
/// (mac-vendors.tsv, erzeugt mit build/update-oui.ps1). Die Liste wird nur aus der Programmdatei gelesen: kein Download,
/// keine Datei auf dem Kundenrechner.
/// </summary>
public static class MacVendors
{
    /// <summary>Angezeigter „Hersteller“ für lokal vergebene Adressen: Die haben keinen Hersteller (zufällige MAC, manche VMs).</summary>
    public const string LocallyAdministered = "lokal vergeben (kein Hersteller)";

    private const string RegistrationAuthority = "IEEE Registration Authority";

    private static readonly Lazy<(FrozenDictionary<string, string> Map, string? Date)> Table = new(Load);

    /// <summary>Einheitliche Form „AA-BB-CC-DD-EE-FF“ für 6 Bytes in üblicher Schreibweise, sonst null.</summary>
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

    /// <summary>Text für 6 Bytes, sonst null.</summary>
    public static string? Format(ReadOnlySpan<byte> bytes) =>
        bytes.Length == 6 ? string.Join('-', bytes.ToArray().Select(b => b.ToString("X2"))) : null;

    /// <summary>
    /// Adresse einer einzelnen Netzwerkkarte: nicht 00-00-00-00-00-00, keine Gruppen- oder Broadcast-Adresse
    /// (niedrigstes Bit des ersten Bytes). Andere Einträge der Nachbartabelle (Multicast, unvollständig) sind kein Gerät.
    /// </summary>
    public static bool IsUnicast(string? mac) =>
        Normalize(mac) is { } m && m != "00-00-00-00-00-00" && (Convert.ToByte(m[..2], 16) & 0x01) == 0;

    /// <summary>Zweitniedrigstes Bit des ersten Bytes: vom Gerät selbst vergeben (zufällige MAC), nicht von einem Hersteller.</summary>
    public static bool IsLocallyAdministered(string mac) => (Convert.ToByte(Normalize(mac)![..2], 16) & 0x02) != 0;

    /// <summary>
    /// Hersteller der Netzwerkkarte, längstes passendes Präfix zuerst (36, 28, dann 24 Bit). Lokal vergebene Adressen:
    /// <see cref="LocallyAdministered"/>. Unbekannt, nur als Block der IEEE eingetragen oder ungültig: null.
    /// </summary>
    public static string? Vendor(string? mac)
    {
        if (!IsUnicast(mac)) return null;
        var hex = Normalize(mac)!.Replace("-", "", StringComparison.Ordinal);
        if (IsLocallyAdministered(hex)) return LocallyAdministered;
        foreach (var length in (int[])[9, 7, 6])
            if (Table.Value.Map.TryGetValue(hex[..length], out var vendor))
                // Blöcke, die die IEEE in kleinere Präfixe aufteilt: ohne passendes kleineres Präfix ist der Hersteller unbekannt.
                return vendor == RegistrationAuthority ? null : vendor;
        return null;
    }

    /// <summary>Anzahl der eingebauten Präfixe.</summary>
    public static int Count => Table.Value.Map.Count;

    /// <summary>Stand der Liste („Stand 2026-12-03“) aus ihrer Kopfzeile, sonst null.</summary>
    public static string? ListDate => Table.Value.Date;

    private static (FrozenDictionary<string, string>, string?) Load()
    {
        using var stream = typeof(MacVendors).Assembly.GetManifestResourceStream("ItDoku.Core.mac-vendors.tsv")
            ?? throw new InvalidOperationException("Herstellerliste fehlt in der Programmdatei");
        using var reader = new StreamReader(stream, Encoding.UTF8);
        var table = new Dictionary<string, string>(StringComparer.Ordinal);
        string? date = null;
        while (reader.ReadLine() is { } line)
        {
            if (line.StartsWith('#'))
            {
                if (System.Text.RegularExpressions.Regex.Match(line, @"Stand \d{4}-\d{2}-\d{2}") is { Success: true } m) date = m.Value;
                continue;
            }
            var tab = line.IndexOf('\t');
            if (tab is 6 or 7 or 9) table[line[..tab]] = line[(tab + 1)..];
        }
        return (table.ToFrozenDictionary(StringComparer.Ordinal), date);
    }
}
