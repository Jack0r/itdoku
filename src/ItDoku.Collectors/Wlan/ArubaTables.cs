using System.Text.Json;
using System.Text.RegularExpressions;

namespace ItDoku.Collectors.Wlan;

/// <summary>
/// Tabellen aus Show-Befehlen von Aruba (eigener Code; Formate nach den Handbüchern des Herstellers und verbreiteten Clients).
/// Spalten werden über ihren Namen gefunden, nie über ihre Stelle, und es werden nur benannte Spalten übernommen: Spalten wie
/// „Password“, „PASSWD“ oder „Key“ gelangen so nie ins Modell.
/// </summary>
internal static partial class ArubaTables
{
    /// <summary>Zeile einer Tabelle: Wert einer Spalte über einen oder mehrere mögliche Namen (z. B. „IP Address|IP“).</summary>
    internal sealed class Row(IReadOnlyDictionary<string, string> cells)
    {
        /// <summary>Erster echter Wert unter den Namen (ein Platzhalter wie „--“ in der ersten Spalte verdeckt keinen in der nächsten).</summary>
        public string? this[string names] =>
            names.Split('|').Select(n => cells.GetValueOrDefault(Key(n))).FirstOrDefault(v => v is not null && !IsPlaceholder(v))?.Trim();

        /// <summary>Ob die Zeile eine der Spalten überhaupt hat (auch mit Platzhalter als Wert).</summary>
        public bool Has(string names) => names.Split('|').Any(n => cells.ContainsKey(Key(n)));
    }

    /// <summary>Spaltenname ohne Groß-/Kleinschreibung, Leer- und Satzzeichen („Serial #“ = „serial“).</summary>
    private static string Key(string name) => new(name.Where(char.IsLetterOrDigit).Select(char.ToLowerInvariant).ToArray());

    /// <summary>Platzhalter der CLI für „kein Wert“.</summary>
    private static bool IsPlaceholder(string value) => value.Trim() is "" or "-" or "--" or "N/A" or "n/a" or "NA";

    // ---------- AOS 8 (JSON) ----------

    /// <summary>
    /// Tabelle aus der JSON-Antwort eines Show-Befehls von AOS 8: ein Feld mit dem Titel der Tabelle als Liste von Zeilen. Gesucht
    /// wird die Tabelle, die alle verlangten Spalten hat (Titel sind nicht dokumentiert). Leere Liste nur, wenn die Antwort
    /// ausschließlich leere Tabellen enthält; null, wenn eine Tabelle mit Zeilen nicht passt oder gar keine da ist (unbekanntes
    /// Format statt still „keine Einträge“).
    /// </summary>
    public static List<Row>? Aos8(JsonElement root, params string[] required)
    {
        var sawEmpty = false;
        var sawOther = false;
        foreach (var p in root.EnumerateObject())
        {
            if (p.Name.StartsWith('_') || p.Value.ValueKind != JsonValueKind.Array) continue;
            var rows = p.Value.EnumerateArray().Where(r => r.ValueKind == JsonValueKind.Object).Select(Aos8Row).ToList();
            if (rows.Count == 0) sawEmpty = true;
            else if (required.All(names => rows.Any(r => r.Has(names)))) return rows;
            else sawOther = true;
        }
        return sawEmpty && !sawOther ? [] : null;
    }

    private static Row Aos8Row(JsonElement e)
    {
        var cells = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var c in e.EnumerateObject())
        {
            var value = c.Value.ValueKind switch
            {
                JsonValueKind.String => c.Value.GetString(),
                JsonValueKind.Number => c.Value.GetRawText(),
                JsonValueKind.Null => "",
                _ => null,
            };
            if (value is not null) cells.TryAdd(Key(c.Name), value);
        }
        return new Row(cells);
    }

    /// <summary>Textzeilen („_data“) einer Antwort von AOS 8, z. B. von show version.</summary>
    public static IEnumerable<string> Aos8Lines(JsonElement root) =>
        root.TryGetProperty("_data", out var d) && d.ValueKind == JsonValueKind.Array
            ? d.EnumerateArray().Where(l => l.ValueKind == JsonValueKind.String).SelectMany(l => l.GetString()!.Split('\n'))
            : [];

    // ---------- Instant (Text) ----------

    /// <summary>
    /// Textausgabe von Instant als Tabellen: Kopfzeile über einer Strichzeile mit mindestens zwei Gruppen („Name IP Address“ über
    /// „---- ----------“). Die Gruppen geben Zahl und Lage der Spalten. Eine Zeile wird an den Spaltenanfängen zerlegt, wenn dort
    /// jeweils eine Lücke steht (ausgerichtete Ausgabe: Werte dürfen Leerzeichen enthalten, Zellen leer sein), sonst nach Leerraum,
    /// wenn das genau die Spaltenzahl ergibt (so wie im Beispiel des Herstellers); passt beides nicht, zählt sie als nicht lesbar.
    /// Eine Tabelle endet an einer Leerzeile.
    /// </summary>
    public static List<(string[] Columns, List<Row> Rows, int Unreadable)> InstantTables(string output)
    {
        var lines = output.Replace("\r", "", StringComparison.Ordinal).Split('\n');
        var tables = new List<(string[], List<Row>, int)>();
        for (var i = 1; i < lines.Length; i++)
        {
            var groups = Dashes().Matches(lines[i]);
            if (groups.Count < 2 || !DashLine().IsMatch(lines[i])) continue;
            var header = lines[i - 1];
            var starts = groups.Select(g => g.Index).ToArray();
            var names = starts.Select((s, k) => Key(Slice(header, s, k + 1 < starts.Length ? starts[k + 1] : int.MaxValue))).ToArray();
            if (names.Any(n => n.Length == 0)) continue;
            var rows = new List<Row>();
            var unreadable = 0;
            for (i++; i < lines.Length && lines[i].Trim().Length > 0; i++)
            {
                if (Cells(lines[i], starts, groups.Select(g => g.Index + g.Length).ToArray()) is { } cells)
                {
                    var map = new Dictionary<string, string>(StringComparer.Ordinal);
                    for (var k = 0; k < names.Length; k++) map.TryAdd(names[k], cells[k]);
                    rows.Add(new Row(map));
                }
                else unreadable++;
            }
            tables.Add((names, rows, unreadable));
        }
        return tables;
    }

    /// <summary>Erste Tabelle, deren Kopf alle verlangten Spalten hat (Namen wie bei <see cref="Row"/>; auch ohne Zeilen), sonst null.</summary>
    public static (List<Row> Rows, int Unreadable)? Instant(string output, params string[] required)
    {
        foreach (var (columns, rows, unreadable) in InstantTables(output))
            if (required.All(names => names.Split('|').Any(n => columns.Contains(Key(n), StringComparer.Ordinal)))) return (rows, unreadable);
        return null;
    }

    private static string[]? Cells(string line, int[] starts, int[] ends)
    {
        // Ausgerichtet: Zwischen dem Ende jeder Strichgruppe und dem nächsten Spaltenanfang steht nur Leerraum (die Striche sind so
        // breit wie der längste Wert). Ein Anfang hinter dem Zeilenende ist eine leere Zelle.
        if (starts.Skip(1).Select((s, k) => (From: ends[k], To: s)).All(gap => Slice(line, gap.From, gap.To).Trim().Length == 0))
            return starts.Select((s, k) => Slice(line, s, k + 1 < starts.Length ? starts[k + 1] : int.MaxValue).Trim()).ToArray();
        var tokens = line.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        return tokens.Length == starts.Length ? tokens : null;
    }

    private static string Slice(string text, int start, int end) =>
        start >= text.Length ? "" : text[start..Math.Min(end, text.Length)];

    [GeneratedRegex("-+", RegexOptions.CultureInvariant)]
    private static partial Regex Dashes();

    [GeneratedRegex(@"^[ -]+\z", RegexOptions.CultureInvariant)]
    private static partial Regex DashLine();
}
