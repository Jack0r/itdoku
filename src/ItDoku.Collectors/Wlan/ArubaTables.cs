using System.Text.Json;
using System.Text.RegularExpressions;

namespace ItDoku.Collectors.Wlan;

/// <summary>
/// Tables from Aruba show commands (own code; formats per the vendor's manuals and common clients).
/// Columns are found by their name, never by their position, and only named columns are taken over: columns such as "Password",
/// "PASSWD" or "Key" thus never get into the model.
/// </summary>
internal static partial class ArubaTables
{
    /// <summary>Row of a table: value of a column via one or more possible names (e.g. "IP Address|IP").</summary>
    internal sealed class Row(IReadOnlyDictionary<string, string> cells)
    {
        /// <summary>First real value among the names (a placeholder such as "--" in the first column does not hide one in the
        /// next).</summary>
        public string? this[string names] =>
            names.Split('|').Select(n => cells.GetValueOrDefault(Key(n))).FirstOrDefault(v => v is not null && !IsPlaceholder(v))?.Trim();

        /// <summary>Whether the row has one of the columns at all (also with a placeholder as value).</summary>
        public bool Has(string names) => names.Split('|').Any(n => cells.ContainsKey(Key(n)));
    }

    /// <summary>Column name ignoring case, spaces and punctuation ("Serial #" = "serial").</summary>
    private static string Key(string name) => new(name.Where(char.IsLetterOrDigit).Select(char.ToLowerInvariant).ToArray());

    /// <summary>CLI placeholder for "no value".</summary>
    private static bool IsPlaceholder(string value) => value.Trim() is "" or "-" or "--" or "N/A" or "n/a" or "NA";

    // ---------- AOS 8 (JSON) ----------

    /// <summary>
    /// Table from the JSON response of an AOS 8 show command: a field with the title of the table as a list of rows. The table
    /// that has all required columns is searched for (titles are not documented). Empty list only if the response contains
    /// nothing but empty tables; null if a table with rows does not match or there is none at all (unknown format instead of a
    /// silent "no entries").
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

    /// <summary>Text lines ("_data") of an AOS 8 response, e.g. from show version.</summary>
    public static IEnumerable<string> Aos8Lines(JsonElement root) =>
        root.TryGetProperty("_data", out var d) && d.ValueKind == JsonValueKind.Array
            ? d.EnumerateArray().Where(l => l.ValueKind == JsonValueKind.String).SelectMany(l => l.GetString()!.Split('\n'))
            : [];

    // ---------- Instant (text) ----------

    /// <summary>
    /// Instant text output as tables: header line above a line of dashes with at least two groups ("Name IP Address" above
    /// "---- ----------"). The groups give the number and position of the columns. A row is split at the column starts if there
    /// is a gap before each of them (aligned output: values may contain spaces, cells may be empty), otherwise at whitespace if
    /// that yields exactly the number of columns (as in the vendor's example); if neither fits, it counts as not readable.
    /// A table ends at an empty line.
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

    /// <summary>First table whose header has all required columns (names as with <see cref="Row"/>; also without rows),
    /// otherwise null.</summary>
    public static (List<Row> Rows, int Unreadable)? Instant(string output, params string[] required)
    {
        foreach (var (columns, rows, unreadable) in InstantTables(output))
            if (required.All(names => names.Split('|').Any(n => columns.Contains(Key(n), StringComparer.Ordinal)))) return (rows, unreadable);
        return null;
    }

    private static string[]? Cells(string line, int[] starts, int[] ends)
    {
        // Aligned: between the end of each dash group and the next column start there is only whitespace (the dashes are as
        // wide as the longest value). A start beyond the end of the line is an empty cell.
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
