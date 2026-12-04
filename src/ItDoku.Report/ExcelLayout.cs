using System.Globalization;
using System.Text.RegularExpressions;

namespace ItDoku.Report;

/// <summary>Art einer Spalte im Excel-Export: Text wie im Dokument, sonst echte Zahl bzw. Datum.</summary>
public enum ExcelColumnKind { Text, Number, Date, DateTime }

/// <summary>Ein Tabellenblatt: Kopfzeile, Zeilen (nur Text, wie im Dokument) und die Art jeder Spalte.</summary>
/// <param name="Chapter">Kapitel des Dokuments (für das Inhaltsblatt).</param>
/// <param name="Title">Lange Bezeichnung (für das Inhaltsblatt); <paramref name="Name"/> ist der kurze Blattname.</param>
/// <param name="Truncated">Zeilen, die über der Grenze eines Blatts lagen und fehlen.</param>
public sealed record ExcelSheet(string Name, string Chapter, string Title, IReadOnlyList<string> Header, IReadOnlyList<IReadOnlyList<string>> Rows,
    IReadOnlyList<ExcelColumnKind> Kinds, int Truncated = 0);

/// <param name="Description">Satz unter dem Titel des Inhaltsblatts; null: der für die Dokumentation.</param>
public sealed record ExcelWorkbook(string Title, string Customer, DateTimeOffset Date, IReadOnlyList<ExcelSheet> Sheets, string? Description = null);

/// <summary>
/// Ordnet die Tabellen eines <see cref="DocumentModel"/> für Excel an, ohne Dateizugriff. Gleiche Tabellen werden über alle
/// Geräte zusammengeführt (z. B. alle Zertifikate aller Server auf einem Blatt), vorn mit der Spalte „Abschnitt“ (Gerät bzw.
/// Weg dorthin). Gleich heißt: gleiches Kapitel, gleicher Unterabschnitt unter dem Gerät, gleiche Beschriftung und Kopfzeile;
/// die Kopfzeile allein reicht nicht, „Name/Wert“ bedeutet in jedem Kapitel etwas anderes. Eigenschaften-Tabellen
/// (Schlüssel/Wert) werden zu einer Zeile je Abschnitt mit einer Spalte je Schlüssel. Absätze und Karten fehlen (die Karte gibt
/// es als draw.io-Datei).
/// </summary>
public static partial class ExcelLayout
{
    /// <summary>Höchstlänge eines Blattnamens in Excel.</summary>
    public const int MaxSheetName = 31;
    /// <summary>Höchstlänge einer Zelle in Excel; längere Werte werden mit Vermerk gekürzt.</summary>
    public const int MaxCellLength = 32_767;
    /// <summary>Datenzeilen je Blatt (Excel: 1.048.576 Zeilen samt Kopfzeile).</summary>
    public const int MaxRows = 1_048_575;
    /// <summary>Spalten je Blatt in Excel (bis XFD); Eigenschaften-Blätter könnten aus Gerätedaten mehr Schlüssel haben.</summary>
    public const int MaxColumns = 16_384;
    public const string TruncatedMark = " … (gekürzt)";
    public const string SectionColumn = "Abschnitt";
    public const string ContentsSheet = "Inhalt";

    private const string PathSeparator = " › ";
    /// <summary>Längste Beschriftung, die als Blattname dient (längere sind erklärende Sätze).</summary>
    private const int MaxNamedCaption = 40;

    /// <summary>
    /// Kennungen bleiben Text, auch wenn sie wie Zahlen aussehen (Seriennummer, Build, Adresse …): Excel würde sonst Nullen
    /// oder Stellen verlieren oder sie als Summe anbieten.
    /// </summary>
    [GeneratedRegex(@"(?i)\b(ID|IP|SID|GUID|MAC|WWN|IQN|OID|LUN|SN|PLZ)\b|S/N|seriennr|serial|kennung|version|build|firmware|adresse|telefon|durchwahl|service-tag|inventar|asset|patch|nummer")]
    private static partial Regex IdentifierHeader();

    // Nur die Formen, die Fmt ausgibt (ohne Tausenderpunkt): ganze Zahl ohne führende Null, Dezimalkomma. Höchstens 11 Stellen
    // vor und 3 nach dem Komma: Excel rechnet mit 15 Stellen und zeigt längere ganze Zahlen als 1,2E+11 (dann lieber Text).
    [GeneratedRegex(@"^-?(0|[1-9][0-9]{0,10})(,[0-9]{1,3})?$")]
    private static partial Regex NumberText();

    public static ExcelWorkbook Build(DocumentModel doc)
    {
        var groups = new List<Group>();
        var byKey = new Dictionary<string, Group>(StringComparer.Ordinal);
        foreach (var chapter in doc.Sections) Walk(chapter, chapter, [], groups, byKey);
        var used = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { ContentsSheet, "History" };
        // Erst leere Gruppen weglassen, dann benennen: sonst belegten sie Namen und es gäbe unnötige Zähler „(2)“.
        var sheets = groups.Where(g => !g.IsEmpty).Select(g => g.ToSheet(used)).ToList();
        return new ExcelWorkbook(doc.Title, doc.Customer, doc.Date, sheets);
    }

    private static void Walk(Section chapter, Section section, List<Section> path, List<Group> groups, Dictionary<string, Group> byKey)
    {
        foreach (var table in section.Blocks.OfType<TableBlock>())
        {
            // Ab der zweiten Ebene ist der unmittelbare Abschnitt das Thema (z. B. „Zertifikate“), alles darüber der Ort (Gerät).
            var topic = path.Count >= 2 ? path[^1].Title : null;
            var place = string.Join(PathSeparator, (path.Count >= 2 ? path.Take(path.Count - 1) : path).Select(s => s.Title));
            var header = table.IsKeyValue ? "" : string.Join("\u001f", table.Header ?? []);
            var key = string.Join("\u001e", chapter.Id ?? chapter.Title, topic ?? "", table.Caption ?? "", table.IsKeyValue ? "kv" : "t", header);
            if (!byKey.TryGetValue(key, out var group))
            {
                group = new Group(chapter.Title, topic, table.Caption, table.IsKeyValue, table.Header ?? []);
                byKey[key] = group;
                groups.Add(group);
            }
            group.Add(place, table);
        }
        foreach (var sub in section.Subsections)
        {
            path.Add(sub);
            Walk(chapter, sub, path, groups, byKey);
            path.RemoveAt(path.Count - 1);
        }
    }

    private sealed class Group(string chapter, string? topic, string? caption, bool keyValue, IReadOnlyList<string> header)
    {
        // Je Abschnitt die Zeilen in Lesereihenfolge; bei Eigenschaften je Abschnitt Schlüssel → Wert (doppelte Schlüssel: neue Zeile).
        private readonly List<(string Place, IReadOnlyList<string> Cells)> _rows = [];
        private readonly List<(string Place, Dictionary<string, string> Values)> _records = [];
        private readonly List<string> _keys = [];
        private readonly HashSet<string> _keySet = new(StringComparer.Ordinal);

        public bool IsEmpty => keyValue ? _records.Count == 0 : _rows.Count == 0;

        public void Add(string place, TableBlock table)
        {
            if (!keyValue)
            {
                foreach (var row in table.Rows) _rows.Add((place, row));
                return;
            }
            // Weitere Tabelle desselben Abschnitts (z. B. zwei Eigenschaften-Tabellen eines Geräts): dieselbe Zeile, solange sich
            // kein Schlüssel wiederholt; ein wiederholter Schlüssel beginnt eine neue Zeile.
            var current = _records.Count > 0 && _records[^1].Place == place
                          && table.Rows.All(r => r.Count < 2 || !_records[^1].Values.ContainsKey(r[0]))
                ? _records[^1].Values
                : null;
            foreach (var row in table.Rows)
            {
                if (row.Count < 2) continue;
                var (k, v) = (row[0], row[1]);
                if (current is null || current.ContainsKey(k))
                {
                    current = new Dictionary<string, string>(StringComparer.Ordinal);
                    _records.Add((place, current));
                }
                current[k] = v;
                if (_keySet.Add(k)) _keys.Add(k);
            }
        }

        public ExcelSheet ToSheet(HashSet<string> used)
        {
            var places = keyValue ? _records.Select(r => r.Place).ToList() : _rows.Select(r => r.Place).ToList();
            // Nur ein Ort (oder keiner): Er ist kein Gerät, sondern das Thema des Blatts; die Spalte „Abschnitt“ entfällt.
            var distinct = places.Distinct(StringComparer.Ordinal).ToList();
            var withPlace = distinct.Count > 1;
            var single = distinct.Count == 1 && distinct[0].Length > 0 ? distinct[0] : null;
            // Zeilen mit mehr Zellen als die Kopfzeile (wie Word und HTML: alle Zellen zeigen), höchstens so viele Spalten, wie Excel kennt.
            var width = Math.Min(keyValue ? _keys.Count : Math.Max(header.Count, _rows.Select(r => r.Cells.Count).DefaultIfEmpty(0).Max()),
                MaxColumns - (withPlace ? 1 : 0));
            var columns = (keyValue ? _keys : header).Take(width).Concat(Enumerable.Repeat("", Math.Max(0, width - (keyValue ? _keys.Count : header.Count))));
            var head = (withPlace ? new[] { SectionColumn } : Array.Empty<string>()).Concat(columns).Select(Cell).ToList();
            IEnumerable<IReadOnlyList<string>> body = keyValue
                ? _records.Select(r => (IReadOnlyList<string>)Prefix(withPlace, r.Place, _keys.Take(width).Select(k => r.Values.GetValueOrDefault(k, ""))))
                : _rows.Select(r => (IReadOnlyList<string>)Prefix(withPlace, r.Place, Enumerable.Range(0, width).Select(i => i < r.Cells.Count ? r.Cells[i] : "")));
            var all = body.ToList();
            var rows = all.Take(MaxRows).ToList();
            // Beschriftungen sind oft erklärende Sätze: als Blattname nur kurze, sonst der Abschnitt.
            var shortCaption = caption is { Length: <= MaxNamedCaption } ? caption : null;
            // Eigenschaften je Gerät ohne eigenen Unterabschnitt (z. B. Betriebssystem, Modell): sonst hieße das Blatt wie die
            // Übersicht des Kapitels.
            var details = keyValue && withPlace && topic is null && caption is null;
            var shortTitle = shortCaption ?? topic ?? (single is not null ? LastPart(single) : chapter);
            var title = details ? chapter + " – Details je Abschnitt"
                : string.Join(PathSeparator, new[] { single, topic, caption }.Where(t => !string.IsNullOrEmpty(t)).Distinct());
            var name = UniqueName(shortTitle, used, details ? " – Details" : "");
            return new ExcelSheet(name, chapter, title.Length > 0 ? title : chapter, head, rows, Kinds(head, rows, withPlace), all.Count - rows.Count);
        }

        private static List<string> Prefix(bool withPlace, string place, IEnumerable<string> cells) =>
            (withPlace ? new[] { place } : Array.Empty<string>()).Concat(cells).Select(Cell).ToList();
    }

    private static string LastPart(string place) => place.Split(PathSeparator)[^1];

    /// <summary>Zelleninhalt in den Grenzen von Excel.</summary>
    public static string Cell(string? text)
    {
        text ??= "";
        return text.Length <= MaxCellLength ? text : Cut(text, MaxCellLength - TruncatedMark.Length) + TruncatedMark;
    }

    /// <summary>Erste <paramref name="length"/> UTF-16-Zeichen, ohne ein Zeichenpaar (z. B. Emoji) zu teilen.</summary>
    private static string Cut(string text, int length) =>
        length < text.Length && length > 0 && char.IsHighSurrogate(text[length - 1]) ? text[..(length - 1)] : text[..Math.Min(length, text.Length)];

    /// <summary>Gültiger, eindeutiger Blattname (höchstens 31 Zeichen, ohne <c>[]:*?/\</c>, nicht mit Apostroph am Rand).</summary>
    /// <param name="suffix">Fester Zusatz (z. B. „ – Details“); gekürzt wird davor.</param>
    public static string UniqueName(string wanted, HashSet<string> used, string suffix = "")
    {
        // Der Name kommt oft aus Gerätedaten (Gerätename als Ort): Was Excel im Namen verbietet oder XML nicht fassen kann
        // (Steuerzeichen, einzelne Surrogate, U+FFFE/U+FFFF), wird zu „-“; ebenso ein wörtliches _xHHHH_, das Excel im Namen
        // sonst als Zeichencode läse (z. B. _x0027_ als Apostroph).
        var sb = new System.Text.StringBuilder(wanted.Length);
        for (var i = 0; i < wanted.Length; i++)
        {
            var c = wanted[i];
            if (char.IsHighSurrogate(c) && i + 1 < wanted.Length && char.IsLowSurrogate(wanted[i + 1]))
            {
                sb.Append(c).Append(wanted[++i]);
                continue;
            }
            sb.Append(c is '[' or ']' or ':' or '*' or '?' or '/' or '\\' or '\uFFFE' or '\uFFFF' || char.IsControl(c) || char.IsSurrogate(c) ? '-' : c);
        }
        var clean = TrimEdges(EscapedCode().Replace(sb.ToString(), "-"));
        if (clean.Length == 0) clean = "Tabelle";
        var name = Fit(clean, suffix);
        for (var i = 2; !used.Add(name); i++) name = Fit(clean, $"{suffix} ({i})");
        return name;
    }

    // Lookahead: Überlappende Codes wie _x0041_x003A_ teilen sich einen Unterstrich; so wird jeder für sich neutralisiert.
    [GeneratedRegex("_(?=x[0-9A-Fa-f]{4}_)")]
    private static partial Regex EscapedCode();

    // Excel verbietet einen Apostroph am Rand des Namens, auch hinter Leerzeichen; so lange kürzen, bis beides weg ist.
    private static string TrimEdges(string name)
    {
        string before;
        do
        {
            before = name;
            name = name.Trim().Trim('\'');
        }
        while (name != before);
        return name;
    }

    private static string Fit(string name, string suffix)
    {
        if (name.Length + suffix.Length <= MaxSheetName) return name + suffix;
        var cut = TrimEdges(Cut(name, MaxSheetName - suffix.Length));
        return (cut.Length > 0 ? cut : "Tabelle") + suffix;
    }

    /// <summary>
    /// Je Spalte: Zahl bzw. Datum nur, wenn jede nicht leere Zelle genau so aussieht (eine einzige Ausnahme macht die Spalte zu
    /// Text, sonst stünden in einer Spalte Zahlen und Texte gemischt). Kennungsspalten und „Abschnitt“ bleiben immer Text.
    /// </summary>
    internal static List<ExcelColumnKind> Kinds(IReadOnlyList<string> header, IReadOnlyList<IReadOnlyList<string>> rows, bool withPlace)
    {
        var kinds = new List<ExcelColumnKind>();
        for (var c = 0; c < header.Count; c++)
        {
            if ((withPlace && c == 0) || IdentifierHeader().IsMatch(header[c]))
            {
                kinds.Add(ExcelColumnKind.Text);
                continue;
            }
            var values = rows.Select(r => c < r.Count ? r[c] : "").Where(v => v.Length > 0).ToList();
            kinds.Add(values.Count == 0 ? ExcelColumnKind.Text
                : values.All(v => KindOf(v) == ExcelColumnKind.Number) ? ExcelColumnKind.Number
                : values.All(v => KindOf(v) == ExcelColumnKind.Date) ? ExcelColumnKind.Date
                : values.All(v => KindOf(v) == ExcelColumnKind.DateTime) ? ExcelColumnKind.DateTime
                : ExcelColumnKind.Text);
        }
        return kinds;
    }

    /// <summary>Wie ein einzelner Wert aussieht (nur die Formen aus <see cref="Fmt"/>).</summary>
    internal static ExcelColumnKind KindOf(string value) =>
        NumberText().IsMatch(value) ? ExcelColumnKind.Number
        : value.Length == 10 && TryDate(value, "dd.MM.yyyy", out _) ? ExcelColumnKind.Date
        : value.Length == 16 && TryDate(value, "dd.MM.yyyy HH:mm", out _) ? ExcelColumnKind.DateTime
        : ExcelColumnKind.Text;

    /// <summary>Zahl für Excel (invariant geschrieben); null, wenn der Wert nicht passt.</summary>
    internal static string? NumberValue(string value, ExcelColumnKind kind)
    {
        switch (kind)
        {
            case ExcelColumnKind.Number when NumberText().IsMatch(value):
                return decimal.Parse(value, NumberStyles.AllowLeadingSign | NumberStyles.AllowDecimalPoint, Fmt.De).ToString(CultureInfo.InvariantCulture);
            case ExcelColumnKind.Date when value.Length == 10 && TryDate(value, "dd.MM.yyyy", out var d):
                return OaDate(d);
            case ExcelColumnKind.DateTime when value.Length == 16 && TryDate(value, "dd.MM.yyyy HH:mm", out var dt):
                return OaDate(dt);
            default:
                return null;
        }
    }

    // Excel kennt keine Daten vor 1900 (und 1900 nur mit dem Schaltjahrfehler): Solche Werte bleiben Text.
    private static bool TryDate(string value, string format, out DateTime date) =>
        DateTime.TryParseExact(value, format, Fmt.De, DateTimeStyles.None, out date) && date.Year >= 1901;

    private static string OaDate(DateTime d) => d.ToOADate().ToString("R", CultureInfo.InvariantCulture);
}
