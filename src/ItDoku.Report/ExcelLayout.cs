using System.Globalization;
using System.Text.RegularExpressions;

namespace ItDoku.Report;

/// <summary>Kind of a column in the Excel export: text as in the document, otherwise a real number or date.</summary>
public enum ExcelColumnKind { Text, Number, Date, DateTime }

/// <summary>One worksheet: header row, rows (text only, as in the document) and the kind of each column.</summary>
/// <param name="Chapter">Chapter of the document (for the contents sheet).</param>
/// <param name="Title">Long name (for the contents sheet); <paramref name="Name"/> is the short sheet name.</param>
/// <param name="Truncated">Rows that exceeded the limit of a sheet and are missing.</param>
public sealed record ExcelSheet(string Name, string Chapter, string Title, IReadOnlyList<string> Header, IReadOnlyList<IReadOnlyList<string>> Rows,
    IReadOnlyList<ExcelColumnKind> Kinds, int Truncated = 0);

/// <param name="Description">Sentence below the title of the contents sheet; null: the one for the documentation.</param>
public sealed record ExcelWorkbook(string Title, string Customer, DateTimeOffset Date, IReadOnlyList<ExcelSheet> Sheets, string? Description = null);

/// <summary>
/// Arranges the tables of a <see cref="DocumentModel"/> for Excel, without file access. Equal tables are merged across all
/// devices (e.g. all certificates of all servers on one sheet), with the column "Section" in front (device or path to it).
/// Equal means: same chapter, same subsection below the device, same caption and header row; the header row alone is not
/// enough, "Name/Value" means something different in every chapter. Property tables (key/value) become one row per section with
/// one column per key. Paragraphs and maps are missing (the map is available as a draw.io file).
/// </summary>
public static partial class ExcelLayout
{
    /// <summary>Maximum length of a sheet name in Excel.</summary>
    public const int MaxSheetName = 31;
    /// <summary>Maximum length of a cell in Excel; longer values are truncated with a note.</summary>
    public const int MaxCellLength = 32_767;
    /// <summary>Data rows per sheet (Excel: 1,048,576 rows including the header row).</summary>
    public const int MaxRows = 1_048_575;
    /// <summary>Columns per sheet in Excel (up to XFD); property sheets could have more keys from device data.</summary>
    public const int MaxColumns = 16_384;
    public static string TruncatedMark => Tr(" … (truncated)");
    public static string SectionColumn => Tr("Section");
    public static string ContentsSheet => Tr("Content");

    private const string PathSeparator = " › ";
    /// <summary>Longest caption that serves as a sheet name (longer ones are explanatory sentences).</summary>
    private const int MaxNamedCaption = 40;

    /// <summary>
    /// Identifiers stay text even if they look like numbers (serial number, build, address …): Excel would otherwise lose zeros
    /// or digits or offer them as a sum.
    /// </summary>
    [GeneratedRegex(@"(?i)\b(ID|IP|SID|GUID|MAC|WWN|IQN|OID|LUN|SN|PLZ)\b|S/N|seriennr|serial|kennung|version|build|firmware|adresse|telefon|durchwahl|service[- ]tag|inventar|asset|patch|nummer|number|identifier|address|phone|extension|inventory")]
    private static partial Regex IdentifierHeader();

    // Only the forms that Fmt outputs (without thousands separator): integer without leading zero, decimal comma. At most 11
    // digits before and 3 after the decimal separator: Excel calculates with 15 digits and shows longer integers as 1.2E+11
    // (then rather text).
    [GeneratedRegex(@"^-?(0|[1-9][0-9]{0,10})([.,][0-9]{1,3})?$")]
    private static partial Regex NumberText();

    public static ExcelWorkbook Build(DocumentModel doc)
    {
        var groups = new List<Group>();
        var byKey = new Dictionary<string, Group>(StringComparer.Ordinal);
        foreach (var chapter in doc.Sections) Walk(chapter, chapter, [], groups, byKey);
        var used = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { ContentsSheet, "History" };
        // Drop empty groups first, then name: otherwise they would occupy names and there would be unnecessary counters "(2)".
        var sheets = groups.Where(g => !g.IsEmpty).Select(g => g.ToSheet(used)).ToList();
        return new ExcelWorkbook(doc.Title, doc.Customer, doc.Date, sheets);
    }

    private static void Walk(Section chapter, Section section, List<Section> path, List<Group> groups, Dictionary<string, Group> byKey)
    {
        foreach (var table in section.Blocks.OfType<TableBlock>())
        {
            // From the second level on, the immediate section is the topic (e.g. "Certificates"), everything above it is the
            // place (device).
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
        // Per section the rows in reading order; for properties per section key → value (duplicate keys: new row).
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
            // Another table of the same section (e.g. two property tables of a device): the same row as long as no key
            // repeats; a repeated key starts a new row.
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
            // Only one place (or none): it is not a device but the topic of the sheet; the "Section" column is omitted.
            var distinct = places.Distinct(StringComparer.Ordinal).ToList();
            var withPlace = distinct.Count > 1;
            var single = distinct.Count == 1 && distinct[0].Length > 0 ? distinct[0] : null;
            // Rows with more cells than the header row (as in Word and HTML: show all cells), at most as many columns as Excel
            // supports.
            var width = Math.Min(keyValue ? _keys.Count : Math.Max(header.Count, _rows.Select(r => r.Cells.Count).DefaultIfEmpty(0).Max()),
                MaxColumns - (withPlace ? 1 : 0));
            var columns = (keyValue ? _keys : header).Take(width).Concat(Enumerable.Repeat("", Math.Max(0, width - (keyValue ? _keys.Count : header.Count))));
            var head = (withPlace ? new[] { SectionColumn } : Array.Empty<string>()).Concat(columns).Select(Cell).ToList();
            IEnumerable<IReadOnlyList<string>> body = keyValue
                ? _records.Select(r => (IReadOnlyList<string>)Prefix(withPlace, r.Place, _keys.Take(width).Select(k => r.Values.GetValueOrDefault(k, ""))))
                : _rows.Select(r => (IReadOnlyList<string>)Prefix(withPlace, r.Place, Enumerable.Range(0, width).Select(i => i < r.Cells.Count ? r.Cells[i] : "")));
            var all = body.ToList();
            var rows = all.Take(MaxRows).ToList();
            // Captions are often explanatory sentences: only short ones as sheet name, otherwise the section.
            var shortCaption = caption is { Length: <= MaxNamedCaption } ? caption : null;
            // Properties per device without their own subsection (e.g. operating system, model): otherwise the sheet would be
            // named like the chapter's overview.
            var details = keyValue && withPlace && topic is null && caption is null;
            var shortTitle = shortCaption ?? topic ?? (single is not null ? LastPart(single) : chapter);
            var title = details ? Tr($"{chapter} – details per section")
                : string.Join(PathSeparator, new[] { single, topic, caption }.Where(t => !string.IsNullOrEmpty(t)).Distinct());
            var name = UniqueName(shortTitle, used, details ? " – Details" : "");
            return new ExcelSheet(name, chapter, title.Length > 0 ? title : chapter, head, rows, Kinds(head, rows, withPlace), all.Count - rows.Count);
        }

        private static List<string> Prefix(bool withPlace, string place, IEnumerable<string> cells) =>
            (withPlace ? new[] { place } : Array.Empty<string>()).Concat(cells).Select(Cell).ToList();
    }

    private static string LastPart(string place) => place.Split(PathSeparator)[^1];

    /// <summary>Cell content within the limits of Excel.</summary>
    public static string Cell(string? text)
    {
        text ??= "";
        return text.Length <= MaxCellLength ? text : Cut(text, MaxCellLength - TruncatedMark.Length) + TruncatedMark;
    }

    /// <summary>First <paramref name="length"/> UTF-16 characters, without splitting a character pair (e.g. emoji).</summary>
    private static string Cut(string text, int length) =>
        length < text.Length && length > 0 && char.IsHighSurrogate(text[length - 1]) ? text[..(length - 1)] : text[..Math.Min(length, text.Length)];

    /// <summary>Valid, unique sheet name (at most 31 characters, without <c>[]:*?/\</c>, no apostrophe at the edge).</summary>
    /// <param name="suffix">Fixed suffix (e.g. " – Details"); truncation happens before it.</param>
    public static string UniqueName(string wanted, HashSet<string> used, string suffix = "")
    {
        // The name often comes from device data (device name as place): whatever Excel forbids in the name or XML cannot hold
        // (control characters, lone surrogates, U+FFFE/U+FFFF) becomes "-"; likewise a literal _xHHHH_, which Excel would
        // otherwise read in the name as a character code (e.g. _x0027_ as apostrophe).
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
        if (clean.Length == 0) clean = Tr("Table");
        var name = Fit(clean, suffix);
        for (var i = 2; !used.Add(name); i++) name = Fit(clean, $"{suffix} ({i})");
        return name;
    }

    // Lookahead: overlapping codes such as _x0041_x003A_ share an underscore; this way each is neutralized on its own.
    [GeneratedRegex("_(?=x[0-9A-Fa-f]{4}_)")]
    private static partial Regex EscapedCode();

    // Excel forbids an apostrophe at the edge of the name, also after spaces; trim until both are gone.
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
        return (cut.Length > 0 ? cut : Tr("Table")) + suffix;
    }

    /// <summary>
    /// Per column: number or date only if every non-empty cell looks exactly like that (a single exception makes the column
    /// text, otherwise numbers and texts would be mixed in one column). Identifier columns and "Section" always stay text.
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

    /// <summary>What a single value looks like (only the forms from <see cref="Fmt"/>).</summary>
    internal static ExcelColumnKind KindOf(string value) =>
        IsNumber(value) ? ExcelColumnKind.Number
        : value.Length == 10 && TryDate(value, Texts.DateFormat, out _) ? ExcelColumnKind.Date
        : value.Length == 16 && TryDate(value, Texts.DateTimeFormat, out _) ? ExcelColumnKind.DateTime
        : ExcelColumnKind.Text;

    /// <summary>
    /// Decimal separator of the current language only. With a decimal point a version such as 1.10 would look like a number, so
    /// a value must also be written the way <see cref="Fmt"/> writes it (no trailing zero).
    /// </summary>
    private static bool IsNumber(string value) =>
        NumberText().IsMatch(value) && !value.Contains(Texts.Current == Language.German ? '.' : ',')
        && (Texts.Current == Language.German || !value.Contains('.') || value[^1] != '0');

    /// <summary>Number for Excel (written invariant); null if the value does not fit.</summary>
    internal static string? NumberValue(string value, ExcelColumnKind kind)
    {
        switch (kind)
        {
            case ExcelColumnKind.Number when IsNumber(value):
                return decimal.Parse(value, NumberStyles.AllowLeadingSign | NumberStyles.AllowDecimalPoint, Texts.Culture).ToString(CultureInfo.InvariantCulture);
            case ExcelColumnKind.Date when value.Length == 10 && TryDate(value, Texts.DateFormat, out var d):
                return OaDate(d);
            case ExcelColumnKind.DateTime when value.Length == 16 && TryDate(value, Texts.DateTimeFormat, out var dt):
                return OaDate(dt);
            default:
                return null;
        }
    }

    // Excel has no dates before 1900 (and 1900 only with the leap year bug): such values stay text.
    private static bool TryDate(string value, string format, out DateTime date) =>
        DateTime.TryParseExact(value, format, Texts.Culture, DateTimeStyles.None, out date) && date.Year >= 1901;

    private static string OaDate(DateTime d) => d.ToOADate().ToString("R", CultureInfo.InvariantCulture);
}
