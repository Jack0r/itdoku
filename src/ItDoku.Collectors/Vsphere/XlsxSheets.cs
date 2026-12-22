using System.Globalization;
using System.IO.Compression;
using System.Text;
using DocumentFormat.OpenXml;
using DocumentFormat.OpenXml.Packaging;
using DocumentFormat.OpenXml.Spreadsheet;
using ItDoku.Core;

namespace ItDoku.Collectors.Vsphere;

/// <summary>
/// Reads individual worksheets of a foreign xlsx file as a stream, read-only and with limits: the file comes from the customer
/// or from an export and is not trustworthy (huge packed files, millions of rows, sparse columns). Only the allowed columns are
/// kept; they are found via the heading in the first row.
/// </summary>
internal sealed class XlsxSheets : IDisposable
{
    /// <summary>Largest accepted file (packed). An RVTools export with a few thousand VMs is a few MB.</summary>
    public const long MaxFileBytes = 200L * 1024 * 1024;
    /// <summary>Largest unpacked part (characters), against huge packed files.</summary>
    public const long DefaultMaxCharactersInPart = 200_000_000;
    /// <summary>Rows per sheet; beyond that it is truncated with a warning.</summary>
    public const int DefaultMaxRows = 200_000;
    /// <summary>Longer cells are truncated (like free text from the live query).</summary>
    public const int MaxCellLength = VsphereReader.MaxTextLength;
    /// <summary>Characters kept across all sheets and the shared string list (about 200 MB of memory).</summary>
    public const long MaxKeptCharacters = 100_000_000;
    /// <summary>Entries in the archive; an RVTools export has a good 40.</summary>
    private const int MaxEntries = 1000;
    /// <summary>
    /// Unpacked size of the other parts (properties, relationships, styles): the package reads these itself, without <see
    /// cref="OpenSettings.MaxCharactersInPart"/>. Only sheets and the shared string list may be larger.
    /// </summary>
    private const long MaxSmallPartBytes = 10L * 1024 * 1024;
    /// <summary>Column index from which cells are no longer considered (RVTools has a good 100 columns).</summary>
    private const int MaxColumns = 2000;

    private readonly FileStream _stream;
    private readonly SpreadsheetDocument _doc;
    private readonly long _maxCharactersInPart;
    private readonly int _maxRows;
    private List<string>? _sharedStrings;
    private long _kept;

    public string FileName { get; }

    /// <summary>Sheets where the row limit took effect.</summary>
    public List<string> Truncated { get; } = [];

    private XlsxSheets(string path, long maxCharactersInPart, int maxRows)
    {
        FileName = Path.GetFileName(path);
        _maxCharactersInPart = maxCharactersInPart;
        _maxRows = maxRows;
        // Read only; FileShare.ReadWrite so that a file open in Excel is still readable.
        _stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        try
        {
            if (_stream.Length > MaxFileBytes)
                throw new InvalidDataException(Tr($"{FileName}: larger than {MaxFileBytes / 1024 / 1024} MB"));
            CheckArchive();
            _stream.Position = 0;
            // Opened read-only; macros and embedded objects are never executed or evaluated.
            _doc = SpreadsheetDocument.Open(_stream, false, new OpenSettings { MaxCharactersInPart = maxCharactersInPart });
        }
        catch
        {
            _stream.Dispose();
            throw;
        }
    }

    /// <summary>Checks the declared sizes in the archive before a part is unpacked.</summary>
    private void CheckArchive()
    {
        using var zip = new ZipArchive(_stream, ZipArchiveMode.Read, leaveOpen: true);
        if (zip.Entries.Count > MaxEntries)
            throw new InvalidDataException(Tr($"{FileName}: more than {MaxEntries} parts in the archive"));
        // A character needs at most 4 bytes in UTF-8; this way the check is never stricter than the character limit.
        var maxLargePart = _maxCharactersInPart * 4;
        foreach (var e in zip.Entries)
        {
            var large = e.FullName.StartsWith("xl/worksheets/", StringComparison.OrdinalIgnoreCase)
                        || e.FullName.Equals("xl/sharedStrings.xml", StringComparison.OrdinalIgnoreCase);
            if (e.Length > (large ? maxLargePart : Math.Min(maxLargePart, MaxSmallPartBytes)))
                throw new InvalidDataException(Tr($"{FileName}: part {e.FullName} is too large when unpacked"));
        }
    }

    /// <summary>Opens the file; format errors come as <see cref="InvalidDataException"/>.</summary>
    public static XlsxSheets Open(string path, long maxCharactersInPart = DefaultMaxCharactersInPart, int maxRows = DefaultMaxRows)
    {
        try
        {
            return new XlsxSheets(path, maxCharactersInPart, maxRows);
        }
        catch (Exception ex) when (ex is OpenXmlPackageException or FileFormatException or System.Xml.XmlException)
        {
            throw new InvalidDataException(Tr($"{Path.GetFileName(path)}: not a readable Excel file (xlsx): {ex.Message}"), ex);
        }
    }

    /// <summary>Creation time according to the document properties (when RVTools wrote the file).</summary>
    public DateTime? Created
    {
        get
        {
            try
            {
                return _doc.PackageProperties.Created;
            }
            catch (Exception ex) when (ex is System.Xml.XmlException or InvalidOperationException or OpenXmlPackageException or FileFormatException)
            {
                // Unreadable properties: then the file's modification date applies.
                return null;
            }
        }
    }

    /// <summary>
    /// Reads a sheet with the named columns; null if it is missing (older RVTools versions do not have all sheets). Other
    /// columns are not kept (memory, and secrets in foreign columns stay unread).
    /// </summary>
    public XlsxTable? Read(string sheetName, IReadOnlyCollection<string> columns, CancellationToken ct)
    {
        try
        {
            var wb = _doc.WorkbookPart;
            var sheet = wb?.Workbook?.Sheets?.Elements<Sheet>()
                .FirstOrDefault(s => string.Equals(s.Name?.Value, sheetName, StringComparison.OrdinalIgnoreCase));
            // TryGetPartById: a reference without a target (crafted file) would otherwise throw an ArgumentOutOfRangeException.
            if (wb is null || sheet?.Id?.Value is not { } id || !wb.TryGetPartById(id, out var p) || p is not WorksheetPart part) return null;
            return ReadRows(sheetName, part, columns, ct);
        }
        catch (Exception ex) when (ex is System.Xml.XmlException or InvalidOperationException or OpenXmlPackageException)
        {
            // "Part too large" (MaxCharactersInPart) and forbidden DTDs also come as XmlException.
            throw new InvalidDataException(Tr($"{FileName}, sheet {sheetName}: not readable: {ex.Message}"), ex);
        }
    }

    /// <summary>
    /// Without a row DOM: a crafted row with millions of cells would otherwise be loaded into memory entirely. A cell counts as
    /// complete when the next cell or row begins (empty elements report no end).
    /// </summary>
    private XlsxTable ReadRows(string sheetName, WorksheetPart part, IReadOnlyCollection<string> columns, CancellationToken ct)
    {
        var strings = SharedStrings();
        XlsxTable? table = null;
        List<string?>? header = null;
        string?[]? row = null;
        var inRow = false;
        var next = 0;
        int? col = null;
        string? type = null;
        string? value = null;
        StringBuilder? inline = null;
        var phonetic = 0;
        var truncated = false;

        void FinishCell()
        {
            if (col is not { } c) return;
            col = null;
            if (table is null)
            {
                // Heading: all columns up to the limit, so that the assignment is correct.
                while (header!.Count < c) header.Add(null);
                if (header.Count == c) header.Add(CellText(type, value, inline, strings));
                return;
            }
            if (table.Slot(c) is not { } slot) return;
            var text = CellText(type, value, inline, strings);
            if (text is null) return;
            Keep(text.Length);
            row![slot] = text;
        }

        void FinishRow()
        {
            FinishCell();
            if (!inRow) return;
            inRow = false;
            if (table is null)
            {
                table = new XlsxTable(header!, columns);
                return;
            }
            // Empty (only formatted) rows do not count and do not trigger a truncation hint either.
            if (!row!.Any(c => !string.IsNullOrWhiteSpace(c))) return;
            if (table.Rows.Count >= _maxRows) truncated = true;
            else table.Rows.Add(row!);
        }

        using var reader = OpenXmlReader.Create(part);
        while (reader.Read())
        {
            var t = reader.ElementType;
            if (t == typeof(Row))
            {
                FinishRow();
                if (truncated) break;
                if (!reader.IsStartElement) continue;
                ct.ThrowIfCancellationRequested();
                inRow = true;
                next = 0;
                if (table is null) header = [];
                else row = new string?[table.Width];
            }
            else if (t == typeof(Cell) && reader.IsStartElement && inRow)
            {
                FinishCell();
                string? reference = null;
                type = null;
                foreach (var a in reader.Attributes)
                {
                    if (a.LocalName == "r") reference = a.Value;
                    else if (a.LocalName == "t") type = a.Value;
                }
                var c = ColumnIndex(reference) ?? next;
                next = c + 1;
                col = c < MaxColumns ? c : null;
                value = null;
                inline = null;
                phonetic = 0;
            }
            else if (t == typeof(PhoneticRun))
            {
                phonetic += reader.IsStartElement ? 1 : -1;
            }
            else if (col is not null && reader.IsStartElement)
            {
                // Content only for cells that are kept (heading or allowed column).
                var wanted = table is null || table.Slot(col.Value) is not null;
                if (!wanted) continue;
                if (t == typeof(CellValue)) value = Shorten(reader.GetText());
                else if (t == typeof(Text) && phonetic == 0 && (inline ??= new StringBuilder()).Length <= MaxCellLength)
                    inline.Append(reader.GetText());
            }
        }
        if (!truncated) FinishRow();
        if (truncated) Truncated.Add(sheetName);
        return table ?? new XlsxTable([], columns);
    }

    private static string? CellText(string? type, string? value, StringBuilder? inline, List<string> strings) => type switch
    {
        "s" => int.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var i) && i >= 0 && i < strings.Count ? strings[i] : null,
        "inlineStr" => inline is null ? null : Shorten(inline.ToString()),
        "b" => value switch { "1" => "True", "0" => "False", _ => value },
        _ => value,
    };

    private void Keep(long characters)
    {
        _kept += characters;
        if (_kept > MaxKeptCharacters)
            throw new InvalidDataException(Tr($"{FileName}: too much data (more than {MaxKeptCharacters / 1_000_000} million "
                                              + $"characters)"));
    }

    private List<string> SharedStrings()
    {
        if (_sharedStrings is not null) return _sharedStrings;
        _sharedStrings = [];
        if (_doc.WorkbookPart?.SharedStringTablePart is not { } part) return _sharedStrings;
        try
        {
            using var reader = OpenXmlReader.Create(part);
            while (reader.Read())
            {
                if (reader.ElementType != typeof(SharedStringItem) || !reader.IsStartElement) continue;
                var item = (SharedStringItem)reader.LoadCurrentElement()!;
                // Formatted text consists of runs; phonetic text (rPh) is not part of the value.
                var text = Shorten(item.Text?.Text ?? string.Concat(item.Elements<Run>().Select(r => r.Text?.Text)));
                Keep(text.Length);
                _sharedStrings.Add(text);
            }
        }
        catch (Exception ex) when (ex is System.Xml.XmlException or InvalidOperationException or OpenXmlPackageException)
        {
            throw new InvalidDataException(Tr($"{FileName}: shared string table not readable: {ex.Message}"), ex);
        }
        return _sharedStrings;
    }

    /// <summary>"AB12" → 27 (zero-based).</summary>
    internal static int? ColumnIndex(string? reference)
    {
        if (string.IsNullOrEmpty(reference)) return null;
        var n = 0;
        var letters = 0;
        foreach (var c in reference)
        {
            if (c is >= 'A' and <= 'Z') n = n * 26 + (c - 'A' + 1);
            else if (c is >= 'a' and <= 'z') n = n * 26 + (c - 'a' + 1);
            else break;
            if (++letters > 3) return null;
        }
        return letters == 0 ? null : n - 1;
    }

    private static string Shorten(string text) => TextLimit.Shorten(text, MaxCellLength);

    public void Dispose()
    {
        _doc.Dispose();
        _stream.Dispose();
    }
}

/// <summary>A read sheet: only the allowed columns, in their order.</summary>
internal sealed class XlsxTable
{
    private readonly HashSet<string> _allowed;
    private readonly Dictionary<string, int> _slots = new(StringComparer.Ordinal);
    private readonly Dictionary<int, int> _byColumn = [];
    // Get runs per cell: normalize the names only once.
    private readonly Dictionary<string, string> _keys = new(StringComparer.Ordinal);

    public List<string?[]> Rows { get; } = [];

    /// <summary>Number of kept columns (width of each row).</summary>
    public int Width => _slots.Count;

    public XlsxTable(IReadOnlyList<string?> header, IReadOnlyCollection<string> columns)
    {
        _allowed = columns.Select(Normalize).ToHashSet(StringComparer.Ordinal);
        for (var i = 0; i < header.Count; i++)
            if (header[i] is { } h && Normalize(h) is { Length: > 0 } key && _allowed.Contains(key) && !_slots.ContainsKey(key))
            {
                _byColumn[i] = _slots.Count;
                _slots[key] = _slots.Count;
            }
    }

    /// <summary>Position of a sheet column in the row; null if the column is not kept.</summary>
    internal int? Slot(int column) => _byColumn.TryGetValue(column, out var s) ? s : null;

    public bool Has(params string[] names) => names.Any(n => _slots.ContainsKey(Normalize(n)));

    /// <summary>Value of the first existing column (names differ by RVTools version, e.g. "MB" and "MiB").</summary>
    public string? Get(string?[] row, params string[] names)
    {
        foreach (var n in names)
        {
            if (!_keys.TryGetValue(n, out var key)) _keys[n] = key = Normalize(n);
            // Programming error: a column that was not requested would silently always be empty.
            if (!_allowed.Contains(key)) throw new InvalidOperationException(Tr($"column \"{n}\" was not requested"));
            if (_slots.TryGetValue(key, out var i))
                return i < row.Length && !string.IsNullOrWhiteSpace(row[i]) ? row[i]!.Trim() : null;
        }
        return null;
    }

    // Case and spaces differ between versions ("in Maintenance Mode", "Date / time").
    private static string Normalize(string name)
    {
        var sb = new StringBuilder(name.Length);
        foreach (var c in name.Trim())
        {
            if (char.IsWhiteSpace(c))
            {
                if (sb.Length > 0 && sb[^1] != ' ') sb.Append(' ');
            }
            else
            {
                sb.Append(char.ToLowerInvariant(c));
            }
        }
        return sb.ToString();
    }
}
