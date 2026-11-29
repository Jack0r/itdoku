using System.Globalization;
using System.IO.Compression;
using System.Text;
using DocumentFormat.OpenXml;
using DocumentFormat.OpenXml.Packaging;
using DocumentFormat.OpenXml.Spreadsheet;

namespace ItDoku.Collectors.Vsphere;

/// <summary>
/// Liest einzelne Tabellenblätter einer fremden xlsx-Datei als Datenstrom, nur lesend und mit Grenzen:
/// Die Datei kommt vom Kunden oder aus einem Export und ist nicht vertrauenswürdig (gepackte Riesendateien,
/// Millionen Zeilen, dünn besetzte Spalten). Behalten werden nur die erlaubten Spalten; gefunden werden sie über
/// die Überschrift in der ersten Zeile.
/// </summary>
internal sealed class XlsxSheets : IDisposable
{
    /// <summary>Größte angenommene Datei (gepackt). Ein RVTools-Export mit einigen Tausend VMs hat wenige MB.</summary>
    public const long MaxFileBytes = 200L * 1024 * 1024;
    /// <summary>Größter entpackter Teil (Zeichen), gegen gepackte Riesendateien.</summary>
    public const long DefaultMaxCharactersInPart = 200_000_000;
    /// <summary>Zeilen je Blatt; darüber wird abgeschnitten und gewarnt.</summary>
    public const int DefaultMaxRows = 200_000;
    /// <summary>Längere Zellen werden gekürzt (wie Freitexte aus der Live-Abfrage).</summary>
    public const int MaxCellLength = VsphereReader.MaxTextLength;
    /// <summary>Zeichen, die über alle Blätter und die Textliste behalten werden (rund 200 MB Speicher).</summary>
    public const long MaxKeptCharacters = 100_000_000;
    /// <summary>Einträge im Archiv; ein RVTools-Export hat gut 40.</summary>
    private const int MaxEntries = 1000;
    /// <summary>
    /// Entpackte Größe der übrigen Teile (Eigenschaften, Beziehungen, Stile): Die liest das Paket selbst, ohne
    /// <see cref="OpenSettings.MaxCharactersInPart"/>. Nur Blätter und Textliste dürfen größer sein.
    /// </summary>
    private const long MaxSmallPartBytes = 10L * 1024 * 1024;
    /// <summary>Spaltenindex, ab dem Zellen nicht mehr betrachtet werden (RVTools hat gut 100 Spalten).</summary>
    private const int MaxColumns = 2000;

    private readonly FileStream _stream;
    private readonly SpreadsheetDocument _doc;
    private readonly long _maxCharactersInPart;
    private readonly int _maxRows;
    private List<string>? _sharedStrings;
    private long _kept;

    public string FileName { get; }

    /// <summary>Blätter, bei denen die Zeilengrenze griff.</summary>
    public List<string> Truncated { get; } = [];

    private XlsxSheets(string path, long maxCharactersInPart, int maxRows)
    {
        FileName = Path.GetFileName(path);
        _maxCharactersInPart = maxCharactersInPart;
        _maxRows = maxRows;
        // Nur lesen; FileShare.ReadWrite, damit eine in Excel geöffnete Datei trotzdem lesbar ist.
        _stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        try
        {
            if (_stream.Length > MaxFileBytes)
                throw new InvalidDataException($"{FileName}: größer als {MaxFileBytes / 1024 / 1024} MB");
            CheckArchive();
            _stream.Position = 0;
            // Nur lesend geöffnet; Makros und eingebettete Objekte werden nie ausgeführt oder ausgewertet.
            _doc = SpreadsheetDocument.Open(_stream, false, new OpenSettings { MaxCharactersInPart = maxCharactersInPart });
        }
        catch
        {
            _stream.Dispose();
            throw;
        }
    }

    /// <summary>Prüft die angegebenen Größen im Archiv, bevor ein Teil entpackt wird.</summary>
    private void CheckArchive()
    {
        using var zip = new ZipArchive(_stream, ZipArchiveMode.Read, leaveOpen: true);
        if (zip.Entries.Count > MaxEntries)
            throw new InvalidDataException($"{FileName}: mehr als {MaxEntries} Teile im Archiv");
        // Ein Zeichen braucht in UTF-8 höchstens 4 Byte; so bleibt die Prüfung nie strenger als die Zeichengrenze.
        var maxLargePart = _maxCharactersInPart * 4;
        foreach (var e in zip.Entries)
        {
            var large = e.FullName.StartsWith("xl/worksheets/", StringComparison.OrdinalIgnoreCase)
                        || e.FullName.Equals("xl/sharedStrings.xml", StringComparison.OrdinalIgnoreCase);
            if (e.Length > (large ? maxLargePart : Math.Min(maxLargePart, MaxSmallPartBytes)))
                throw new InvalidDataException($"{FileName}: Teil {e.FullName} ist entpackt zu groß");
        }
    }

    /// <summary>Öffnet die Datei; Formatfehler kommen als <see cref="InvalidDataException"/>.</summary>
    public static XlsxSheets Open(string path, long maxCharactersInPart = DefaultMaxCharactersInPart, int maxRows = DefaultMaxRows)
    {
        try
        {
            return new XlsxSheets(path, maxCharactersInPart, maxRows);
        }
        catch (Exception ex) when (ex is OpenXmlPackageException or FileFormatException or System.Xml.XmlException)
        {
            throw new InvalidDataException($"{Path.GetFileName(path)}: keine lesbare Excel-Datei (xlsx): {ex.Message}", ex);
        }
    }

    /// <summary>Erstellungszeit laut Dokumenteigenschaften (wann RVTools die Datei geschrieben hat).</summary>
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
                // Unlesbare Eigenschaften: dann gilt das Änderungsdatum der Datei.
                return null;
            }
        }
    }

    /// <summary>
    /// Liest ein Blatt mit den genannten Spalten; null, wenn es fehlt (ältere RVTools-Versionen haben nicht alle Blätter).
    /// Andere Spalten werden nicht behalten (Speicher, und Geheimnisse in fremden Spalten bleiben ungelesen).
    /// </summary>
    public XlsxTable? Read(string sheetName, IReadOnlyCollection<string> columns, CancellationToken ct)
    {
        try
        {
            var wb = _doc.WorkbookPart;
            var sheet = wb?.Workbook?.Sheets?.Elements<Sheet>()
                .FirstOrDefault(s => string.Equals(s.Name?.Value, sheetName, StringComparison.OrdinalIgnoreCase));
            // TryGetPartById: Ein Verweis ohne Ziel (präparierte Datei) wirft sonst eine ArgumentOutOfRangeException.
            if (wb is null || sheet?.Id?.Value is not { } id || !wb.TryGetPartById(id, out var p) || p is not WorksheetPart part) return null;
            return ReadRows(sheetName, part, columns, ct);
        }
        catch (Exception ex) when (ex is System.Xml.XmlException or InvalidOperationException or OpenXmlPackageException)
        {
            // Auch „Teil zu groß“ (MaxCharactersInPart) und verbotene DTDs kommen als XmlException.
            throw new InvalidDataException($"{FileName}, Blatt {sheetName}: nicht lesbar: {ex.Message}", ex);
        }
    }

    /// <summary>
    /// Ohne Zeilen-DOM: Eine präparierte Zeile mit Millionen Zellen würde sonst ganz in den Speicher geladen.
    /// Eine Zelle gilt als fertig, wenn die nächste Zelle oder Zeile beginnt (leere Elemente melden kein Ende).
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
                // Überschrift: alle Spalten bis zur Grenze, damit die Zuordnung stimmt.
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
            // Leere (nur formatierte) Zeilen zählen nicht und lösen auch keinen Hinweis auf Abschneiden aus.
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
                // Inhalt nur für Zellen, die behalten werden (Überschrift oder erlaubte Spalte).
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
            throw new InvalidDataException($"{FileName}: zu viele Daten (mehr als {MaxKeptCharacters / 1_000_000} Mio. Zeichen)");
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
                // Formatierter Text besteht aus Runs; Lautschrift (rPh) gehört nicht zum Wert.
                var text = Shorten(item.Text?.Text ?? string.Concat(item.Elements<Run>().Select(r => r.Text?.Text)));
                Keep(text.Length);
                _sharedStrings.Add(text);
            }
        }
        catch (Exception ex) when (ex is System.Xml.XmlException or InvalidOperationException or OpenXmlPackageException)
        {
            throw new InvalidDataException($"{FileName}: Textliste nicht lesbar: {ex.Message}", ex);
        }
        return _sharedStrings;
    }

    /// <summary>„AB12“ → 27 (nullbasiert).</summary>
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

    /// <summary>Kürzt, ohne ein Zeichenpaar (Surrogat) zu trennen.</summary>
    private static string Shorten(string text)
    {
        if (text.Length <= MaxCellLength) return text;
        var length = char.IsHighSurrogate(text[MaxCellLength - 1]) ? MaxCellLength - 1 : MaxCellLength;
        return text[..length] + "…";
    }

    public void Dispose()
    {
        _doc.Dispose();
        _stream.Dispose();
    }
}

/// <summary>Ein gelesenes Blatt: nur die erlaubten Spalten, in ihrer Reihenfolge.</summary>
internal sealed class XlsxTable
{
    private readonly HashSet<string> _allowed;
    private readonly Dictionary<string, int> _slots = new(StringComparer.Ordinal);
    private readonly Dictionary<int, int> _byColumn = [];
    // Get läuft je Zelle: die Namen nur einmal normalisieren.
    private readonly Dictionary<string, string> _keys = new(StringComparer.Ordinal);

    public List<string?[]> Rows { get; } = [];

    /// <summary>Zahl der behaltenen Spalten (Breite jeder Zeile).</summary>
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

    /// <summary>Platz einer Tabellenspalte in der Zeile; null, wenn die Spalte nicht behalten wird.</summary>
    internal int? Slot(int column) => _byColumn.TryGetValue(column, out var s) ? s : null;

    public bool Has(params string[] names) => names.Any(n => _slots.ContainsKey(Normalize(n)));

    /// <summary>Wert der ersten vorhandenen Spalte (Namen unterscheiden sich je RVTools-Version, z. B. „MB“ und „MiB“).</summary>
    public string? Get(string?[] row, params string[] names)
    {
        foreach (var n in names)
        {
            if (!_keys.TryGetValue(n, out var key)) _keys[n] = key = Normalize(n);
            // Programmierfehler: Eine Spalte, die nicht angefordert wurde, wäre still immer leer.
            if (!_allowed.Contains(key)) throw new InvalidOperationException($"Spalte „{n}“ wurde nicht angefordert");
            if (_slots.TryGetValue(key, out var i))
                return i < row.Length && !string.IsNullOrWhiteSpace(row[i]) ? row[i]!.Trim() : null;
        }
        return null;
    }

    // Groß/Klein und Leerzeichen sind je Version verschieden („in Maintenance Mode“, „Date / time“).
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
