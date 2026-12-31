using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using DocumentFormat.OpenXml;
using DocumentFormat.OpenXml.Packaging;
using DocumentFormat.OpenXml.Spreadsheet;
using ItDoku.Core.Model;

namespace ItDoku.Report;

/// <summary>
/// Writes an <see cref="ExcelWorkbook"/> as an xlsx file: first the "Contents" sheet with jumps to the sheets, per sheet a
/// frozen, filtered header row in the colors of the company template. Values from the devices are only written as text, number
/// or date, never as a formula (a value such as <c>=cmd|…</c> stays text); links exist only within the file. The file
/// properties stay empty (no author, no computer name).
/// </summary>
public static partial class ExcelRenderer
{
    // Formats in styles.xml (order = index in CellFormats).
    private const uint TextStyle = 0, HeadStyle = 1, DateStyle = 2, DateTimeStyle = 3, LinkStyle = 4, TitleStyle = 5, QuotedStyle = 6, QuotedHeadStyle = 7, QuotedLinkStyle = 8, NoWrapStyle = 9;
    private const int MaxColumnWidth = 60;

    /// <summary>Via <see cref="AtomicFile"/> (a link under the target name is replaced).</summary>
    public static void Render(ExcelWorkbook book, AccentColors colors, string path) => AtomicFile.Write(path, stream => Render(book, colors, stream));

    public static void Render(ExcelWorkbook book, AccentColors colors, Stream stream)
    {
        using var doc = SpreadsheetDocument.Create(stream, SpreadsheetDocumentType.Workbook);
        var workbookPart = doc.AddWorkbookPart();
        // Without BookViews some programs open the file without an active sheet.
        workbookPart.Workbook = new Workbook(new BookViews(new WorkbookView()));
        var styles = workbookPart.AddNewPart<WorkbookStylesPart>();
        styles.Stylesheet = Styles(colors);
        var sheets = workbookPart.Workbook.AppendChild(new Sheets());
        var definedNames = new DefinedNames();
        uint id = 1;

        void Add(string name, Worksheet worksheet, string? filterRange)
        {
            var part = workbookPart.AddNewPart<WorksheetPart>();
            part.Worksheet = worksheet;
            sheets.Append(new Sheet { Id = workbookPart.GetIdOfPart(part), SheetId = id, Name = name });
            // Excel additionally keeps the filter range as a hidden name; without it, it sometimes reports the file as needing
            // repair.
            if (filterRange is not null)
                definedNames.Append(new DefinedName($"{Quote(name)}!{filterRange}") { Name = "_xlnm._FilterDatabase", LocalSheetId = id - 1, Hidden = true });
            id++;
        }

        Add(ExcelLayout.ContentsSheet, Contents(book), null);
        foreach (var sheet in book.Sheets)
        {
            var (worksheet, range) = Table(sheet);
            Add(sheet.Name, worksheet, range);
        }
        if (definedNames.HasChildren) workbookPart.Workbook.Append(definedNames);
        workbookPart.Workbook.Save();
    }

    private static Worksheet Contents(ExcelWorkbook book)
    {
        var data = new SheetData();
        var r = 1u;
        data.Append(new Row(TextCell("A", r, book.Title, TitleStyle)) { RowIndex = r++ });
        // Only for texts that start with a word of the program (no protection against formulas as in QuotedStyle).
        // Without wrapping: the text continues over the empty cells to the right instead of being cut off in the narrow column A.
        data.Append(new Row(TextCell("A", r, Tr($"Customer: {book.Customer}, as of {Fmt.DateTimeText(book.Date)}"), NoWrapStyle)) { RowIndex = r++ });
        data.Append(new Row(TextCell("A", r, book.Description ?? Tr("All tables of the documentation; identical tables of all "
                                                                    + "devices are on one sheet (column \"Section\"). Hidden content "
                                                                    + "is omitted, as in the document."), NoWrapStyle)) { RowIndex = r++ });
        r++;
        string[] head = [Tr("Sheet"), Tr("Chapter"), Tr("Table"), Tr("Rows")];
        data.Append(new Row(head.Select((h, i) => TextCell(Column(i), r, h, HeadStyle))) { RowIndex = r });
        var headRow = r++;
        var links = new Hyperlinks();
        foreach (var s in book.Sheets)
        {
            var rowsText = s.Truncated > 0 ? Tr($"{s.Rows.Count} (another {s.Truncated} did not fit on the sheet)") : s.Rows.Count.ToString(CultureInfo.InvariantCulture);
            data.Append(new Row(
                TextCell("A", r, s.Name, LinkStyle), TextCell("B", r, s.Chapter), TextCell("C", r, s.Title),
                s.Truncated > 0 ? TextCell("D", r, rowsText) : NumberCell("D", r, rowsText, TextStyle)) { RowIndex = r });
            // Only jumps within the file (Location), never an external target.
            links.Append(new Hyperlink { Reference = $"A{r}", Location = $"{Quote(s.Name)}!A1", Display = s.Name });
            r++;
        }
        var widths = new[] { 32d, 32, 60, 12 };
        var ws = new Worksheet(Frozen(headRow), new Columns(widths.Select((w, i) => Col(i, w))), data);
        if (links.HasChildren) ws.Append(links);
        return ws;
    }

    private static (Worksheet Sheet, string? FilterRange) Table(ExcelSheet sheet)
    {
        var data = new SheetData();
        data.Append(new Row(sheet.Header.Select((h, i) => TextCell(Column(i), 1, h, HeadStyle))) { RowIndex = 1 });
        var r = 2u;
        foreach (var row in sheet.Rows)
        {
            var cells = new List<Cell>();
            for (var c = 0; c < sheet.Header.Count; c++)
            {
                var value = c < row.Count ? row[c] : "";
                if (value.Length == 0) continue;
                var kind = sheet.Kinds[c];
                cells.Add(ExcelLayout.NumberValue(value, kind) is { } number
                    ? NumberCell(Column(c), r, number, kind switch { ExcelColumnKind.Date => DateStyle, ExcelColumnKind.DateTime => DateTimeStyle, _ => TextStyle })
                    : TextCell(Column(c), r, value));
            }
            data.Append(new Row(cells) { RowIndex = r++ });
        }
        var last = Column(Math.Max(sheet.Header.Count, 1) - 1);
        var range = $"$A$1:${last}${r - 1}";
        var ws = new Worksheet(Frozen(1));
        var widths = Widths(sheet).ToList();
        // The schema forbids an empty <cols/>.
        if (widths.Count > 0) ws.Append(new Columns(widths.Select((w, i) => Col(i, w))));
        ws.Append(data, new AutoFilter { Reference = $"A1:{last}{r - 1}" });
        return (ws, range);
    }

    /// <summary>Width per column according to the longest value (estimated in characters), limited.</summary>
    private static IEnumerable<double> Widths(ExcelSheet sheet) =>
        WidthsInChars(sheet).Select(w => (double)w);

    private static IEnumerable<int> WidthsInChars(ExcelSheet sheet) =>
        sheet.Header.Select((h, c) => Math.Clamp(
            Math.Max(h.Length + 3, sheet.Rows.Take(2000).Select(r => c < r.Count ? LongestLine(r[c]) : 0).DefaultIfEmpty(0).Max() + 2), 8, MaxColumnWidth));

    private static int LongestLine(string text) => text.Split('\n').Max(l => l.Length);

    private static SheetViews Frozen(uint headRow) => new(new SheetView(
        new Pane { VerticalSplit = headRow, TopLeftCell = $"A{headRow + 1}", ActivePane = PaneValues.BottomLeft, State = PaneStateValues.Frozen })
    { WorkbookViewId = 0 });

    private static Column Col(int index, double width) =>
        new() { Min = (uint)index + 1, Max = (uint)index + 1, Width = width, CustomWidth = true };

    // Text that Excel would read as a formula when the cell is edited gets the prefix apostrophe format (QuotePrefix): whoever
    // opens the cell and presses Enter thus does not create a formula from a device value such as =cmd|….
    // Header rows (keys from device data) and sheet names (device names) can also start like that.
    private static Cell TextCell(string column, uint row, string text, uint style = TextStyle) =>
        TextCellCore(column, row, text, text.Length > 0 && text[0] is '=' or '+' or '-' or '@' or '\t' or '\r'
            ? style switch { TextStyle => QuotedStyle, HeadStyle => QuotedHeadStyle, LinkStyle => QuotedLinkStyle, _ => style }
            : style);

    private static Cell TextCellCore(string column, uint row, string text, uint style) => new(new InlineString(new Text(Escape(text)) { Space = SpaceProcessingModeValues.Preserve }))
    {
        CellReference = column + row.ToString(CultureInfo.InvariantCulture),
        DataType = CellValues.InlineString,
        StyleIndex = style,
    };

    private static Cell NumberCell(string column, uint row, string invariantNumber, uint style) => new(new CellValue(invariantNumber))
    {
        CellReference = column + row.ToString(CultureInfo.InvariantCulture),
        DataType = CellValues.Number,
        StyleIndex = style,
    };

    /// <summary>
    /// Characters that XML does not allow (control characters from device texts) become "�"; a literal <c>_xHHHH_</c> is
    /// escaped, otherwise Excel would read it as a character code.
    /// </summary>
    internal static string Escape(string text)
    {
        var sb = new StringBuilder(text.Length);
        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];
            if (char.IsHighSurrogate(c) && i + 1 < text.Length && char.IsLowSurrogate(text[i + 1]))
            {
                sb.Append(c).Append(text[++i]);
                continue;
            }
            sb.Append(c is '\t' or '\n' or '\r' || (c >= 0x20 && !char.IsSurrogate(c) && c is not ('￾' or '￿')) ? c : '�');
        }
        // Only the underscore becomes _x005F_: this way overlapping codes such as _x0041_x0042_ are also each escaped on their
        // own.
        return EscapedCode().Replace(sb.ToString(), "_x005F_");
    }

    [GeneratedRegex("_(?=x[0-9A-Fa-f]{4}_)")]
    private static partial Regex EscapedCode();

    /// <summary>Column letters (0 → A, 26 → AA).</summary>
    internal static string Column(int index)
    {
        var name = "";
        for (var n = index + 1; n > 0; n = (n - 1) / 26) name = (char)('A' + (n - 1) % 26) + name;
        return name;
    }

    private static string Quote(string sheetName) => "'" + sheetName.Replace("'", "''") + "'";

    /// <summary>At the top like the wrapped texts, so that a row with several lines stays readable as one row.</summary>
    private static Alignment Top() => new() { Vertical = VerticalAlignmentValues.Top };

    private static Stylesheet Styles(AccentColors colors) => new(
        new NumberingFormats(
            new NumberingFormat { NumberFormatId = 164, FormatCode = Texts.DateFormat.ToLowerInvariant() },
            new NumberingFormat { NumberFormatId = 165, FormatCode = Texts.DateTimeFormat.ToLowerInvariant() }) { Count = 2 },
        new Fonts(
            new Font(new FontSize { Val = 10 }, new FontName { Val = "Calibri" }),
            new Font(new Bold(), new FontSize { Val = 10 }, new Color { Rgb = "FF" + colors.Heading }, new FontName { Val = "Calibri" }),
            new Font(new Underline(), new FontSize { Val = 10 }, new Color { Rgb = "FF" + colors.HtmlAccent }, new FontName { Val = "Calibri" }),
            new Font(new Bold(), new FontSize { Val = 14 }, new Color { Rgb = "FF" + colors.Title }, new FontName { Val = "Calibri" })) { Count = 4 },
        new Fills(
            new Fill(new PatternFill { PatternType = PatternValues.None }),
            new Fill(new PatternFill { PatternType = PatternValues.Gray125 }),
            new Fill(new PatternFill(new ForegroundColor { Rgb = "FF" + colors.TableHead }) { PatternType = PatternValues.Solid })) { Count = 3 },
        new Borders(new Border(new LeftBorder(), new RightBorder(), new TopBorder(), new BottomBorder(), new DiagonalBorder())) { Count = 1 },
        new CellStyleFormats(new CellFormat { FontId = 0, FillId = 0, BorderId = 0 }) { Count = 1 },
        new CellFormats(
            new CellFormat { FontId = 0, FillId = 0, BorderId = 0, Alignment = new Alignment { Vertical = VerticalAlignmentValues.Top, WrapText = true }, ApplyAlignment = true },
            new CellFormat { FontId = 1, FillId = 2, BorderId = 0, ApplyFont = true, ApplyFill = true },
            new CellFormat { FontId = 0, FillId = 0, BorderId = 0, NumberFormatId = 164, ApplyNumberFormat = true, Alignment = Top(), ApplyAlignment = true },
            new CellFormat { FontId = 0, FillId = 0, BorderId = 0, NumberFormatId = 165, ApplyNumberFormat = true, Alignment = Top(), ApplyAlignment = true },
            new CellFormat { FontId = 2, FillId = 0, BorderId = 0, ApplyFont = true, Alignment = Top(), ApplyAlignment = true },
            new CellFormat { FontId = 3, FillId = 0, BorderId = 0, ApplyFont = true },
            new CellFormat { FontId = 0, FillId = 0, BorderId = 0, Alignment = new Alignment { Vertical = VerticalAlignmentValues.Top, WrapText = true }, ApplyAlignment = true, QuotePrefix = true },
            new CellFormat { FontId = 1, FillId = 2, BorderId = 0, ApplyFont = true, ApplyFill = true, QuotePrefix = true },
            new CellFormat { FontId = 2, FillId = 0, BorderId = 0, ApplyFont = true, Alignment = Top(), ApplyAlignment = true, QuotePrefix = true },
            new CellFormat { FontId = 0, FillId = 0, BorderId = 0, Alignment = Top(), ApplyAlignment = true }) { Count = 10 },
        new CellStyles(new CellStyle { Name = "Standard", FormatId = 0, BuiltinId = 0 }) { Count = 1 });
}
