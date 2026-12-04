using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using DocumentFormat.OpenXml;
using DocumentFormat.OpenXml.Packaging;
using DocumentFormat.OpenXml.Spreadsheet;
using ItDoku.Core.Model;

namespace ItDoku.Report;

/// <summary>
/// Schreibt ein <see cref="ExcelWorkbook"/> als xlsx-Datei: vorn das Blatt „Inhalt“ mit Sprüngen zu den Blättern, je Blatt eine
/// fixierte, gefilterte Kopfzeile in den Farben der Firmenvorlage. Werte aus den Geräten werden nur als Text, Zahl oder Datum
/// geschrieben, nie als Formel (ein Wert wie <c>=cmd|…</c> bleibt Text); Verweise gibt es nur innerhalb der Datei. Die
/// Dateieigenschaften bleiben leer (kein Autor, kein Rechnername).
/// </summary>
public static partial class ExcelRenderer
{
    // Formate in styles.xml (Reihenfolge = Index in CellFormats).
    private const uint TextStyle = 0, HeadStyle = 1, DateStyle = 2, DateTimeStyle = 3, LinkStyle = 4, TitleStyle = 5, QuotedStyle = 6, QuotedHeadStyle = 7, QuotedLinkStyle = 8;
    private const int MaxColumnWidth = 60;

    /// <summary>Über <see cref="AtomicFile"/> (ein Link unter dem Zielnamen wird ersetzt).</summary>
    public static void Render(ExcelWorkbook book, AccentColors colors, string path) => AtomicFile.Write(path, stream => Render(book, colors, stream));

    public static void Render(ExcelWorkbook book, AccentColors colors, Stream stream)
    {
        using var doc = SpreadsheetDocument.Create(stream, SpreadsheetDocumentType.Workbook);
        var workbookPart = doc.AddWorkbookPart();
        // Ohne BookViews öffnen manche Programme die Datei ohne aktives Blatt.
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
            // Excel führt den Filterbereich zusätzlich als versteckten Namen; ohne ihn meldet es die Datei teils als reparaturbedürftig.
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
        data.Append(new Row(TextCell("A", r, $"Kunde: {book.Customer}, Stand {Fmt.DateTimeText(book.Date)}")) { RowIndex = r++ });
        data.Append(new Row(TextCell("A", r, book.Description ?? "Alle Tabellen der Dokumentation; gleiche Tabellen aller Geräte stehen auf einem Blatt (Spalte „Abschnitt“). "
                                              + "Ausgeblendetes fehlt wie im Dokument.")) { RowIndex = r++ });
        r++;
        string[] head = ["Blatt", "Kapitel", "Tabelle", "Zeilen"];
        data.Append(new Row(head.Select((h, i) => TextCell(Column(i), r, h, HeadStyle))) { RowIndex = r });
        var headRow = r++;
        var links = new Hyperlinks();
        foreach (var s in book.Sheets)
        {
            var rowsText = s.Truncated > 0 ? $"{s.Rows.Count} (weitere {s.Truncated} passten nicht auf das Blatt)" : s.Rows.Count.ToString(CultureInfo.InvariantCulture);
            data.Append(new Row(
                TextCell("A", r, s.Name, LinkStyle), TextCell("B", r, s.Chapter), TextCell("C", r, s.Title),
                s.Truncated > 0 ? TextCell("D", r, rowsText) : NumberCell("D", r, rowsText, TextStyle)) { RowIndex = r });
            // Nur Sprünge innerhalb der Datei (Location), nie ein externes Ziel.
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
        // Ein leeres <cols/> verbietet das Schema.
        if (widths.Count > 0) ws.Append(new Columns(widths.Select((w, i) => Col(i, w))));
        ws.Append(data, new AutoFilter { Reference = $"A1:{last}{r - 1}" });
        return (ws, range);
    }

    /// <summary>Breite je Spalte nach dem längsten Wert (geschätzt in Zeichen), begrenzt.</summary>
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

    // Text, den Excel beim Bearbeiten der Zelle als Formel läse, bekommt das Präfix-Apostroph-Format (QuotePrefix):
    // Wer die Zelle öffnet und Enter drückt, erzeugt so keine Formel aus einem Gerätewert wie =cmd|….
    // Auch Kopfzeilen (Schlüssel aus Gerätedaten) und Blattnamen (Gerätenamen) können so beginnen.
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
    /// Zeichen, die XML nicht erlaubt (Steuerzeichen aus Gerätetexten), werden zu „�“; ein wörtliches <c>_xHHHH_</c> wird maskiert,
    /// sonst läse Excel es als Zeichencode.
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
        // Nur der Unterstrich wird zu _x005F_: so werden auch überlappende Codes wie _x0041_x0042_ jeder für sich maskiert.
        return EscapedCode().Replace(sb.ToString(), "_x005F_");
    }

    [GeneratedRegex("_(?=x[0-9A-Fa-f]{4}_)")]
    private static partial Regex EscapedCode();

    /// <summary>Spaltenbuchstaben (0 → A, 26 → AA).</summary>
    internal static string Column(int index)
    {
        var name = "";
        for (var n = index + 1; n > 0; n = (n - 1) / 26) name = (char)('A' + (n - 1) % 26) + name;
        return name;
    }

    private static string Quote(string sheetName) => "'" + sheetName.Replace("'", "''") + "'";

    private static Stylesheet Styles(AccentColors colors) => new(
        new NumberingFormats(
            new NumberingFormat { NumberFormatId = 164, FormatCode = "dd.mm.yyyy" },
            new NumberingFormat { NumberFormatId = 165, FormatCode = "dd.mm.yyyy hh:mm" }) { Count = 2 },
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
            new CellFormat { FontId = 0, FillId = 0, BorderId = 0, NumberFormatId = 164, ApplyNumberFormat = true },
            new CellFormat { FontId = 0, FillId = 0, BorderId = 0, NumberFormatId = 165, ApplyNumberFormat = true },
            new CellFormat { FontId = 2, FillId = 0, BorderId = 0, ApplyFont = true },
            new CellFormat { FontId = 3, FillId = 0, BorderId = 0, ApplyFont = true },
            new CellFormat { FontId = 0, FillId = 0, BorderId = 0, Alignment = new Alignment { Vertical = VerticalAlignmentValues.Top, WrapText = true }, ApplyAlignment = true, QuotePrefix = true },
            new CellFormat { FontId = 1, FillId = 2, BorderId = 0, ApplyFont = true, ApplyFill = true, QuotePrefix = true },
            new CellFormat { FontId = 2, FillId = 0, BorderId = 0, ApplyFont = true, QuotePrefix = true }) { Count = 9 },
        new CellStyles(new CellStyle { Name = "Standard", FormatId = 0, BuiltinId = 0 }) { Count = 1 });
}
