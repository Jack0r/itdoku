using System.IO.Compression;
using System.Text;
using DocumentFormat.OpenXml.Packaging;
using DocumentFormat.OpenXml.Spreadsheet;
using DocumentFormat.OpenXml.Validation;
using ItDoku.Collectors.Vsphere;
using ItDoku.Report;

namespace ItDoku.Tests;

/// <summary>Excel file: valid, never formulas, only internal links, no machine or user data, robust texts.</summary>
public sealed partial class ExcelExportTests
{
    private const string FormulaLike = "=cmd|' /C calc'!A0";
    private static readonly string[] FormulaValues = [FormulaLike, "+1", "-1+2", "@SUM(1)", "=1+1"];

    private static ExcelSheet Sheet(string name, string[] header, ExcelColumnKind[] kinds, params string[][] rows) =>
        new(name, "ZZZ QA Chapter", "ZZZ QA " + name, header, rows.Select(r => (IReadOnlyList<string>)r).ToList(), kinds);

    private static ExcelWorkbook Book(params ExcelSheet[] sheets) =>
        new("ZZZ QA Documentation", "ZZZ QA Customer", new DateTimeOffset(2026, 3, 15, 10, 0, 0, TimeSpan.FromHours(1)), sheets);

    private static ExcelWorkbook Values() => Book(Sheet("Values", ["Value", "Count", "Date", "Time"],
        [ExcelColumnKind.Text, ExcelColumnKind.Number, ExcelColumnKind.Date, ExcelColumnKind.DateTime],
        [.. FormulaValues.Select(v => new[] { v, "", "", "" }),
            ["ZZZ QA Number", "3.5", "2026-03-15", "2026-03-15 10:00"],
            ["ZZZ QA Fallback", "abc", "not a date", "nor this"]]));

    private string Render(ExcelWorkbook book)
    {
        var path = Path.Combine(_dir, Guid.NewGuid().ToString("N") + ".xlsx");
        ExcelRenderer.Render(book, ItDoku.Report.DocumentStyle.Default.Colors, path);
        return path;
    }

    private static List<string> Validate(SpreadsheetDocument xlsx) =>
        new OpenXmlValidator().Validate(xlsx, TestContext.Current.CancellationToken).Select(e => $"{e.Path?.XPath}: {e.Description}").ToList();

    private static List<Cell> Cells(SpreadsheetDocument xlsx, string sheet)
    {
        var wb = xlsx.WorkbookPart!;
        var id = wb.Workbook!.Sheets!.Elements<Sheet>().Single(s => s.Name == sheet).Id!.Value!;
        return ((WorksheetPart)wb.GetPartById(id)).Worksheet!.Descendants<Cell>().ToList();
    }

    private static Cell At(List<Cell> cells, string reference) => Assert.Single(cells, c => c.CellReference == reference);

    /// <summary>All parts of the package as text (unzipped), for searching for things that must appear nowhere.</summary>
    private static string AllParts(string path)
    {
        using var zip = ZipFile.OpenRead(path);
        var sb = new StringBuilder();
        foreach (var e in zip.Entries)
        {
            using var reader = new StreamReader(e.Open(), Encoding.UTF8);
            sb.Append(e.FullName).Append('\n').Append(reader.ReadToEnd()).Append('\n');
        }
        return sb.ToString();
    }

    /// <summary>How Excel reads a text from the file: <c>_xHHHH_</c> is a character code, once from left to right.</summary>
    private static string ExcelDecode(string text)
    {
        var sb = new StringBuilder();
        for (var i = 0; i < text.Length; i++)
        {
            if (i + 7 <= text.Length && text[i] == '_' && text[i + 1] == 'x' && text[i + 6] == '_'
                && int.TryParse(text.AsSpan(i + 2, 4), System.Globalization.NumberStyles.HexNumber, null, out var code))
            {
                sb.Append((char)code);
                i += 6;
                continue;
            }
            sb.Append(text[i]);
        }
        return sb.ToString();
    }

    [Fact]
    public void Rendered_workbook_is_valid_with_contents_first()
    {
        var path = Render(Values());
        using var xlsx = SpreadsheetDocument.Open(path, false);
        var errors = Validate(xlsx);
        Assert.True(errors.Count == 0, string.Join(Environment.NewLine, errors));

        var sheets = xlsx.WorkbookPart!.Workbook!.Sheets!.Elements<Sheet>().Select(s => s.Name!.Value).ToList();
        Assert.Equal([ExcelLayout.ContentsSheet, "Values"], sheets);
        var contents = Cells(xlsx, ExcelLayout.ContentsSheet);
        Assert.Equal("ZZZ QA Documentation", At(contents, "A1").InnerText);
        Assert.StartsWith("Customer: ZZZ QA Customer, as of ", At(contents, "A2").InnerText, StringComparison.Ordinal);
        Assert.Equal(["Sheet", "Chapter", "Table", "Rows"], new[] { "A5", "B5", "C5", "D5" }.Select(r => At(contents, r).InnerText));
        Assert.Equal("Values", At(contents, "A6").InnerText);
        Assert.Equal("ZZZ QA Values", At(contents, "C6").InnerText);
        // Row count without truncation as a number.
        Assert.Equal(CellValues.Number, At(contents, "D6").DataType!.Value);
        Assert.Equal((FormulaValues.Length + 2).ToString(System.Globalization.CultureInfo.InvariantCulture), At(contents, "D6").InnerText);
    }

    /// <summary>One line stays one line: everything at the top of the row, and the introduction is not squeezed into column A.</summary>
    [Fact]
    public void Cells_of_a_row_are_aligned_and_the_introduction_does_not_wrap()
    {
        using var xlsx = SpreadsheetDocument.Open(Render(Values()), false);
        var formats = xlsx.WorkbookPart!.WorkbookStylesPart!.Stylesheet!.CellFormats!.Elements<CellFormat>().ToList();
        Alignment? Align(Cell c) => formats[(int)c.StyleIndex!.Value].Alignment;
        var contents = Cells(xlsx, "Content");
        foreach (var reference in new[] { "A2", "A3" }) Assert.NotEqual(true, Align(At(contents, reference))?.WrapText?.Value);
        // Positive control: the texts in the table wrap.
        Assert.True(Align(At(contents, "C6"))!.WrapText!.Value);
        var rows = contents.Where(c => c.CellReference!.Value!.EndsWith('6')).Concat(Cells(xlsx, "Values").Where(c => c.StyleIndex!.Value is not (1u or 7u))).ToList();
        Assert.Contains(rows, c => c.StyleIndex!.Value == 2u);
        Assert.Contains(rows, c => c.StyleIndex!.Value == 4u);
        Assert.All(rows, c => Assert.Equal(VerticalAlignmentValues.Top, Align(c)?.Vertical?.Value));
    }

    [Fact]
    public void Values_are_never_formulas_and_formula_like_text_stays_text()
    {
        var path = Render(Values());
        using var xlsx = SpreadsheetDocument.Open(path, false);
        var all = xlsx.WorkbookPart!.WorksheetParts.SelectMany(p => p.Worksheet!.Descendants<Cell>()).ToList();
        Assert.DoesNotContain(all, c => c.CellFormula is not null);
        // Only text (inline) or number; "str" would be a formula result, "s" a shared string table.
        Assert.All(all, c => Assert.True(c.DataType?.Value == CellValues.InlineString || c.DataType?.Value == CellValues.Number, c.CellReference));
        // No formula element in the raw XML either (with or without prefix).
        const string formula = @"<(\w+:)?f[\s>/]";
        Assert.Matches(formula, "<x:c r=\"A1\"><x:f>1+1</x:f></x:c>"); // Counter-check of the pattern
        Assert.DoesNotMatch(formula, AllParts(path));

        var cells = Cells(xlsx, "Values");
        for (var i = 0; i < FormulaValues.Length; i++)
        {
            var cell = At(cells, $"A{i + 2}");
            Assert.Equal(CellValues.InlineString, cell.DataType!.Value);
            Assert.Equal(FormulaValues[i], cell.InnerText);
        }
        // Counter-check: number, date and date with time are real values with a format.
        var row = FormulaValues.Length + 2;
        Assert.Equal(CellValues.Number, At(cells, $"B{row}").DataType!.Value);
        Assert.Equal("3.5", At(cells, $"B{row}").CellValue!.Text);
        Assert.Equal(2u, At(cells, $"C{row}").StyleIndex!.Value);
        Assert.Equal(new DateTime(2026, 3, 15), DateTime.FromOADate(double.Parse(At(cells, $"C{row}").CellValue!.Text, System.Globalization.CultureInfo.InvariantCulture)));
        Assert.Equal(3u, At(cells, $"D{row}").StyleIndex!.Value);
        // If a value does not fit the column kind, it is written as text.
        Assert.Equal(CellValues.InlineString, At(cells, $"B{row + 1}").DataType!.Value);
        Assert.Equal("abc", At(cells, $"B{row + 1}").InnerText);
        Assert.Equal("not a date", At(cells, $"C{row + 1}").InnerText);
        // Empty values: no cell.
        Assert.DoesNotContain(cells, c => c.CellReference == "B2");
    }

    [Fact]
    public void Table_sheets_have_a_frozen_filtered_header()
    {
        var path = Render(Values());
        using var xlsx = SpreadsheetDocument.Open(path, false);
        var wb = xlsx.WorkbookPart!;
        var id = wb.Workbook!.Sheets!.Elements<Sheet>().Single(s => s.Name == "Values").Id!.Value!;
        var ws = ((WorksheetPart)wb.GetPartById(id)).Worksheet!;
        var last = FormulaValues.Length + 3;
        Assert.Equal($"A1:D{last}", ws.GetFirstChild<AutoFilter>()!.Reference!.Value);
        var pane = ws.Descendants<Pane>().Single();
        Assert.Equal(PaneStateValues.Frozen, pane.State!.Value);
        Assert.Equal("A2", pane.TopLeftCell!.Value);
        var filter = Assert.Single(wb.Workbook.DefinedNames!.Elements<DefinedName>());
        Assert.Equal("_xlnm._FilterDatabase", filter.Name!.Value);
        Assert.True(filter.Hidden!.Value);
        Assert.Equal(1u, filter.LocalSheetId!.Value);
        Assert.Equal($"'Values'!$A$1:$D${last}", filter.Text);
        Assert.Equal(["Value", "Count", "Date", "Time"], new[] { "A1", "B1", "C1", "D1" }.Select(r => At(Cells(xlsx, "Values"), r).InnerText));
    }

    [Fact]
    public void Links_only_jump_inside_the_file()
    {
        var book = Book(
            Sheet("Values", ["A"], [ExcelColumnKind.Text], ["https://example.invalid/x"]),
            Sheet("O'Neil", ["A"], [ExcelColumnKind.Text], ["file://example.invalid/share"]));
        var path = Render(book);
        using var xlsx = SpreadsheetDocument.Open(path, false);
        var errors = Validate(xlsx);
        Assert.True(errors.Count == 0, string.Join(Environment.NewLine, errors));

        var parts = new List<OpenXmlPartContainer> { xlsx };
        parts.AddRange(xlsx.GetAllParts());
        Assert.All(parts, p => Assert.Empty(p.ExternalRelationships));
        Assert.All(parts, p => Assert.Empty(p.HyperlinkRelationships));
        Assert.DoesNotContain("TargetMode=\"External\"", AllParts(path), StringComparison.Ordinal);

        var links = xlsx.WorkbookPart!.WorksheetParts.SelectMany(p => p.Worksheet!.Descendants<Hyperlink>()).ToList();
        // Positive control: one jump per worksheet, without a relationship (Id), only with a target inside the file.
        Assert.Equal(2, links.Count);
        Assert.All(links, l => Assert.Null(l.Id));
        Assert.Equal(["'Values'!A1", "'O''Neil'!A1"], links.Select(l => l.Location!.Value));
        // URLs from device data stay text.
        Assert.Equal("https://example.invalid/x", At(Cells(xlsx, "Values"), "A2").InnerText);
    }

    [Fact]
    public void The_package_carries_no_author_user_or_machine_name()
    {
        var marker = "ZZZQA-MARKER-" + Guid.NewGuid().ToString("N");
        var path = Render(Book(Sheet("Values", ["A"], [ExcelColumnKind.Text], [marker])));
        using (var xlsx = SpreadsheetDocument.Open(path, false))
        {
            Assert.Null(xlsx.PackageProperties.Creator);
            Assert.Null(xlsx.PackageProperties.LastModifiedBy);
            Assert.Null(xlsx.CoreFilePropertiesPart);
            Assert.Null(xlsx.ExtendedFilePropertiesPart);
        }
        var text = AllParts(path);
        // Counter-check of the search: content from the table and the customer are found.
        Assert.Contains(marker, text, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("ZZZ QA Customer", text, StringComparison.OrdinalIgnoreCase);
        foreach (var secret in new[] { Environment.UserName, Environment.MachineName, Environment.UserDomainName }.Where(s => s.Length >= 3))
            Assert.False(text.Contains(secret, StringComparison.OrdinalIgnoreCase), "Package contains user, computer or domain names");
        Assert.DoesNotContain(Path.GetTempPath().TrimEnd('\\'), text, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Control_characters_and_lone_surrogates_do_not_break_the_file()
    {
        // Built from character codes so that no editor silently replaces the special characters.
        var raw = string.Concat("a", (char)0x01, "b", (char)0xD800, "c", (char)0xFFFE, "d", (char)0x1F, "e", (char)0xDC00, "f");
        var replaced = string.Join((char)0xFFFD, "abcdef".ToCharArray());
        const string kept = "x\ty\nz \U0001F600 äöü";
        var path = Render(Book(Sheet("Values", ["Value"], [ExcelColumnKind.Text], [raw], [kept])));
        using (var xlsx = SpreadsheetDocument.Open(path, false))
        {
            var errors = Validate(xlsx);
            Assert.True(errors.Count == 0, string.Join(Environment.NewLine, errors));
        }
        using var reader = XlsxSheets.Open(path);
        var table = reader.Read("Values", ["Value"], TestContext.Current.CancellationToken)!;
        Assert.Equal(replaced, table.Rows[0][0]);
        // Counter-check: valid characters (tab, line break, emoji, umlauts) remain unchanged.
        Assert.Equal(kept, table.Rows[1][0]);
    }

    [Fact]
    public void Literal_escape_codes_survive_excel_decoding()
    {
        Assert.Equal("A", ExcelDecode("_x0041_")); // Counter-check of the decoder: without escaping Excel would read "A"
        var path = Render(Book(Sheet("Values", ["Value"], [ExcelColumnKind.Text], ["_x0041_"], ["ZZZ_x00e4_QA"])));
        var xml = AllParts(path);
        Assert.Contains("_x005F_x0041_", xml, StringComparison.Ordinal);
        using var reader = XlsxSheets.Open(path);
        var table = reader.Read("Values", ["Value"], TestContext.Current.CancellationToken)!;
        Assert.Equal("_x0041_", ExcelDecode(table.Rows[0][0]!));
        Assert.Equal("ZZZ_x00e4_QA", ExcelDecode(table.Rows[1][0]!));
    }

    [Fact]
    public void Overlapping_literal_escape_codes_survive_excel_decoding()
    {
        // Two codes that share the underscore.
        var path = Render(Book(Sheet("Values", ["Value"], [ExcelColumnKind.Text], ["_x0041_x0042_"])));
        using var reader = XlsxSheets.Open(path);
        var read = reader.Read("Values", ["Value"], TestContext.Current.CancellationToken)!.Rows[0][0]!;
        Assert.Equal("_x0041_x0042_", ExcelDecode(read));
    }

    [Fact]
    public void Long_cells_are_written_at_the_excel_limit()
    {
        var doc = Doc(Chapter("ZZZ QA Chapter", "zzzqa"));
        doc.Sections[0].Table(["Long", "Exact"], [[new string('x', ExcelLayout.MaxCellLength + 10), new string('y', ExcelLayout.MaxCellLength)]]);
        var path = Render(ExcelLayout.Build(doc));
        using var xlsx = SpreadsheetDocument.Open(path, false);
        var cells = Cells(xlsx, "ZZZ QA Chapter");
        Assert.Equal(ExcelLayout.MaxCellLength, At(cells, "A2").InnerText.Length);
        Assert.EndsWith(ExcelLayout.TruncatedMark, At(cells, "A2").InnerText, StringComparison.Ordinal);
        // Counter-check: exactly at the limit, complete and without a marker.
        Assert.Equal(new string('y', ExcelLayout.MaxCellLength), At(cells, "B2").InnerText);
    }

    [Fact]
    public void Truncated_sheets_are_noted_in_the_contents()
    {
        var sheet = Sheet("Values", ["A"], [ExcelColumnKind.Text], ["x"], ["y"]) with { Truncated = 7 };
        var path = Render(Book(sheet));
        using var xlsx = SpreadsheetDocument.Open(path, false);
        var d6 = At(Cells(xlsx, ExcelLayout.ContentsSheet), "D6");
        Assert.Equal(CellValues.InlineString, d6.DataType!.Value);
        Assert.Equal("2 (another 7 did not fit on the sheet)", d6.InnerText);
    }

    [Fact]
    public void Written_values_read_back_with_the_independent_reader()
    {
        var path = Render(Values());
        using var reader = XlsxSheets.Open(path);
        var table = reader.Read("Values", ["Value", "Count", "Date"], TestContext.Current.CancellationToken)!;
        Assert.Equal(FormulaValues.Length + 2, table.Rows.Count);
        Assert.Equal(FormulaValues, table.Rows.Take(FormulaValues.Length).Select(r => table.Get(r, "Value")));
        var numbers = table.Rows[FormulaValues.Length];
        Assert.Equal("ZZZ QA Number", table.Get(numbers, "Value"));
        Assert.Equal("3.5", table.Get(numbers, "Count"));
        Assert.Equal("abc", table.Get(table.Rows[^1], "Count"));
        // Counter-check: a missing sheet returns nothing.
        Assert.Null(reader.Read("Does not exist", ["Value"], TestContext.Current.CancellationToken));
    }

    [Theory]
    [InlineData("high")]
    [InlineData("low")]
    [InlineData("fffe")]
    [InlineData("ffff")]
    [InlineData("emoji-cut")]
    public void Section_titles_with_odd_characters_still_render_a_valid_file(string key)
    {
        var chapter = Chapter("ZZZ QA Chapter", "zzzqa");
        // A location (device name from the raw data) becomes the sheet name.
        chapter.Sub(OddTitle(key)).Table(["A"], [["one"]]);
        var book = ExcelLayout.Build(Doc(chapter));
        var stream = new MemoryStream();
        var ex = Record.Exception(() => ExcelRenderer.Render(book, ItDoku.Report.DocumentStyle.Default.Colors, stream));
        Assert.True(ex is null, ex?.GetType().Name + ": " + ex?.Message);
        stream.Position = 0;
        using var xlsx = SpreadsheetDocument.Open(stream, false);
        var errors = Validate(xlsx);
        Assert.True(errors.Count == 0, string.Join(Environment.NewLine, errors));
    }

    [Fact]
    public void Section_title_control_renders()
    {
        // Counter-check for Section_titles_with_odd_characters…: the same setup with an ordinary title renders.
        var chapter = Chapter("ZZZ QA Chapter", "zzzqa");
        chapter.Sub("ZZZ QA Device").Table(["A"], [["one"]]);
        var stream = new MemoryStream();
        ExcelRenderer.Render(ExcelLayout.Build(Doc(chapter)), ItDoku.Report.DocumentStyle.Default.Colors, stream);
        stream.Position = 0;
        using var xlsx = SpreadsheetDocument.Open(stream, false);
        Assert.Empty(Validate(xlsx));
    }
}
