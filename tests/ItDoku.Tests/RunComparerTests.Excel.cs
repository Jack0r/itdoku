using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using DocumentFormat.OpenXml.Packaging;
using DocumentFormat.OpenXml.Validation;
using ItDoku.Core.Model;
using ItDoku.Report;
using ItDoku.Report.Compare;
using X = DocumentFormat.OpenXml.Spreadsheet;

namespace ItDoku.Tests;

/// <summary>
/// Change report as Excel (X2): valid file with basis, changes and configuration lines; editing as in the Word report; only on
/// request or if it already exists; written before Word; a locked file is only a note.
/// </summary>
public sealed partial class RunComparerTests
{
    private const string Formula = "=cmd|' /C calc'!A0";

    private static ExcelSheet SheetNamed(ExcelWorkbook book, string name) => Assert.Single(book.Sheets, s => s.Name == name);

    private static int Col(ExcelSheet sheet, string header)
    {
        var i = sheet.Header.ToList().IndexOf(header);
        Assert.True(i >= 0, $"Column {header} is missing on {sheet.Name}");
        return i;
    }

    private static List<string> Column(ExcelSheet sheet, string header)
    {
        var i = Col(sheet, header);
        return sheet.Rows.Select(r => i < r.Count ? r[i] : "").ToList();
    }

    private string RenderBook(ExcelWorkbook book)
    {
        Directory.CreateDirectory(_dir);
        var path = Path.Combine(_dir, Guid.NewGuid().ToString("N") + ".xlsx");
        ExcelRenderer.Render(book, DocumentStyle.Default.Colors, path);
        return path;
    }

    private static List<string> ValidateXlsx(string path)
    {
        using var xlsx = SpreadsheetDocument.Open(path, false);
        return new OpenXmlValidator().Validate(xlsx, Ct).Select(e => $"{e.Path?.XPath}: {e.Description}").ToList();
    }

    private static List<X.Cell> SheetCells(SpreadsheetDocument xlsx, string sheet)
    {
        var wb = xlsx.WorkbookPart!;
        var id = wb.Workbook!.Sheets!.Elements<X.Sheet>().Single(s => s.Name == sheet).Id!.Value!;
        return ((WorksheetPart)wb.GetPartById(id)).Worksheet!.Descendants<X.Cell>().ToList();
    }

    private static List<string> SheetNames(string path)
    {
        using var xlsx = SpreadsheetDocument.Open(path, false);
        return xlsx.WorkbookPart!.Workbook!.Sheets!.Elements<X.Sheet>().Select(s => s.Name!.Value!).ToList();
    }

    /// <summary>All parts of the package as text, for searching for things that must not appear anywhere.</summary>
    private static string XlsxText(string path)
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

    private static byte[] FileHash(string path) => SHA256.HashData(File.ReadAllBytes(path));

    private static CustomerRedaction HideApp01() => new()
    {
        Customer = "ZZZQA Customer",
        HiddenDevices = [new HiddenDevice { Label = "ZZZQA-APP01", Serials = ["ZZZQA-SN-0002"] }],
    };

    // ---------- ComparisonExcel ----------

    [Fact]
    public void ComparisonExcel_is_valid_and_lists_changes_and_config_lines()
    {
        var c = RunComparer.Compare(OldRun(), ChangedRun(), Ct);
        var book = ComparisonExcel.Build(c);
        Assert.Equal(["Basis", "Changes", "Configurations"], book.Sheets.Select(s => s.Name));

        var changes = SheetNamed(book, "Changes");
        Assert.Equal(["Area", "Group", "Topic", "Entry", "Kind", "Detail", "Before", "After", "Note"], changes.Header);
        // One row per change, in the same order as in the comparison.
        Assert.Equal(c.Changes.Select(x => x.Item), Column(changes, "Entry"));
        Assert.Contains(changes.Rows, r => r[Col(changes, "Entry")] == "dmz-web" && r[Col(changes, "Detail")] == "Action"
                                           && r[Col(changes, "Before")] == "allow" && r[Col(changes, "After")] == "deny");
        Assert.Contains(changes.Rows, r => r[Col(changes, "Entry")] == "zzzqa-admin2 in Domain Admins" && r[Col(changes, "Area")] == "Active Directory");
        Assert.Contains(changes.Rows, r => r[Col(changes, "Entry")] == "ZZZQA-APP01" && r[Col(changes, "Kind")] == "no longer found");
        // Other areas still say "removed" (counter-check).
        Assert.Contains(changes.Rows, r => r[Col(changes, "Entry")] == "old-vpn" && r[Col(changes, "Kind")] == "removed");
        Assert.Contains(changes.Rows, r => r[Col(changes, "Note")] == "recognized by serial number");

        var configs = SheetNamed(book, "Configurations");
        Assert.Equal(["Device", "Status in the run", "Line", "Content", "Note"], configs.Header);
        Assert.Equal(2, configs.Rows.Count);
        Assert.Equal(["earlier", "new"], Column(configs, "Status in the run"));
        Assert.Equal([" switchport access vlan 10", " switchport access vlan 20"], Column(configs, "Content"));
        Assert.Equal(["5", "5"], Column(configs, "Line"));
        // Short difference: no note about truncation or missing order.
        Assert.All(Column(configs, "Note"), h => Assert.Equal("", h));

        var basis = SheetNamed(book, "Basis");
        Assert.Equal(["Detail", "Value"], basis.Header);
        Assert.Contains(basis.Rows, r => r[0] == "Changes" && r[1] == c.ChangeCount.ToString(System.Globalization.CultureInfo.InvariantCulture));
        Assert.Contains(basis.Rows, r => r[0] == "Earlier run" && r[1].Contains("2026-03-02_090000", StringComparison.Ordinal));
        Assert.Contains(basis.Rows, r => r[0] == "New run" && r[1].Contains("2026-03-09_090000", StringComparison.Ordinal));
        Assert.Contains(basis.Rows, r => r[0] == "Discovery ranges, earlier" && r[1] == "192.0.2.0/24");
        Assert.Contains(basis.Rows, r => r[0] == "Discovery ranges, new" && r[1] == "192.0.2.0/24");
        Assert.Contains(basis.Rows, r => r[0] == "Note" && r[1].Length > 0);
        // Without edits no row about it.
        Assert.DoesNotContain(basis.Rows, r => r[0] == "Hidden by document edits");

        var path = RenderBook(book);
        var errors = ValidateXlsx(path);
        Assert.True(errors.Count == 0, string.Join(Environment.NewLine, errors));
        using var xlsx = SpreadsheetDocument.Open(path, false);
        // Line number as a number, the content as text (counter-check).
        var cells = SheetCells(xlsx, "Configurations");
        var line = Assert.Single(cells, x => x.CellReference == "C2");
        Assert.Equal(X.CellValues.Number, line.DataType!.Value);
        Assert.Equal("5", line.CellValue!.Text);
        var content = Assert.Single(cells, x => x.CellReference == "D2");
        Assert.Equal(X.CellValues.InlineString, content.DataType!.Value);
        Assert.Equal(" switchport access vlan 10", content.InnerText);
        // Its own sentence in the contents sheet instead of the documentation's sentence.
        var contents = string.Join("\n", SheetCells(xlsx, ExcelLayout.ContentsSheet).Select(x => x.InnerText));
        Assert.Contains("Changes between the runs of ", contents, StringComparison.Ordinal);
        Assert.DoesNotContain("All tables of the documentation", contents, StringComparison.Ordinal);
        Assert.DoesNotContain(xlsx.WorkbookPart!.WorksheetParts.SelectMany(p => p.Worksheet!.Descendants<X.Cell>()), x => x.CellFormula is not null);
    }

    [Fact]
    public void ComparisonExcel_leaves_out_an_omitted_area_and_names_it_in_the_basis()
    {
        // Counter-check without omitting: firewall rows and configurations are there.
        var plain = ComparisonExcel.Build(RunComparer.Compare(OldRun(), ChangedRun(), Ct));
        Assert.Contains("Firewall rules", Column(SheetNamed(plain, "Changes"), "Area"));
        Assert.Contains(plain.Sheets, s => s.Name == "Configurations");
        Assert.Contains(Column(SheetNamed(plain, "Changes"), "Entry"), x => x == "new-rdp");

        var c = RunComparer.Compare(OldRun(), ChangedRun(), Ct);
        c.Omit(CompareArea.Config);
        c.Omit(CompareArea.Firewall);
        var book = ComparisonExcel.Build(c);

        Assert.Equal(["Basis", "Changes"], book.Sheets.Select(s => s.Name));
        var changes = SheetNamed(book, "Changes");
        Assert.DoesNotContain("Firewall rules", Column(changes, "Area"));
        Assert.DoesNotContain("Device configurations", Column(changes, "Area"));
        foreach (var rule in new[] { "new-rdp", "old-vpn", "dmz-web" })
            Assert.DoesNotContain(changes.Rows, r => r.Any(v => v.Contains(rule, StringComparison.Ordinal)));
        Assert.DoesNotContain(book.Sheets.SelectMany(s => s.Rows), r => r.Any(v => v.Contains("switchport", StringComparison.Ordinal)));
        // The other areas remain.
        Assert.Contains("Active Directory", Column(changes, "Area"));
        Assert.Contains("Devices and versions", Column(changes, "Area"));

        var basis = SheetNamed(book, "Basis");
        var omitted = Assert.Single(basis.Rows, r => r[0] == "Hidden by document edits");
        Assert.Equal("Firewall rules, Device configurations", omitted[1]);
        Assert.Contains(basis.Rows, r => r[0] == "Changes" && r[1] == c.ChangeCount.ToString(System.Globalization.CultureInfo.InvariantCulture));

        var errors = ValidateXlsx(RenderBook(book));
        Assert.True(errors.Count == 0, string.Join(Environment.NewLine, errors));
    }

    [Fact]
    public void ComparisonExcel_without_changes_has_only_the_basis_sheet()
    {
        var same = RunComparer.Compare(OldRun(), OldRun() with { Side = OldRun().Side with { Started = NewStart } }, Ct);
        Assert.Equal(0, same.ChangeCount);
        var book = ComparisonExcel.Build(same);
        Assert.Equal(["Basis"], book.Sheets.Select(s => s.Name));
        Assert.Contains(SheetNamed(book, "Basis").Rows, r => r[0] == "Changes" && r[1] == "0");

        var path = RenderBook(book);
        var errors = ValidateXlsx(path);
        Assert.True(errors.Count == 0, string.Join(Environment.NewLine, errors));
        Assert.Equal([ExcelLayout.ContentsSheet, "Basis"], SheetNames(path));

        // Counter-check: with changes both further sheets are also in the file.
        Assert.Equal([ExcelLayout.ContentsSheet, "Basis", "Changes", "Configurations"],
            SheetNames(RenderBook(ComparisonExcel.Build(RunComparer.Compare(OldRun(), ChangedRun(), Ct)))));
    }

    // ---------- CompareWriter ----------

    [Fact]
    public void Writer_writes_excel_only_on_request_or_when_it_exists_and_keeps_it_redacted()
    {
        var oldDir = WriteRun("2026-03-02_090000", OldStart, OldRun());
        var newDir = WriteRun("2026-03-09_090000", NewStart, ChangedRun());

        // Without a request no file.
        var files = CompareWriter.Write(oldDir, newDir, Ct);
        Assert.Null(files.Excel);
        Assert.Empty(Directory.GetFiles(newDir, "Changes_*.xlsx"));

        // With a request next to Word and HTML, same name.
        files = CompareWriter.Write(oldDir, newDir, Ct, excel: true);
        var excel = Assert.Single(Directory.GetFiles(newDir, "Changes_*.xlsx"));
        Assert.Equal(excel, files.Excel);
        Assert.Equal(Path.ChangeExtension(files.Word, ".xlsx"), files.Excel);
        Assert.Null(files.MainNote);
        var errors = ValidateXlsx(excel);
        Assert.True(errors.Count == 0, string.Join(Environment.NewLine, errors));
        Assert.Contains("ZZZQA-APP01", XlsxText(excel), StringComparison.Ordinal);

        // Second comparison without a request: the existing one is rewritten, with the edits saved in the meantime.
        ReportWriter.WriteAll(newDir, "ZZZQA Customer", NewStart, redaction: new RedactionInput(HideApp01()));
        File.SetLastWriteTimeUtc(excel, new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc));
        files = CompareWriter.Write(oldDir, newDir, Ct);
        Assert.Equal(excel, files.Excel);
        Assert.True(File.GetLastWriteTimeUtc(excel).Year > 2020);
        var text = XlsxText(excel);
        Assert.DoesNotContain("APP01", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("ZZZQA-SN-0002", text, StringComparison.Ordinal);
        // Positive control: other devices and areas remain.
        Assert.Contains("zzzqa-new", text, StringComparison.Ordinal);
        Assert.Contains("zzzqa-admin2 in Domain Admins", text, StringComparison.Ordinal);
        Assert.Single(Directory.GetFiles(newDir, "Changes_*.xlsx"));
    }

    [Fact]
    public void Writer_leaves_a_hidden_device_out_of_the_excel_file()
    {
        var oldDir = WriteRun("2026-03-02_090000", OldStart, OldRun());
        var newDir = WriteRun("2026-03-09_090000", NewStart, ChangedRun());
        // DC01 exists in both runs, APP01 only in the older one.
        var redaction = new CustomerRedaction
        {
            Customer = "ZZZQA Customer",
            HiddenDevices =
            [
                new HiddenDevice { Label = "ZZZQA-DC01", Serials = ["ZZZQA-SN-0001"] },
                new HiddenDevice { Label = "ZZZQA-APP01", Serials = ["ZZZQA-SN-0002"] },
            ],
        };
        ReportWriter.WriteAll(newDir, "ZZZQA Customer", NewStart, redaction: new RedactionInput(redaction));
        var files = CompareWriter.Write(oldDir, newDir, Ct, excel: true);

        var text = XlsxText(files.Excel!);
        Assert.DoesNotContain("APP01", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("ZZZQA-SN-0002", text, StringComparison.Ordinal);
        Assert.DoesNotContain("ZZZQA-SN-0001", text, StringComparison.Ordinal);
        // DC01 may still be named via Active Directory, but not under the devices.
        var changes = SheetNamed(ComparisonExcel.Build(files.Comparison), "Changes");
        Assert.DoesNotContain(changes.Rows, r => r[Col(changes, "Area")] == "Devices and versions"
                                                 && r.Any(v => v.Contains("DC01", StringComparison.OrdinalIgnoreCase)));
        using (var xlsx = SpreadsheetDocument.Open(files.Excel!, false))
        {
            var rows = SheetCells(xlsx, "Changes").GroupBy(x => new string(x.CellReference!.Value!.SkipWhile(char.IsLetter).ToArray()))
                .Select(g => g.Select(x => x.InnerText).ToList()).ToList();
            Assert.DoesNotContain(rows, r => r.Contains("Devices and versions") && r.Any(v => v.Contains("DC01", StringComparison.OrdinalIgnoreCase)));
            // Positive control in the file: the new device is under the devices, AD and firewall remain.
            Assert.Contains(rows, r => r.Contains("Devices and versions") && r.Contains("zzzqa-new"));
            Assert.Contains(rows, r => r.Contains("Active Directory"));
            Assert.Contains(rows, r => r.Contains("Firewall rules"));
        }
    }

    [Fact]
    public void A_locked_excel_file_is_only_a_note_and_word_is_still_written()
    {
        var oldDir = WriteRun("2026-03-02_090000", OldStart, OldRun());
        var newDir = WriteRun("2026-03-09_090000", NewStart, ChangedRun());
        var first = CompareWriter.Write(oldDir, newDir, Ct, excel: true);
        var excel = first.Excel!;
        var before = FileHash(excel);
        // Content changes (APP01 hidden): a rewrite would therefore be visible from the hash.
        ReportWriter.WriteAll(newDir, "ZZZQA Customer", NewStart, redaction: new RedactionInput(HideApp01()));
        File.SetLastWriteTimeUtc(first.Word, new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc));
        File.SetLastWriteTimeUtc(first.Html, new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc));

        CompareFiles files;
        using (new FileStream(excel, FileMode.Open, FileAccess.Read, FileShare.None))
        {
            files = CompareWriter.Write(oldDir, newDir, Ct, excel: true);
        }
        Assert.Contains("Excel file of the change report has not been rewritten", files.MainNote, StringComparison.Ordinal);
        Assert.Equal(excel, files.Excel);
        Assert.Equal(before, FileHash(excel));
        Assert.Contains("ZZZQA-APP01", XlsxText(excel), StringComparison.Ordinal);
        // Word and HTML rewritten anyway, without the hidden device.
        Assert.True(File.GetLastWriteTimeUtc(files.Word).Year > 2020);
        Assert.True(File.GetLastWriteTimeUtc(files.Html).Year > 2020);
        Assert.DoesNotContain("APP01", WordText(files.Word), StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("APP01", Html(files.Html), StringComparison.OrdinalIgnoreCase);
        Assert.Empty(Directory.GetFiles(newDir, "*.tmp"));

        // Counter-check: free, then rewritten, without a note and without the device.
        files = CompareWriter.Write(oldDir, newDir, Ct, excel: true);
        Assert.Null(files.MainNote);
        Assert.Equal(excel, files.Excel);
        Assert.DoesNotContain("APP01", XlsxText(excel), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void An_unwritable_new_excel_file_is_a_note_without_a_path()
    {
        var oldDir = WriteRun("2026-03-02_090000", OldStart, OldRun());
        var newDir = WriteRun("2026-03-09_090000", NewStart, ChangedRun());
        var word = CompareWriter.Write(oldDir, newDir, Ct).Word;
        // A folder with the name of the Excel file: the file does not exist and cannot be created.
        var excel = Path.ChangeExtension(word, ".xlsx");
        Directory.CreateDirectory(excel);
        File.SetLastWriteTimeUtc(word, new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc));

        var files = CompareWriter.Write(oldDir, newDir, Ct, excel: true);
        Assert.Null(files.Excel);
        Assert.Contains("Excel file of the change report could not be written", files.MainNote, StringComparison.Ordinal);
        Assert.True(File.GetLastWriteTimeUtc(files.Word).Year > 2020);
        Assert.Contains("zzzqa-admin2 in Domain Admins", Html(files.Html));

        // Counter-check: without the folder the file is created.
        Directory.Delete(excel);
        files = CompareWriter.Write(oldDir, newDir, Ct, excel: true);
        Assert.Equal(excel, files.Excel);
        Assert.True(File.Exists(excel));
        Assert.Null(files.MainNote);
    }

    [Fact]
    public void Excel_is_written_before_word_so_an_open_report_keeps_no_hidden_device_in_it()
    {
        var oldDir = WriteRun("2026-03-02_090000", OldStart, OldRun());
        var newDir = WriteRun("2026-03-09_090000", NewStart, ChangedRun());
        var first = CompareWriter.Write(oldDir, newDir, Ct, excel: true);
        Assert.Contains("ZZZQA-APP01", XlsxText(first.Excel!), StringComparison.Ordinal);
        ReportWriter.WriteAll(newDir, "ZZZQA Customer", NewStart, redaction: new RedactionInput(HideApp01()));

        // Word holds the change report open: writing fails, but the Excel file is already without the device.
        using (new FileStream(first.Word, FileMode.Open, FileAccess.Read, FileShare.None))
        {
            Assert.ThrowsAny<IOException>(() => CompareWriter.Write(oldDir, newDir, Ct));
        }
        var text = XlsxText(first.Excel!);
        Assert.DoesNotContain("APP01", text, StringComparison.OrdinalIgnoreCase);
        // Positive control: readable, with the other device.
        Assert.Contains("zzzqa-new", text, StringComparison.Ordinal);
    }

    [Fact]
    public void Formula_like_text_from_a_device_stays_text_in_the_excel_file()
    {
        var oldDir = WriteRun("2026-03-02_090000", OldStart, OldRun());
        var changed = Run("2026-03-09_090000", NewStart,
            [
                Win("192.0.2.10", "ZZZQA-DC01", "20348.2340", "ZZZQA-SN-0001"),
                Firewall(Rule(2, "dmz-web", "deny"), Rule(1, "lan-out"), Rule(5, "deny-all", "deny", hits: 999), Rule(4, "new-rdp"), Rule(6, Formula)),
                Ad(Domain(["Administrator", "zzzqa-admin2"], gpoVersion: 2)),
                Switch(Config.Replace("vlan 10", "vlan 20")),
            ],
            [T("192.0.2.1", "zzzqa-fw"), T("192.0.2.2", "zzzqa-sw1"), T("192.0.2.10", "zzzqa-dc01.zzzqa.example.invalid"), T("192.0.2.60", "zzzqa-new")]);
        var newDir = WriteRun("2026-03-09_090000", NewStart, changed);
        var files = CompareWriter.Write(oldDir, newDir, Ct, excel: true);
        Assert.Contains(files.Comparison.Changes, x => x.Item == Formula);

        using var xlsx = SpreadsheetDocument.Open(files.Excel!, false);
        Assert.Empty(new OpenXmlValidator().Validate(xlsx, Ct));
        var cells = xlsx.WorkbookPart!.WorksheetParts.SelectMany(p => p.Worksheet!.Descendants<X.Cell>()).ToList();
        Assert.DoesNotContain(cells, x => x.CellFormula is not null);
        var formats = xlsx.WorkbookPart.WorkbookStylesPart!.Stylesheet!.CellFormats!.Elements<X.CellFormat>().ToList();
        bool Quoted(X.Cell x) => formats[(int)(x.StyleIndex?.Value ?? 0)].QuotePrefix?.Value == true;
        var cell = Assert.Single(cells, x => x.InnerText == Formula);
        Assert.Equal(X.CellValues.InlineString, cell.DataType!.Value);
        Assert.True(Quoted(cell));
        // Counter-check: ordinary text without prefix.
        Assert.False(Quoted(Assert.Single(cells, x => x.InnerText == "new-rdp")));
    }

    [Fact]
    public void Comma_values_in_before_and_after_stay_text()
    {
        // Values like "2,10" are versions, not decimal numbers: as a number Excel would show 2,1.
        var old = Run("a", OldStart, [Win("192.0.2.10", "ZZZQA-DC01", "2,10", "ZZZQA-SN-0001")], [T("192.0.2.10")]);
        var @new = Run("b", NewStart, [Win("192.0.2.10", "ZZZQA-DC01", "2,11", "ZZZQA-SN-0001")], [T("192.0.2.10")]);
        var c = RunComparer.Compare(old, @new, Ct);
        Assert.Contains(c.Changes, x => x is { Before: "2,10", After: "2,11" });
        var path = RenderBook(ComparisonExcel.Build(c));
        using var xlsx = SpreadsheetDocument.Open(path, false);
        var cells = SheetCells(xlsx, "Changes");
        var changes = SheetNamed(ComparisonExcel.Build(c), "Changes");
        var before = ExcelRendererColumn(Col(changes, "Before"));
        var after = ExcelRendererColumn(Col(changes, "After"));
        var data = cells.Where(x => x.CellReference!.Value!.StartsWith(before, StringComparison.Ordinal) || x.CellReference!.Value!.StartsWith(after, StringComparison.Ordinal))
            .Where(x => x.CellReference!.Value! is not ("G1" or "H1")).ToList();
        Assert.NotEmpty(data);
        Assert.All(data, x => Assert.True(x.DataType?.Value == X.CellValues.InlineString,
            $"{x.CellReference}: written as a number ({x.CellValue?.Text})"));
    }

    [Fact]
    public void A_single_build_change_stays_text_while_the_config_line_is_a_number()
    {
        // Only numbers in before/after (build 17763 → 20348): stays text, otherwise the column type would depend on the chance
        // of the data.
        var old = Run("a", OldStart, [Win("192.0.2.10", "ZZZQA-DC01", "17763", "ZZZQA-SN-0001")], [T("192.0.2.10")]);
        var @new = Run("b", NewStart, [Win("192.0.2.10", "ZZZQA-DC01", "20348", "ZZZQA-SN-0001")], [T("192.0.2.10")]);
        var c = RunComparer.Compare(old, @new, Ct);
        Assert.Single(c.Changes, x => x is { Field: "Build", Before: "17763", After: "20348" });
        var book = ComparisonExcel.Build(c);
        var changes = SheetNamed(book, "Changes");
        Assert.All(changes.Kinds, k => Assert.Equal(ExcelColumnKind.Text, k));
        using (var xlsx = SpreadsheetDocument.Open(RenderBook(book), false))
        {
            var cells = SheetCells(xlsx, "Changes");
            var before = Assert.Single(cells, x => x.InnerText == "17763" || x.CellValue?.Text == "17763");
            Assert.Equal(X.CellValues.InlineString, before.DataType!.Value);
            Assert.Equal(X.CellValues.InlineString, Assert.Single(cells, x => x.InnerText == "20348" || x.CellValue?.Text == "20348").DataType!.Value);
        }

        // Counter-check: "Line" of the configurations is a number, the other columns there are text.
        var configs = SheetNamed(ComparisonExcel.Build(RunComparer.Compare(OldRun(), ChangedRun(), Ct)), "Configurations");
        for (var i = 0; i < configs.Header.Count; i++)
            Assert.Equal(configs.Header[i] == "Line" ? ExcelColumnKind.Number : ExcelColumnKind.Text, configs.Kinds[i]);
        Assert.All(book.Sheets.Concat([configs]).Where(s => s.Name != "Configurations").SelectMany(s => s.Kinds), k => Assert.Equal(ExcelColumnKind.Text, k));
    }

    private static string ExcelRendererColumn(int index) => ExcelRenderer.Column(index);
}
