using DocumentFormat.OpenXml.Packaging;
using DocumentFormat.OpenXml.Spreadsheet;
using ItDoku.Core.Model;
using ItDoku.Report;
using ItDoku.Report.Compare;

namespace ItDoku.Tests;

/// <summary>Excel file and data protection: written before Word, never overwritten unredacted, formula characters marked as
/// text.</summary>
public sealed partial class ExcelExportTests
{
    [Fact]
    public void An_open_word_document_does_not_keep_a_hidden_device_in_the_excel_file()
    {
        var run = NewRun();
        var files = ReportWriter.WriteWithCustomerRedaction(run, Customer, RunDate, excel: true);
        Assert.Contains("SRV-QA-02", AllParts(files.Excel!), StringComparison.OrdinalIgnoreCase);
        CustomerRedactions.Update(_dir, Customer, r => r.HiddenDevices.Add(new HiddenDevice { Label = "ZZZ QA", Addresses = ["192.0.2.11"] }));

        // Word opened: the rewrite fails, but the Excel file has already been written without the device.
        using (new FileStream(files.Word, FileMode.Open, FileAccess.Read, FileShare.None))
        {
            Assert.ThrowsAny<IOException>(() => ReportWriter.WriteWithCustomerRedaction(run, Customer, RunDate));
        }
        var text = AllParts(files.Excel!);
        Assert.DoesNotContain("SRV-QA-02", text, StringComparison.OrdinalIgnoreCase);
        // Positive control: the file is readable and shows the other device.
        Assert.Contains("SRV-QA-01", text, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void An_unreadable_redaction_copy_never_rewrites_the_excel_file_without_redaction()
    {
        var run = NewRun();
        CustomerRedactions.Update(_dir, Customer, r => r.HiddenDevices.Add(new HiddenDevice { Label = "ZZZ QA", Addresses = ["192.0.2.11"] }));
        var excel = ReportWriter.WriteWithCustomerRedaction(run, Customer, RunDate, excel: true).Excel!;
        Assert.DoesNotContain("SRV-QA-02", AllParts(excel), StringComparison.OrdinalIgnoreCase);
        var before = Hash(excel);

        File.WriteAllText(CustomerRedactions.PathIn(run), "{ broken");
        var files = ReportWriter.WriteAll(run, Customer, RunDate, writeDrawIo: false);
        Assert.Equal(before, Hash(excel));
        Assert.Contains("The Excel file has therefore not been rewritten", files.RedactionNote, StringComparison.Ordinal);
        Assert.DoesNotContain("SRV-QA-02", AllParts(excel), StringComparison.OrdinalIgnoreCase);

        // Counter-check: without an existing file no new one is created either (it would be unredacted).
        File.Delete(excel);
        files = ReportWriter.WriteAll(run, Customer, RunDate, writeDrawIo: false, excel: true);
        Assert.Null(files.Excel);
        Assert.False(File.Exists(excel));
        Assert.Contains("The Excel file has therefore not been written", files.RedactionNote, StringComparison.Ordinal);
    }

    [Fact]
    public void An_open_excel_file_does_not_claim_the_document_lacks_the_redaction()
    {
        var run = NewRun();
        CustomerRedactions.Update(_dir, Customer, r => r.HiddenDevices.Add(new HiddenDevice { Label = "ZZZ QA", Addresses = ["192.0.2.11"] }));
        var excel = ReportWriter.WriteWithCustomerRedaction(run, Customer, RunDate, excel: true).Excel!;
        // Customer file broken, the copy in the run folder still applies; the Excel file is also open.
        File.WriteAllText(CustomerRedactions.PathIn(RunStore.CustomerDirectory(_dir, Customer)), "{ broken");
        ReportFiles files;
        using (new FileStream(excel, FileMode.Open, FileAccess.Read, FileShare.None))
        {
            files = ReportWriter.WriteWithCustomerRedaction(run, Customer, RunDate);
        }
        Assert.Contains("with the last applied document edits", files.RedactionNote, StringComparison.Ordinal);
        Assert.DoesNotContain("without document edits", files.RedactionNote, StringComparison.Ordinal);
        Assert.Contains("The Excel file has not been rewritten", files.RedactionNote, StringComparison.Ordinal);
        Assert.DoesNotContain("SRV-QA-02", File.ReadAllText(files.Html), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void The_comparison_passes_on_a_note_about_the_excel_file()
    {
        var old = RunAt(RunDate.AddDays(-7));
        ReportWriter.WriteWithCustomerRedaction(old, Customer, RunDate.AddDays(-7));
        var run = NewRun();
        var excel = ReportWriter.WriteWithCustomerRedaction(run, Customer, RunDate, excel: true).Excel!;

        CompareFiles files;
        using (new FileStream(excel, FileMode.Open, FileAccess.Read, FileShare.None))
        {
            files = CompareWriter.Write(old, run, ct: TestContext.Current.CancellationToken);
        }
        Assert.Contains("Excel file", files.MainNote, StringComparison.Ordinal);
        // Counter-check: free, then without a note.
        Assert.Null(CompareWriter.Write(old, run, ct: TestContext.Current.CancellationToken).MainNote);
    }

    private string RunAt(DateTimeOffset date)
    {
        using var store = RunStore.Create(_dir, Customer, date);
        store.WriteJson("run.json", new RunInfo(Customer, date));
        store.WriteJson("targets.json", new[] { new Target { Address = "192.0.2.10" } });
        store.WriteRaw(Windows("192.0.2.10", "SRV-QA-01", "ZZZ QA First"));
        return store.Directory;
    }

    [Fact]
    public void Text_that_excel_would_read_as_a_formula_is_marked_as_text()
    {
        var doc = TwoServers();
        var stream = new MemoryStream();
        ExcelRenderer.Render(ExcelLayout.Build(doc), doc.Style.Colors, stream);
        stream.Position = 0;
        using var xlsx = SpreadsheetDocument.Open(stream, false);
        var formats = xlsx.WorkbookPart!.WorkbookStylesPart!.Stylesheet!.CellFormats!.Elements<CellFormat>().ToList();
        var cells = xlsx.WorkbookPart.WorksheetParts.SelectMany(p => p.Worksheet!.Descendants<Cell>()).ToList();
        bool Quoted(Cell c) => formats[(int)(c.StyleIndex?.Value ?? 0)].QuotePrefix?.Value == true;

        Assert.True(Quoted(Assert.Single(cells, c => c.InnerText.StartsWith("=cmd|", StringComparison.Ordinal))));
        // Counter-check: ordinary text without prefix.
        Assert.False(Quoted(Assert.Single(cells, c => c.InnerText == "ZZZ QA Tool")));
    }

    [Fact]
    public void Header_and_sheet_link_from_device_data_are_marked_as_text_too()
    {
        // Header row from device keys, sheet name from a device name.
        var sheet = new ExcelSheet("=Sheet", "ZZZ QA", "ZZZ QA", ["=Header", "Value"], [["a", "b"]], [ExcelColumnKind.Text, ExcelColumnKind.Text]);
        var stream = new MemoryStream();
        ExcelRenderer.Render(new ExcelWorkbook("ZZZ QA", "ZZZ QA Customer", RunDate, [sheet]), DocumentStyle.Default.Colors, stream);
        stream.Position = 0;
        using var xlsx = SpreadsheetDocument.Open(stream, false);
        Assert.Empty(new DocumentFormat.OpenXml.Validation.OpenXmlValidator().Validate(xlsx, TestContext.Current.CancellationToken));
        var formats = xlsx.WorkbookPart!.WorkbookStylesPart!.Stylesheet!.CellFormats!.Elements<CellFormat>().ToList();
        var cells = xlsx.WorkbookPart.WorksheetParts.SelectMany(p => p.Worksheet!.Descendants<Cell>()).ToList();
        CellFormat Format(Cell c) => formats[(int)(c.StyleIndex?.Value ?? 0)];

        var head = Format(Assert.Single(cells, c => c.InnerText == "=Header"));
        Assert.True(head.QuotePrefix?.Value);
        Assert.Equal(1u, head.FontId?.Value); // the header row's appearance is kept
        var link = Format(Assert.Single(cells, c => c.InnerText == "=Sheet"));
        Assert.True(link.QuotePrefix?.Value);
        Assert.Equal(2u, link.FontId?.Value);
        // Counter-check: the ordinary header cell without prefix.
        Assert.NotEqual(true, Format(Assert.Single(cells, c => c.InnerText == "Value")).QuotePrefix?.Value);
    }
}
