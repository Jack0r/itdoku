using System.Security.Cryptography;
using ItDoku.Core.Model;
using ItDoku.Report;

namespace ItDoku.Tests;

/// <summary>Excel file via the ReportWriter: only on request, then always written along, editing takes effect, locks do not
/// interfere.</summary>
public sealed partial class ExcelExportTests
{
    private const string Customer = "ZZZ QA Excel";
    private static readonly DateTimeOffset RunDate = new(2026, 11, 9, 9, 0, 0, TimeSpan.FromHours(1));
    private const string OnlyInWindowsChapter = "ZZZ QA Werkzeug";

    private string NewRun()
    {
        using var store = RunStore.Create(_dir, Customer, RunDate);
        store.WriteJson("run.json", new RunInfo(Customer, RunDate));
        store.WriteJson("targets.json", new[] { new Target { Address = "192.0.2.10" }, new Target { Address = "192.0.2.11" } });
        store.WriteRaw(Windows("192.0.2.10", "SRV-QA-01", "ZZZ QA Erstes"));
        store.WriteRaw(Windows("192.0.2.11", "SRV-QA-02", OnlyInWindowsChapter));
        return store.Directory;
    }

    private static string ExcelOf(string run) => ReportWriter.ExcelFile(run, Customer, RunDate);

    private static byte[] Hash(string path) => SHA256.HashData(File.ReadAllBytes(path));

    [Fact]
    public void Excel_is_written_only_on_request_and_then_on_every_rewrite()
    {
        var run = NewRun();
        var files = ReportWriter.WriteWithCustomerRedaction(run, Customer, RunDate);
        Assert.Null(files.Excel);
        Assert.Empty(Directory.GetFiles(run, "*.xlsx"));
        Assert.True(File.Exists(files.Word));

        files = ReportWriter.WriteWithCustomerRedaction(run, Customer, RunDate, excel: true);
        Assert.Null(files.RedactionNote);
        Assert.Equal(ExcelOf(run), files.Excel);
        Assert.Equal(Path.ChangeExtension(files.Word, ".xlsx"), files.Excel);
        Assert.True(File.Exists(files.Excel));
        Assert.Contains(OnlyInWindowsChapter, AllParts(files.Excel), StringComparison.Ordinal);

        // If it exists, it is written along without being requested (also via WriteAll, e.g. during run comparison).
        File.SetLastWriteTimeUtc(files.Excel, new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc));
        var again = ReportWriter.WriteWithCustomerRedaction(run, Customer, RunDate);
        Assert.Equal(files.Excel, again.Excel);
        Assert.True(File.GetLastWriteTimeUtc(files.Excel).Year > 2020);
        File.SetLastWriteTimeUtc(files.Excel, new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc));
        Assert.Equal(files.Excel, ReportWriter.WriteAll(run, Customer, RunDate, writeDrawIo: false).Excel);
        Assert.True(File.GetLastWriteTimeUtc(files.Excel).Year > 2020);
        Assert.Single(Directory.GetFiles(run, "*.xlsx"));
        Assert.Empty(Directory.GetFiles(run, "*.tmp"));
    }

    [Fact]
    public void A_chapter_hidden_later_disappears_from_an_existing_excel_file()
    {
        var run = NewRun();
        var excel = ReportWriter.WriteWithCustomerRedaction(run, Customer, RunDate, excel: true).Excel!;
        // Counter-check: without hiding, the value is in it.
        Assert.Contains(OnlyInWindowsChapter, AllParts(excel), StringComparison.Ordinal);

        CustomerRedactions.Update(_dir, Customer, r => r.Chapters.Add(new ChapterRedaction { Id = DocumentBuilder.Chapters.Windows, Hidden = true }));
        var files = ReportWriter.WriteWithCustomerRedaction(run, Customer, RunDate);
        Assert.Null(files.RedactionNote);
        Assert.Equal(excel, files.Excel);
        Assert.DoesNotContain(OnlyInWindowsChapter, File.ReadAllText(files.Html), StringComparison.Ordinal);
        Assert.DoesNotContain(OnlyInWindowsChapter, AllParts(excel), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void A_device_hidden_later_disappears_from_an_existing_excel_file()
    {
        var run = NewRun();
        var excel = ReportWriter.WriteWithCustomerRedaction(run, Customer, RunDate, excel: true).Excel!;
        Assert.Contains("SRV-QA-02", AllParts(excel), StringComparison.OrdinalIgnoreCase);

        CustomerRedactions.Update(_dir, Customer, r => r.HiddenDevices.Add(new HiddenDevice { Label = "ZZZ QA", Addresses = ["192.0.2.11"] }));
        ReportWriter.WriteWithCustomerRedaction(run, Customer, RunDate);
        var text = AllParts(excel);
        Assert.DoesNotContain("SRV-QA-02", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("192.0.2.11", text, StringComparison.Ordinal);
        Assert.DoesNotContain(OnlyInWindowsChapter, text, StringComparison.Ordinal);
        // Positive control: the other device stays.
        Assert.Contains("SRV-QA-01", text, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void A_locked_excel_file_does_not_stop_the_document()
    {
        var run = NewRun();
        var excel = ReportWriter.WriteWithCustomerRedaction(run, Customer, RunDate, excel: true).Excel!;
        var word = ReportWriter.MainFiles(run, Customer, RunDate).Word;
        File.SetLastWriteTimeUtc(word, new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc));
        var before = Hash(excel);

        ReportFiles files;
        using (new FileStream(excel, FileMode.Open, FileAccess.Read, FileShare.None))
        {
            files = ReportWriter.WriteWithCustomerRedaction(run, Customer, RunDate, excel: true);
        }
        // The old file is still there (for opening), the note says that it is not new.
        Assert.Equal(excel, files.Excel);
        Assert.NotNull(files.RedactionNote);
        Assert.Contains("kann Ausgeblendetes weiter zeigen", files.RedactionNote, StringComparison.Ordinal);
        Assert.True(File.GetLastWriteTimeUtc(word).Year > 2020, "Word nicht neu geschrieben");
        Assert.Equal(before, Hash(excel));
        Assert.Empty(Directory.GetFiles(run, "*.tmp"));

        // Counter-check: free again, it is written, without a note.
        var free = ReportWriter.WriteWithCustomerRedaction(run, Customer, RunDate);
        Assert.Equal(excel, free.Excel);
        Assert.Null(free.RedactionNote);
    }

    [Fact]
    public void WriteExcel_uses_the_redaction_copy_of_the_run_and_leaves_word_and_html_alone()
    {
        var run = NewRun();
        CustomerRedactions.Update(_dir, Customer, r => r.HiddenDevices.Add(new HiddenDevice { Label = "ZZZ QA", Addresses = ["192.0.2.11"] }));
        var files = ReportWriter.WriteWithCustomerRedaction(run, Customer, RunDate);
        Assert.Null(files.Excel);
        // Shown again in the customer file afterwards: the Excel file should match the existing document, not the customer
        // file.
        CustomerRedactions.Update(_dir, Customer, r => r.HiddenDevices.Clear());
        var old = new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        File.SetLastWriteTimeUtc(files.Word, old);
        File.SetLastWriteTimeUtc(files.Html, old);
        var (wordHash, htmlHash) = (Hash(files.Word), Hash(files.Html));

        var excel = ReportWriter.WriteExcel(run, Customer, RunDate);
        Assert.Equal(ExcelOf(run), excel);
        var text = AllParts(excel);
        Assert.DoesNotContain("SRV-QA-02", text, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("SRV-QA-01", text, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(old, File.GetLastWriteTimeUtc(files.Word));
        Assert.Equal(old, File.GetLastWriteTimeUtc(files.Html));
        Assert.Equal(wordHash, Hash(files.Word));
        Assert.Equal(htmlHash, Hash(files.Html));

        // Counter-check: regenerated with the current customer file, the device is back.
        ReportWriter.WriteWithCustomerRedaction(run, Customer, RunDate);
        Assert.Contains("SRV-QA-02", AllParts(excel), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void WriteExcel_with_an_unreadable_redaction_copy_writes_nothing()
    {
        var run = NewRun();
        CustomerRedactions.Update(_dir, Customer, r => r.HiddenDevices.Add(new HiddenDevice { Label = "ZZZ QA", Addresses = ["192.0.2.11"] }));
        ReportWriter.WriteWithCustomerRedaction(run, Customer, RunDate);
        var copy = CustomerRedactions.PathIn(run);
        Assert.True(File.Exists(copy));
        File.WriteAllText(copy, "{ kaputt");

        Assert.Throws<IOException>(() => ReportWriter.WriteExcel(run, Customer, RunDate));
        Assert.False(File.Exists(ExcelOf(run)));
        Assert.Empty(Directory.GetFiles(run, "*.tmp"));
    }

    [Theory]
    [InlineData("fffe")]
    [InlineData("emoji-cut")] // a valid surrogate pair that would be cut apart when truncating to 31 characters
    [InlineData("plain")]
    public void A_device_name_xml_cannot_hold_does_not_stop_the_documents(string key)
    {
        // Device name from the raw data with a character XML does not allow ("plain": counter-check without).
        var name = key == "plain" ? "SRV-QA-ODD" : OddTitle(key).Replace(' ', '-');
        string run;
        using (var store = RunStore.Create(_dir, Customer, RunDate))
        {
            store.WriteJson("run.json", new RunInfo(Customer, RunDate));
            store.WriteJson("targets.json", new[] { new Target { Address = "192.0.2.12" } });
            store.WriteRaw(Windows("192.0.2.12", name, "ZZZ QA Werkzeug"));
            run = store.Directory;
        }
        // Without Excel: Word and HTML are created (precondition, otherwise Excel would not be the cause).
        var without = ReportWriter.WriteWithCustomerRedaction(run, Customer, RunDate);
        Assert.True(File.Exists(without.Word));

        var ex = Record.Exception(() => ReportWriter.WriteWithCustomerRedaction(run, Customer, RunDate, excel: true));
        Assert.True(ex is null, ex?.GetType().Name + ": " + ex?.Message);
        Assert.True(File.Exists(ExcelOf(run)));
    }

    [Fact]
    public void WriteExcel_without_any_redaction_writes_everything()
    {
        // Counter-check for …unreadable…: without a redaction copy the file is created with all devices.
        var run = NewRun();
        ReportWriter.WriteAll(run, Customer, RunDate);
        var excel = ReportWriter.WriteExcel(run, Customer, RunDate);
        var text = AllParts(excel);
        Assert.Contains("SRV-QA-01", text, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("SRV-QA-02", text, StringComparison.OrdinalIgnoreCase);
    }
}
