using DocumentFormat.OpenXml.Packaging;
using DocumentFormat.OpenXml.Spreadsheet;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Report;
using ItDoku.Report.Compare;

namespace ItDoku.Tests;

/// <summary>A run has one language from the first message to the document, whatever the program is set to later.</summary>
public sealed class LanguageSelectionTests : IDisposable
{
    private readonly string _root = Directory.CreateTempSubdirectory("itdoku-lang-").FullName;
    private static readonly DateTimeOffset Earlier = new(2026, 3, 2, 9, 0, 0, TimeSpan.Zero);

    public void Dispose() => Directory.Delete(_root, recursive: true);

    private string NewRun(string folder, DateTimeOffset started, Language? language)
    {
        var dir = Directory.CreateDirectory(Path.Combine(_root, "ZZZ QA", folder)).FullName;
        File.WriteAllText(Path.Combine(dir, "run.json"),
            System.Text.Json.JsonSerializer.Serialize(new RunInfo("ZZZ QA", started, Guid.NewGuid(), language), RunStore.Json));
        Directory.CreateDirectory(Path.Combine(dir, "raw"));
        File.WriteAllText(Path.Combine(dir, "raw", "x.json"), """{"Collector":"windows","Target":"10.0.0.1"}""");
        File.WriteAllText(Path.Combine(dir, "targets.json"), """[{"Address":"10.0.0.1"}]""");
        return dir;
    }

    [Theory]
    [InlineData(Language.German, Language.English, "IT-Dokumentation", "lang=\"de\"", "Abfrageprotokoll", "Inhalt")]
    [InlineData(Language.English, Language.German, "IT-Documentation", "lang=\"en\"", "Query log", "Content")]
    public void Document_is_in_the_language_of_the_run_not_of_the_program(Language ofRun, Language ofProgram, string name, string html, string heading, string sheet)
    {
        using var program = Texts.Use(ofProgram);
        var run = NewRun("a", Earlier, ofRun);
        var files = ReportWriter.WriteWithCustomerRedaction(run, "ZZZ QA", Earlier, writeDrawIo: false, excel: true);
        Assert.StartsWith(name, Path.GetFileName(files.Word), StringComparison.Ordinal);
        Assert.StartsWith(name, Path.GetFileName(files.Excel), StringComparison.Ordinal);
        Assert.Contains(html, File.ReadAllText(files.Html), StringComparison.Ordinal);
        // The contents too, not only the file names.
        using (var word = WordprocessingDocument.Open(files.Word, false))
            Assert.Contains(heading, word.MainDocumentPart!.Document!.Body!.InnerText, StringComparison.Ordinal);
        using (var excel = SpreadsheetDocument.Open(files.Excel!, false))
            Assert.Equal(sheet, excel.WorkbookPart!.Workbook!.Descendants<Sheet>().First().Name!.Value);
        Assert.Equal(files.Word, ReportWriter.MainFiles(run, "ZZZ QA", Earlier).Word);
        Assert.Equal(ofProgram, Texts.Current);
    }

    [Fact]
    public void Runs_in_different_languages_are_not_compared()
    {
        var german = NewRun("a", Earlier, Language.German);
        var english = NewRun("b", Earlier.AddDays(1), Language.English);
        var later = NewRun("c", Earlier.AddDays(2), Language.English);
        using var program = Texts.Use(Language.English);
        var ex = Assert.Throws<ArgumentException>(() => CompareWriter.Write(german, later, TestContext.Current.CancellationToken));
        Assert.Contains("different languages", ex.Message, StringComparison.Ordinal);
        Assert.Equal(["b"], CompareWriter.EarlierRuns(later).Select(r => Path.GetFileName(r.Directory)));
        Assert.True(File.Exists(CompareWriter.Write(english, later, TestContext.Current.CancellationToken).Word)); // positive control
    }
}
