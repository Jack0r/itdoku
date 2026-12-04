using ItDoku.Report;

namespace ItDoku.Tests;

/// <summary><c>--excel ja|nein</c> bei <c>report</c> und <c>run</c>: über die gebaute itdoku-cli.exe (wie die Pfadtests).</summary>
public sealed partial class CliRunPathTests
{
    // Ohne Umlaut: Die Konsole der CLI schreibt umgeleitet in der OEM-Codepage.
    private const string ExcelRejected = "--excel: erlaubt sind ja, nein";

    private static string[] Workbooks(string dir) => Directory.Exists(dir) ? Directory.GetFiles(dir, "*.xlsx", SearchOption.AllDirectories) : [];

    [Fact]
    public void Report_rejects_an_unknown_excel_value_before_writing()
    {
        var run = NewRun(Earlier);
        var (exit, _, err) = Run("report", "--run", run, "--excel", "vielleicht");
        Assert.Equal(1, exit);
        Assert.Contains(ExcelRejected, err, StringComparison.Ordinal);
        Assert.Empty(Documents(run));
        Assert.Empty(Workbooks(run));
    }

    [Fact]
    public void Report_writes_excel_only_with_excel_ja_and_keeps_it_afterwards()
    {
        var run = NewRun(Earlier);
        var excel = ReportWriter.ExcelFile(run, "ZZZ QA Kunde", Earlier);

        var (exit, stdout, err) = Run("report", "--run", run, "--excel", "nein");
        Assert.True(exit == 0, err);
        Assert.NotEmpty(Documents(run));
        Assert.Empty(Workbooks(run));
        Assert.DoesNotContain("Excel: ", stdout, StringComparison.Ordinal);

        (exit, stdout, err) = Run("report", "--run", run, "--excel", "ja");
        Assert.True(exit == 0, err);
        Assert.True(File.Exists(excel), excel);
        Assert.Contains("Excel: ", stdout, StringComparison.Ordinal);
        Assert.Contains(Path.GetFileName(excel), stdout, StringComparison.Ordinal);

        // Ohne --excel: die vorhandene wird mitgeschrieben und genannt.
        File.SetLastWriteTimeUtc(excel, new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc));
        (exit, stdout, err) = Run("report", "--run", run);
        Assert.True(exit == 0, err);
        Assert.Contains("Excel: ", stdout, StringComparison.Ordinal);
        Assert.True(File.GetLastWriteTimeUtc(excel).Year > 2020);
    }

    [Fact]
    public void Run_rejects_an_unknown_excel_value_before_anything_happens()
    {
        var output = Path.Combine(_dir, "ausgabe");
        var (exit, _, err) = Run("run", "--customer", "ZZZ QA Kunde", "--target", "localhost", "--output", output, "--excel", "vielleicht");
        Assert.Equal(1, exit);
        Assert.Contains(ExcelRejected, err, StringComparison.Ordinal);
        Assert.False(Directory.Exists(output) && Directory.EnumerateFileSystemEntries(output).Any(), "im Ausgabeordner ist etwas entstanden");

        // Positivkontrolle: „ja“ besteht die Prüfung; der Lauf scheitert erst am fehlenden Kunden.
        (exit, _, err) = Run("run", "--output", output, "--excel", "ja");
        Assert.Equal(1, exit);
        Assert.DoesNotContain("--excel", err, StringComparison.Ordinal);
        Assert.Contains("--customer", err, StringComparison.Ordinal);
    }
    [Fact]
    public void Compare_writes_excel_only_with_excel_ja_and_keeps_it_afterwards()
    {
        var old = NewRun(Earlier);
        var run = NewRun(Later);

        var (exit, stdout, err) = Run("compare", "--run", run, "--old", old);
        Assert.True(exit == 0, err);
        Assert.NotEmpty(Directory.GetFiles(run, "Aenderungen_*.docx"));
        Assert.Empty(Workbooks(run));
        Assert.DoesNotContain("Excel: ", stdout, StringComparison.Ordinal);

        (exit, stdout, err) = Run("compare", "--run", run, "--old", old, "--excel", "ja");
        Assert.True(exit == 0, err);
        var excel = Assert.Single(Directory.GetFiles(run, "Aenderungen_*.xlsx"));
        Assert.Contains("Excel: ", stdout, StringComparison.Ordinal);
        Assert.Contains(Path.GetFileName(excel), stdout, StringComparison.Ordinal);
        Assert.Empty(Directory.GetFiles(old, "*.xlsx"));

        // --excel nein: Die vorhandene wird trotzdem mitgeschrieben und genannt.
        File.SetLastWriteTimeUtc(excel, new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc));
        (exit, stdout, err) = Run("compare", "--run", run, "--old", old, "--excel", "nein");
        Assert.True(exit == 0, err);
        Assert.Contains("Excel: ", stdout, StringComparison.Ordinal);
        Assert.True(File.GetLastWriteTimeUtc(excel).Year > 2020);
    }

    [Fact]
    public void Compare_rejects_an_unknown_excel_value_before_writing()
    {
        var old = NewRun(Earlier);
        var run = NewRun(Later);
        var before = Directory.GetFiles(_dir, "*", SearchOption.AllDirectories).Order().ToList();

        var (exit, _, err) = Run("compare", "--run", run, "--old", old, "--excel", "vielleicht");
        Assert.Equal(1, exit);
        Assert.Contains(ExcelRejected, err, StringComparison.Ordinal);
        Assert.Empty(Directory.GetFiles(run, "Aenderungen_*"));
        Assert.Equal(before, Directory.GetFiles(_dir, "*", SearchOption.AllDirectories).Order());

        // Positivkontrolle: dasselbe mit „ja“ schreibt den Bericht.
        (exit, _, err) = Run("compare", "--run", run, "--old", old, "--excel", "ja");
        Assert.True(exit == 0, err);
        Assert.NotEmpty(Directory.GetFiles(run, "Aenderungen_*.xlsx"));
    }
}
