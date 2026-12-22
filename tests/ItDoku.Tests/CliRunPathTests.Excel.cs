using ItDoku.Core;
using ItDoku.Report;

namespace ItDoku.Tests;

/// <summary><c>--excel yes|no</c> for <c>report</c> and <c>run</c>: via the built itdoku-cli.exe (like the path
/// tests).</summary>
public sealed partial class CliRunPathTests
{
    // Without umlaut: the console of the CLI writes in the OEM code page when redirected.
    private const string ExcelRejected = "--excel: allowed values are yes, no";

    private static string[] Workbooks(string dir) => Directory.Exists(dir) ? Directory.GetFiles(dir, "*.xlsx", SearchOption.AllDirectories) : [];

    [Fact]
    public void Report_rejects_an_unknown_excel_value_before_writing()
    {
        var run = NewRun(Earlier);
        var (exit, _, err) = Run("report", "--run", run, "--excel", "maybe");
        Assert.Equal(1, exit);
        Assert.Contains(ExcelRejected, err, StringComparison.Ordinal);
        Assert.Empty(Documents(run));
        Assert.Empty(Workbooks(run));
    }

    [Fact]
    public void Report_writes_excel_only_with_excel_yes_and_keeps_it_afterwards()
    {
        var run = NewRun(Earlier);
        using var language = Texts.Use(Language.English); // the program runs in its default language
        var excel = ReportWriter.ExcelFile(run, "ZZZ QA Customer", Earlier);

        var (exit, stdout, err) = Run("report", "--run", run, "--excel", "no");
        Assert.True(exit == 0, err);
        Assert.NotEmpty(Documents(run));
        Assert.Empty(Workbooks(run));
        Assert.DoesNotContain("Excel: ", stdout, StringComparison.Ordinal);

        (exit, stdout, err) = Run("report", "--run", run, "--excel", "yes");
        Assert.True(exit == 0, err);
        Assert.True(File.Exists(excel), excel);
        Assert.Contains("Excel: ", stdout, StringComparison.Ordinal);
        Assert.Contains(Path.GetFileName(excel), stdout, StringComparison.Ordinal);

        // Without --excel: the existing one is written as well and named.
        File.SetLastWriteTimeUtc(excel, new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc));
        (exit, stdout, err) = Run("report", "--run", run);
        Assert.True(exit == 0, err);
        Assert.Contains("Excel: ", stdout, StringComparison.Ordinal);
        Assert.True(File.GetLastWriteTimeUtc(excel).Year > 2020);
    }

    [Fact]
    public void Run_rejects_an_unknown_excel_value_before_anything_happens()
    {
        var output = Path.Combine(_dir, "output");
        var (exit, _, err) = Run("run", "--customer", "ZZZ QA Customer", "--target", "localhost", "--output", output, "--excel", "maybe");
        Assert.Equal(1, exit);
        Assert.Contains(ExcelRejected, err, StringComparison.Ordinal);
        Assert.False(Directory.Exists(output) && Directory.EnumerateFileSystemEntries(output).Any(), "something was created in the output folder");

        // Positive control: "yes" passes the check; the run only fails on the missing customer.
        (exit, _, err) = Run("run", "--output", output, "--excel", "yes");
        Assert.Equal(1, exit);
        Assert.DoesNotContain("--excel", err, StringComparison.Ordinal);
        Assert.Contains("--customer", err, StringComparison.Ordinal);
    }
    [Fact]
    public void Compare_writes_excel_only_with_excel_yes_and_keeps_it_afterwards()
    {
        var old = NewRun(Earlier);
        var run = NewRun(Later);

        var (exit, stdout, err) = Run("compare", "--run", run, "--old", old);
        Assert.True(exit == 0, err);
        Assert.NotEmpty(Directory.GetFiles(run, "Changes_*.docx"));
        Assert.Empty(Workbooks(run));
        Assert.DoesNotContain("Excel: ", stdout, StringComparison.Ordinal);

        (exit, stdout, err) = Run("compare", "--run", run, "--old", old, "--excel", "yes");
        Assert.True(exit == 0, err);
        var excel = Assert.Single(Directory.GetFiles(run, "Changes_*.xlsx"));
        Assert.Contains("Excel: ", stdout, StringComparison.Ordinal);
        Assert.Contains(Path.GetFileName(excel), stdout, StringComparison.Ordinal);
        Assert.Empty(Directory.GetFiles(old, "*.xlsx"));

        // --excel no: the existing one is written anyway and named.
        File.SetLastWriteTimeUtc(excel, new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc));
        (exit, stdout, err) = Run("compare", "--run", run, "--old", old, "--excel", "no");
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

        var (exit, _, err) = Run("compare", "--run", run, "--old", old, "--excel", "maybe");
        Assert.Equal(1, exit);
        Assert.Contains(ExcelRejected, err, StringComparison.Ordinal);
        Assert.Empty(Directory.GetFiles(run, "Changes_*"));
        Assert.Equal(before, Directory.GetFiles(_dir, "*", SearchOption.AllDirectories).Order());

        // Positive control: the same with "yes" writes the report.
        (exit, _, err) = Run("compare", "--run", run, "--old", old, "--excel", "yes");
        Assert.True(exit == 0, err);
        Assert.NotEmpty(Directory.GetFiles(run, "Changes_*.xlsx"));
    }

    [Theory]
    [InlineData("de", "--run <Laufordner> fehlt")] // German output with --lang de
    [InlineData("en", "--run <run folder> is missing")]
    [InlineData("fr", "--lang: allowed values are en, de")]
    public void Messages_are_in_the_chosen_language(string language, string expected)
    {
        var (exit, _, err) = Run("report", "--lang", language);
        Assert.NotEqual(0, exit);
        Assert.Contains(expected, err, StringComparison.Ordinal);
    }
}
