using ItDoku.Core.Model;
using ItDoku.Report;
using ItDoku.ViewModels;

namespace ItDoku.Tests;

/// <summary>Result: create and open the Excel file afterwards; locks while writing.</summary>
public sealed partial class WizardViewModelTests
{
    private static ReportFiles MainReport(string run)
    {
        var (word, html) = ReportWriter.MainFiles(run, "ZZZ QA Kunde", RedactionDate);
        return new ReportFiles(word, html);
    }

    [Fact]
    public async Task CreateExcel_writes_the_file_sets_the_report_and_opens_it()
    {
        var (vm, shell, root) = CreateForRedaction();
        try
        {
            var run = RedactionRun(root, RedactionWin("192.0.2.10", "zzzqa-srv01", "ZZZQA-SN-1"));
            vm.RunDirectory = run;
            vm.Step = WizardStep.Result;
            // Without a document nothing to create.
            Assert.False(vm.CreateExcelCommand.CanExecute(null));
            Assert.False(vm.OpenExcelCommand.CanExecute(null));

            vm.Report = MainReport(run);
            Assert.True(vm.CreateExcelCommand.CanExecute(null));
            Assert.False(vm.OpenExcelCommand.CanExecute(null));
            await vm.CreateExcelCommand.ExecuteAsync(null);

            var expected = ReportWriter.ExcelFile(run, "ZZZ QA Kunde", RedactionDate);
            Assert.Equal(expected, vm.Report!.Excel);
            Assert.True(File.Exists(expected));
            Assert.StartsWith("Excel-Datei erzeugt", vm.ExcelStatus, StringComparison.Ordinal);
            Assert.False(vm.ExcelBusy);
            Assert.True(vm.OpenExcelCommand.CanExecute(null));

            vm.OpenExcelCommand.Execute(null);
            Assert.Equal([expected], shell.Opened);

            // New run: status and result gone.
            vm.NewRunCommand.Execute(null);
            Assert.Equal("", vm.ExcelStatus);
            Assert.Null(vm.Report);
            Assert.False(vm.OpenExcelCommand.CanExecute(null));
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task CreateExcel_reports_an_unreadable_redaction_copy_without_a_file()
    {
        var (vm, shell, root) = CreateForRedaction();
        try
        {
            CustomerRedactions.Update(root, "ZZZ QA Kunde", r => r.Introduction = "ZZZ QA Einleitung");
            var run = RedactionRun(root, RedactionWin("192.0.2.10", "zzzqa-srv01", "ZZZQA-SN-1"));
            File.WriteAllText(CustomerRedactions.PathIn(run), "{ kaputt");
            vm.RunDirectory = run;
            vm.Report = MainReport(run);

            await vm.CreateExcelCommand.ExecuteAsync(null);
            Assert.StartsWith("Excel-Datei nicht erzeugt: ", vm.ExcelStatus, StringComparison.Ordinal);
            Assert.Null(vm.Report!.Excel);
            Assert.False(File.Exists(ReportWriter.ExcelFile(run, "ZZZ QA Kunde", RedactionDate)));
            Assert.False(vm.ExcelBusy);
            Assert.True(vm.CreateExcelCommand.CanExecute(null));
            Assert.Empty(shell.Opened);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task CreateExcel_without_run_info_reports_it()
    {
        var (vm, _, root) = CreateForRedaction();
        try
        {
            var run = RedactionRun(root, RedactionWin("192.0.2.10", "zzzqa-srv01", "ZZZQA-SN-1"));
            File.Delete(Path.Combine(run, "run.json"));
            vm.RunDirectory = run;
            vm.Report = MainReport(run);
            await vm.CreateExcelCommand.ExecuteAsync(null);
            Assert.StartsWith("Excel-Datei nicht erzeugt: ", vm.ExcelStatus, StringComparison.Ordinal);
            Assert.Contains("run.json", vm.ExcelStatus, StringComparison.Ordinal);
            Assert.Null(vm.Report!.Excel);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public void While_excel_is_written_compare_new_run_redaction_and_excel_are_locked()
    {
        var (vm, _, _) = Create();
        const string run = @"X:\Ausgabe\ZZZ QA\lauf";
        vm.RunDirectory = run;
        vm.Report = new ReportFiles(run + @"\a.docx", run + @"\a.html");
        vm.SelectedEarlierRun = new ItDoku.Report.Compare.EarlierRun(@"X:\Ausgabe\ZZZ QA\frueher", new DateTimeOffset(2026, 4, 1, 9, 0, 0, TimeSpan.FromHours(2)));
        // Positive control: without the lock everything works.
        Assert.True(vm.CompareCommand.CanExecute(null));
        Assert.True(vm.NewRunCommand.CanExecute(null));
        Assert.True(vm.OpenRedactionCommand.CanExecute(null));
        Assert.True(vm.CreateExcelCommand.CanExecute(null));

        var changed = new List<string>();
        vm.CompareCommand.CanExecuteChanged += (_, _) => changed.Add("Compare");
        vm.NewRunCommand.CanExecuteChanged += (_, _) => changed.Add("NewRun");
        vm.OpenRedactionCommand.CanExecuteChanged += (_, _) => changed.Add("OpenRedaction");
        vm.CreateExcelCommand.CanExecuteChanged += (_, _) => changed.Add("CreateExcel");
        vm.ExcelBusy = true;
        Assert.False(vm.CompareCommand.CanExecute(null));
        Assert.False(vm.NewRunCommand.CanExecute(null));
        Assert.False(vm.OpenRedactionCommand.CanExecute(null));
        Assert.False(vm.CreateExcelCommand.CanExecute(null));
        // The buttons learn of it (otherwise they would stay active in the UI).
        Assert.Equal(["Compare", "CreateExcel", "NewRun", "OpenRedaction"], changed.Distinct().Order());

        vm.ExcelBusy = false;
        Assert.True(vm.CompareCommand.CanExecute(null));
        Assert.True(vm.NewRunCommand.CanExecute(null));
        Assert.True(vm.CreateExcelCommand.CanExecute(null));

        // No Excel file during the comparison (both write into the run folder).
        changed.Clear();
        vm.IsComparing = true;
        Assert.False(vm.CreateExcelCommand.CanExecute(null));
        Assert.Contains("CreateExcel", changed);
        vm.IsComparing = false;
        Assert.True(vm.CreateExcelCommand.CanExecute(null));
    }

    [Fact]
    public void OpenExcel_opens_only_an_xlsx_inside_the_run_folder()
    {
        var (vm, _, shell) = Create();
        const string run = @"X:\Ausgabe\ZZZ QA\lauf";
        vm.RunDirectory = run;

        foreach (var foreign in new[] { @"X:\Ausgabe\ZZZ QA\lauf-anders\a.xlsx", @"X:\Ausgabe\ZZZ QA\a.xlsx", run + @"\a.exe", run + @"\a.xlsx.lnk", run + @"\..\lauf-anders\a.xlsx" })
        {
            vm.Report = new ReportFiles(run + @"\a.docx", run + @"\a.html", Excel: foreign);
            Assert.True(vm.OpenExcelCommand.CanExecute(null));
            vm.OpenExcelCommand.Execute(null);
        }
        Assert.Empty(shell.Opened);

        // Counter-check: the Excel file in the run folder.
        vm.Report = new ReportFiles(run + @"\a.docx", run + @"\a.html", Excel: run + @"\a.xlsx");
        vm.OpenExcelCommand.Execute(null);
        Assert.Equal([run + @"\a.xlsx"], shell.Opened);
    }
    [Fact]
    public async Task Compare_writes_the_changes_as_excel_only_when_ticked()
    {
        var root = Path.Combine(Path.GetTempPath(), "itdoku-vmcompare-" + Guid.NewGuid().ToString("N"));
        try
        {
            var start = new DateTimeOffset(2026, 4, 1, 9, 0, 0, TimeSpan.FromHours(2));
            var (vm, _, shell) = Create();
            Assert.False(vm.CompareExcel);

            // Checkbox off (default): no Excel file, button not executable.
            var old = CompareRun(root, "2026-04-01_090000", start, "100");
            var current = CompareRun(root, "2026-04-08_090000", start.AddDays(7), "101");
            vm.RunDirectory = current;
            vm.SelectedEarlierRun = new ItDoku.Report.Compare.EarlierRun(old, start);
            await vm.CompareCommand.ExecuteAsync(null);
            Assert.NotNull(vm.Changes);
            Assert.Null(vm.Changes!.Excel);
            Assert.Empty(Directory.GetFiles(current, "*.xlsx"));
            Assert.False(vm.OpenChangesExcelCommand.CanExecute(null));
            Assert.True(vm.OpenChangesWordCommand.CanExecute(null)); // Counter-check: the report itself is there

            // Checkbox on (fresh pair): file in the run folder, button executable and notified of it.
            var old2 = CompareRun(root, "2026-05-01_090000", start.AddDays(30), "100");
            var current2 = CompareRun(root, "2026-05-08_090000", start.AddDays(37), "101");
            vm.RunDirectory = current2;
            vm.SelectedEarlierRun = new ItDoku.Report.Compare.EarlierRun(old2, start.AddDays(30));
            vm.CompareExcel = true;
            var notified = 0;
            vm.OpenChangesExcelCommand.CanExecuteChanged += (_, _) => notified++;
            await vm.CompareCommand.ExecuteAsync(null);
            var excel = vm.Changes!.Excel;
            Assert.NotNull(excel);
            Assert.True(File.Exists(excel));
            Assert.Equal(Path.ChangeExtension(vm.Changes.Word, ".xlsx"), excel);
            Assert.StartsWith(current2 + Path.DirectorySeparatorChar, excel);
            Assert.True(vm.OpenChangesExcelCommand.CanExecute(null));
            Assert.True(notified > 0);
            vm.OpenChangesExcelCommand.Execute(null);
            Assert.Equal([excel], shell.Opened);

            // Off again: the existing one is still written along (as with the main document).
            vm.CompareExcel = false;
            await vm.CompareCommand.ExecuteAsync(null);
            Assert.Equal(excel, vm.Changes!.Excel);

            vm.NewRunCommand.Execute(null);
            Assert.Null(vm.Changes);
            Assert.False(vm.OpenChangesExcelCommand.CanExecute(null));
        }
        finally
        {
            if (Directory.Exists(root)) Directory.Delete(root, recursive: true);
        }
    }
}
