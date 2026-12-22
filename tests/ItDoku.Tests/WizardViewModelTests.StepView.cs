using System.ComponentModel;
using ItDoku.Core.Model;
using ItDoku.Report;
using ItDoku.ViewModels;

namespace ItDoku.Tests;

/// <summary>Step indicator (StepView) and text limits when saving the document edits.</summary>
public sealed partial class WizardViewModelTests
{
    private static readonly WizardStep[] AllSteps = Enum.GetValues<WizardStep>();

    [Fact]
    public void StepView_marks_earlier_steps_done_the_current_one_current_and_later_ones_todo()
    {
        foreach (var current in AllSteps)
            foreach (var step in AllSteps)
            {
                var expected = step == current ? "current" : step < current ? "done" : "todo";
                Assert.True(expected == new StepView(current, false).StateOf(step), $"normal, aktuell {current}, Schritt {step}");
            }
    }

    [Fact]
    public void StepView_of_a_redaction_from_the_run_list_shows_the_steps_before_as_todo()
    {
        var view = new StepView(WizardStep.Redaction, RedactionStandalone: true);
        foreach (var step in AllSteps.Where(s => s != WizardStep.Redaction))
            Assert.Equal("todo", view.StateOf(step));
        Assert.Equal("current", view.StateOf(WizardStep.Redaction));

        // Counter-check: from the result, Project through Result are done.
        var fromResult = new StepView(WizardStep.Redaction, RedactionStandalone: false);
        foreach (var step in AllSteps.Where(s => s != WizardStep.Redaction))
            Assert.Equal("done", fromResult.StateOf(step));

        // The flag only takes effect in the Edit document step: after closing (back in Project) normal again.
        foreach (var current in AllSteps.Where(s => s != WizardStep.Redaction))
            foreach (var step in AllSteps)
                Assert.Equal(new StepView(current, false).StateOf(step), new StepView(current, true).StateOf(step));
    }

    [Fact]
    public void StepView_notifies_on_step_and_standalone_changes()
    {
        var (vm, _, _) = Create();
        var changed = new List<string?>();
        ((INotifyPropertyChanged)vm).PropertyChanged += (_, e) => changed.Add(e.PropertyName);

        vm.Step = WizardStep.Preflight;
        Assert.Contains(nameof(WizardViewModel.StepView), changed);
        Assert.Equal(new StepView(WizardStep.Preflight, false), vm.StepView);

        changed.Clear();
        vm.RedactionStandalone = true;
        Assert.Contains(nameof(WizardViewModel.StepView), changed);
        Assert.True(vm.StepView.RedactionStandalone);

        // Counter-check: without a change no notification.
        changed.Clear();
        vm.RedactionStandalone = true;
        Assert.DoesNotContain(nameof(WizardViewModel.StepView), changed);
    }

    [Fact]
    public async Task RedactionStandalone_is_set_from_the_run_list_and_cleared_from_the_result()
    {
        var (_, _, root) = CreateForRedaction();
        try
        {
            var run = RedactionRun(root, RedactionWin("192.0.2.10", "zzzqa-srv01", "ZZZQA-SN-1"));
            var (vm, _, _) = CreateWith(new FileCustomerProfiles(), root);
            CustomerProfiles.Update(root, "ZZZ QA Kunde", _ => { });
            await vm.LoadProfileCommand.ExecuteAsync(null);
            var item = Assert.Single(vm.ProfileRuns);

            vm.Step = WizardStep.Project;
            await vm.RedactRunCommand.ExecuteAsync(item);
            Assert.Equal(WizardStep.Redaction, vm.Step);
            Assert.True(vm.RedactionStandalone);
            Assert.Equal("todo", vm.StepView.StateOf(WizardStep.Project));
            Assert.Equal("todo", vm.StepView.StateOf(WizardStep.Result));
            Assert.Equal("current", vm.StepView.StateOf(WizardStep.Redaction));

            vm.CloseRedactionCommand.Execute(null);
            Assert.Equal(WizardStep.Project, vm.Step);
            Assert.Equal("current", vm.StepView.StateOf(WizardStep.Project));

            // Opened afterwards from the result: steps before it done.
            vm.RunDirectory = run;
            vm.Step = WizardStep.Result;
            await vm.OpenRedactionCommand.ExecuteAsync(null);
            Assert.Null(vm.Error);
            Assert.Equal(WizardStep.Redaction, vm.Step);
            Assert.False(vm.RedactionStandalone);
            Assert.Equal("done", vm.StepView.StateOf(WizardStep.Project));
            Assert.Equal("done", vm.StepView.StateOf(WizardStep.Result));
            Assert.Equal("current", vm.StepView.StateOf(WizardStep.Redaction));
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task Too_long_texts_are_not_saved_and_do_not_ask_about_the_word_document()
    {
        var (vm, shell, root) = CreateForRedaction();
        try
        {
            var run = RedactionRun(root, RedactionWin("192.0.2.10", "zzzqa-srv01", "ZZZQA-SN-1"));
            // Mark Word as edited: otherwise the confirmation would not appear anyway, and "no confirmation" would prove
            // nothing.
            var word = ReportWriter.MainFiles(run, "ZZZ QA Kunde", RedactionDate).Word;
            File.SetLastWriteTimeUtc(word, File.GetLastWriteTimeUtc(word).AddMinutes(10));
            var edited = File.ReadAllBytes(word);
            vm.RunDirectory = run;
            await vm.OpenRedactionCommand.ExecuteAsync(null);

            vm.RedactionIntroduction = new string('z', RedactionLimits.MaxLongText + 1);
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.StartsWith("Nicht gespeichert: ", vm.RedactionStatus, StringComparison.Ordinal);
            Assert.Contains("Einleitung", vm.RedactionStatus, StringComparison.Ordinal);
            Assert.Empty(shell.Confirmations);
            Assert.Null(CustomerRedactions.Load(root, "ZZZ QA Kunde"));
            Assert.Equal(edited, File.ReadAllBytes(word));

            // Likewise a too long chapter assessment.
            vm.RedactionIntroduction = "ZZZ QA Einleitung";
            vm.RedactionChapters.Single(c => c.Id == DocumentBuilder.Chapters.Windows).Assessment = new string('z', RedactionLimits.MaxLongText + 1);
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.StartsWith("Nicht gespeichert: ", vm.RedactionStatus, StringComparison.Ordinal);
            Assert.Contains("Bewertung", vm.RedactionStatus, StringComparison.Ordinal);
            Assert.Empty(shell.Confirmations);
            Assert.Null(CustomerRedactions.Load(root, "ZZZ QA Kunde"));

            // Positive control: exactly at the limit, saved after the confirmation.
            vm.RedactionChapters.Single(c => c.Id == DocumentBuilder.Chapters.Windows).Assessment = "ZZZ QA Bewertung";
            vm.RedactionIntroduction = new string('z', RedactionLimits.MaxLongText);
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.Single(shell.Confirmations);
            Assert.StartsWith("Gespeichert", vm.RedactionStatus, StringComparison.Ordinal);
            Assert.Equal(RedactionLimits.MaxLongText, CustomerRedactions.Load(root, "ZZZ QA Kunde")!.Introduction!.Length);
            Assert.NotEqual(edited, File.ReadAllBytes(word));
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task Too_long_finding_recommendation_is_not_saved_and_does_not_ask()
    {
        var (vm, shell, root) = CreateForRedaction();
        try
        {
            var run = RedactionRun(root, RedactionSmb1("192.0.2.10", "zzzqa-srv01", "ZZZQA-SN-1"));
            var word = ReportWriter.MainFiles(run, "ZZZ QA Kunde", RedactionDate).Word;
            File.SetLastWriteTimeUtc(word, File.GetLastWriteTimeUtc(word).AddMinutes(10));
            vm.RunDirectory = run;
            await vm.OpenRedactionCommand.ExecuteAsync(null);
            Assert.Null(vm.Error);

            var finding = FindingOf(vm, "zzzqa-srv01");
            finding.State = FindingState.Accept;
            finding.Recommendation = new string('z', RedactionLimits.MaxFindingText + 1);
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.StartsWith("Nicht gespeichert: ", vm.RedactionStatus, StringComparison.Ordinal);
            Assert.Contains("Empfehlung", vm.RedactionStatus, StringComparison.Ordinal);
            Assert.Empty(shell.Confirmations);
            Assert.Null(CustomerRedactions.Load(root, "ZZZ QA Kunde"));

            // Positive control: exactly at the limit, saved after the confirmation.
            finding.Recommendation = new string('z', RedactionLimits.MaxFindingText);
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.Single(shell.Confirmations);
            Assert.StartsWith("Gespeichert", vm.RedactionStatus, StringComparison.Ordinal);
            Assert.Equal(RedactionLimits.MaxFindingText, Assert.Single(CustomerRedactions.Load(root, "ZZZ QA Kunde")!.Findings).Recommendation!.Length);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }
}
