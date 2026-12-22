using System.Text.Json;
using System.Text.Json.Nodes;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Report;
using ItDoku.ViewModels;

namespace ItDoku.Tests;

/// <summary>"Findings" card in the "Edit document" step: decisions, own findings, thresholds and recalculation.</summary>
public sealed partial class WizardViewModelTests
{
    private static CollectorOutput RedactionSmb1(string target, string name, string serial)
    {
        var o = RedactionWin(target, name, serial);
        o.Data["smbServer"] = new JsonObject { ["EnableSMB1Protocol"] = true };
        return o;
    }

    private static RedactionFindingItem FindingOf(WizardViewModel vm, string name) =>
        Assert.Single(vm.RedactionFindings, f => f.Text.Contains(name, StringComparison.OrdinalIgnoreCase));

    [Fact]
    public async Task Findings_are_decided_saved_and_kept_for_later_runs()
    {
        var (vm, _, root) = CreateForRedaction();
        try
        {
            var run = RedactionRun(root, RedactionSmb1("192.0.2.10", "zzzqa-srv01", "ZZZQA-SN-1"), RedactionSmb1("192.0.2.11", "zzzqa-srv02", "ZZZQA-SN-2"));
            // Decision on a suggestion this run does not have: must survive saving.
            CustomerRedactions.Update(root, "ZZZ QA Customer", r =>
                r.Findings.Add(new FindingChoice { Key = "smb1|zzzqa-old|server", Decision = FindingDecision.Rejected }));
            vm.RunDirectory = run;
            await vm.OpenRedactionCommand.ExecuteAsync(null);
            Assert.Null(vm.Error);

            Assert.Equal(2, vm.RedactionFindings.Count);
            Assert.All(vm.RedactionFindings, f => Assert.True(f.IsNew));
            Assert.All(vm.RedactionFindings, f => Assert.Equal(FindingState.Open, f.State));
            Assert.Equal(FindingThresholds.Fields.Count, vm.RedactionThresholds.Count);
            Assert.All(vm.RedactionThresholds, t => Assert.Equal("", t.Value));

            var srv01 = FindingOf(vm, "zzzqa-srv01");
            var srv01Text = srv01.Text;
            var srv02Text = FindingOf(vm, "zzzqa-srv02").Text;
            srv01.State = FindingState.Accept;
            srv01.Recommendation = "ZZZ QA own recommendation";
            FindingOf(vm, "zzzqa-srv02").State = FindingState.Reject;
            vm.AddManualFindingCommand.Execute(null);
            vm.ManualFindings[0].Text = "ZZZ QA own finding";
            vm.AddManualFindingCommand.Execute(null); // without text: not saved
            vm.RedactionThresholds.Single(t => t.Label == "Snapshot age").Value = "14";
            await vm.SaveRedactionCommand.ExecuteAsync(null);

            Assert.StartsWith("Saved", vm.RedactionStatus, StringComparison.Ordinal);
            var html = MainHtml(run);
            Assert.Contains("Findings and recommendations", html, StringComparison.Ordinal);
            Assert.Contains(srv01Text, html, StringComparison.Ordinal);
            Assert.Contains("ZZZ QA own recommendation", html, StringComparison.Ordinal);
            Assert.Contains("ZZZ QA own finding", html, StringComparison.Ordinal);
            Assert.DoesNotContain(srv02Text, html, StringComparison.Ordinal);

            var saved = CustomerRedactions.Load(root, "ZZZ QA Customer")!;
            Assert.Equal(3, saved.Findings.Count);
            Assert.NotNull(saved.Finding("smb1|zzzqa-old|server"));
            var accepted = saved.Finding(srv01.Key)!;
            Assert.Equal(FindingDecision.Accepted, accepted.Decision);
            Assert.Equal("ZZZ QA own recommendation", accepted.Recommendation);
            Assert.Null(accepted.Priority); // unchanged: the rule's priority applies
            Assert.Equal("ZZZ QA own finding", Assert.Single(saved.ManualFindings).Text);
            Assert.Equal(14, saved.Thresholds.SnapshotDays);
            Assert.All(vm.RedactionFindings, f => Assert.False(f.IsNew));

            // Back to "open": the decision disappears, the one on the foreign suggestion stays.
            // After saving, the list is recalculated: fetch the entry anew; the decision is retained.
            srv01 = FindingOf(vm, "zzzqa-srv01");
            Assert.Equal(FindingState.Accept, srv01.State);
            Assert.Equal("ZZZ QA own recommendation", srv01.Recommendation);
            srv01.State = FindingState.Open;
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            saved = CustomerRedactions.Load(root, "ZZZ QA Customer")!;
            Assert.Null(saved.Finding(srv01.Key));
            Assert.NotNull(saved.Finding("smb1|zzzqa-old|server"));
            Assert.DoesNotContain(srv01Text, MainHtml(run), StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task Findings_of_a_hidden_chapter_are_marked_and_the_list_follows_a_save()
    {
        var (vm, _, root) = CreateForRedaction();
        try
        {
            var run = RedactionRun(root, RedactionSmb1("192.0.2.10", "zzzqa-srv01", "ZZZQA-SN-1"), RedactionSmb1("192.0.2.11", "zzzqa-srv02", "ZZZQA-SN-2"));
            vm.RunDirectory = run;
            await vm.OpenRedactionCommand.ExecuteAsync(null);
            Assert.All(vm.RedactionFindings, f => Assert.False(f.ChapterHidden));
            var windows = vm.RedactionChapters.Single(c => c.Id == DocumentBuilder.Chapters.Windows);
            windows.Hidden = true;
            Assert.All(vm.RedactionFindings, f => Assert.True(f.ChapterHidden));
            // Rebuilt entries carry the mark too.
            await vm.RecalculateFindingsCommand.ExecuteAsync(null);
            Assert.Equal(2, vm.RedactionFindings.Count);
            Assert.All(vm.RedactionFindings, f => Assert.True(f.ChapterHidden));
            windows.Hidden = false; // Counter-check
            Assert.All(vm.RedactionFindings, f => Assert.False(f.ChapterHidden));

            // Device hidden and saved, without recalculating: the list follows the saved state.
            FindingOf(vm, "zzzqa-srv02").State = FindingState.Reject;
            vm.RedactionDevices.Single(d => d.Label.Contains("zzzqa-srv01", StringComparison.OrdinalIgnoreCase)).Hidden = true;
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.StartsWith("Saved", vm.RedactionStatus, StringComparison.Ordinal);
            Assert.DoesNotContain(vm.RedactionFindings, f => f.Text.Contains("zzzqa-srv01", StringComparison.OrdinalIgnoreCase));
            Assert.Equal(FindingState.Reject, FindingOf(vm, "zzzqa-srv02").State);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task Findings_of_a_german_run_stay_german_after_recalculating_and_saving()
    {
        var (vm, _, root) = CreateForRedaction();
        try
        {
            var run = RedactionRun(root, RedactionSmb1("192.0.2.10", "zzzqa-srv01", "ZZZQA-SN-1"));
            var path = Path.Combine(run, "run.json");
            await File.WriteAllTextAsync(path, JsonSerializer.Serialize(RunInfo.Read(run)! with { Language = Language.German }, RunStore.Json), TestContext.Current.CancellationToken);
            vm.RunDirectory = run;
            await vm.OpenRedactionCommand.ExecuteAsync(null);
            var first = FindingOf(vm, "zzzqa-srv01");
            var (key, text) = (first.Key, first.Text);
            Assert.Contains("eingeschaltet", text, StringComparison.Ordinal);
            first.State = FindingState.Accept;

            await vm.RecalculateFindingsCommand.ExecuteAsync(null);
            Assert.StartsWith("Recalculated", vm.FindingsStatus, StringComparison.Ordinal); // the interface stays English
            Assert.Equal((key, text, FindingState.Accept), (FindingOf(vm, "zzzqa-srv01").Key, FindingOf(vm, "zzzqa-srv01").Text, FindingOf(vm, "zzzqa-srv01").State));

            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.Equal((key, text), (FindingOf(vm, "zzzqa-srv01").Key, FindingOf(vm, "zzzqa-srv01").Text));
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task A_threshold_error_is_reported_before_asking_about_an_edited_document()
    {
        var (vm, shell, root) = CreateForRedaction();
        try
        {
            var run = RedactionRun(root, RedactionSmb1("192.0.2.10", "zzzqa-srv01", "ZZZQA-SN-1"));
            vm.RunDirectory = run;
            await vm.OpenRedactionCommand.ExecuteAsync(null);
            // Word document "edited" (noticeably newer than the HTML version): saving would ask.
            var (word, _) = ReportWriter.MainFiles(run, "ZZZ QA Customer", RedactionDate);
            File.SetLastWriteTimeUtc(word, DateTime.UtcNow.AddHours(1));
            vm.RedactionThresholds.Single(t => t.Label == "Snapshot age").Value = "-5";
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.StartsWith("Not saved: Snapshot age", vm.RedactionStatus, StringComparison.Ordinal);
            Assert.Empty(shell.Confirmations);
            // Counter-check: valid, it asks because of the edited document.
            vm.RedactionThresholds.Single(t => t.Label == "Snapshot age").Value = "14";
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.Single(shell.Confirmations);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task Recalculating_uses_the_chosen_devices_and_keeps_decisions_shown()
    {
        var (vm, _, root) = CreateForRedaction();
        try
        {
            var run = RedactionRun(root, RedactionSmb1("192.0.2.10", "zzzqa-srv01", "ZZZQA-SN-1"), RedactionSmb1("192.0.2.11", "zzzqa-srv02", "ZZZQA-SN-2"));
            vm.RunDirectory = run;
            await vm.OpenRedactionCommand.ExecuteAsync(null);
            FindingOf(vm, "zzzqa-srv01").State = FindingState.Accept;
            FindingOf(vm, "zzzqa-srv02").State = FindingState.Reject;
            FindingOf(vm, "zzzqa-srv02").Priority = FindingPriority.Low;

            vm.RedactionDevices.Single(d => d.Label.Contains("zzzqa-srv01", StringComparison.OrdinalIgnoreCase)).Hidden = true;
            await vm.RecalculateFindingsCommand.ExecuteAsync(null);
            Assert.StartsWith("Recalculated", vm.FindingsStatus, StringComparison.Ordinal);
            Assert.DoesNotContain(vm.RedactionFindings, f => f.Text.Contains("zzzqa-srv01", StringComparison.OrdinalIgnoreCase));
            // A not yet saved decision stays when recalculating.
            Assert.Equal(FindingState.Reject, FindingOf(vm, "zzzqa-srv02").State);
            Assert.Equal(FindingPriority.Low, FindingOf(vm, "zzzqa-srv02").Priority);

            // Counter-check: shown again, the suggestion is back (open: not saved).
            vm.RedactionDevices.Single(d => d.Label.Contains("zzzqa-srv01", StringComparison.OrdinalIgnoreCase)).Hidden = false;
            await vm.RecalculateFindingsCommand.ExecuteAsync(null);
            Assert.Equal(FindingState.Open, FindingOf(vm, "zzzqa-srv01").State);

            // Invalid threshold: not calculated, not saved.
            var file = CustomerRedactions.PathIn(RunStore.CustomerDirectory(root, "ZZZ QA Customer"));
            Assert.False(File.Exists(file));
            vm.RedactionThresholds.Single(t => t.Label == "Free space").Value = "abc";
            await vm.RecalculateFindingsCommand.ExecuteAsync(null);
            Assert.StartsWith("Not recalculated: Free space", vm.FindingsStatus, StringComparison.Ordinal);
            vm.RedactionThresholds.Single(t => t.Label == "Free space").Value = "100";
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.StartsWith("Not saved: Free space", vm.RedactionStatus, StringComparison.Ordinal);
            Assert.False(File.Exists(file));
            // Positive control: a valid one is saved.
            vm.RedactionThresholds.Single(t => t.Label == "Free space").Value = "20";
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.StartsWith("Saved", vm.RedactionStatus, StringComparison.Ordinal);
            Assert.Equal(20, CustomerRedactions.Load(root, "ZZZ QA Customer")!.Thresholds.FreePercent);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }
}
