using System.Text.Json.Nodes;
using ItDoku.Core.Model;
using ItDoku.Report;
using ItDoku.ViewModels;

namespace ItDoku.Tests;

/// <summary>Karte „Befunde“ im Schritt „Redaktion“: Entscheidungen, eigene Befunde, Schwellen und Neuberechnen.</summary>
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
            // Entscheidung zu einem Vorschlag, den dieser Lauf nicht hat: muss das Speichern überstehen.
            CustomerRedactions.Update(root, "ZZZ QA Kunde", r =>
                r.Findings.Add(new FindingChoice { Key = "smb1|zzzqa-alt|server", Decision = FindingDecision.Rejected }));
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
            srv01.Recommendation = "ZZZ QA eigene Empfehlung";
            FindingOf(vm, "zzzqa-srv02").State = FindingState.Reject;
            vm.AddManualFindingCommand.Execute(null);
            vm.ManualFindings[0].Text = "ZZZ QA eigener Befund";
            vm.AddManualFindingCommand.Execute(null); // ohne Text: wird nicht gespeichert
            vm.RedactionThresholds.Single(t => t.Label == "Snapshot-Alter").Value = "14";
            await vm.SaveRedactionCommand.ExecuteAsync(null);

            Assert.StartsWith("Gespeichert", vm.RedactionStatus, StringComparison.Ordinal);
            var html = MainHtml(run);
            Assert.Contains("Befunde und Empfehlungen", html, StringComparison.Ordinal);
            Assert.Contains(srv01Text, html, StringComparison.Ordinal);
            Assert.Contains("ZZZ QA eigene Empfehlung", html, StringComparison.Ordinal);
            Assert.Contains("ZZZ QA eigener Befund", html, StringComparison.Ordinal);
            Assert.DoesNotContain(srv02Text, html, StringComparison.Ordinal);

            var saved = CustomerRedactions.Load(root, "ZZZ QA Kunde")!;
            Assert.Equal(3, saved.Findings.Count);
            Assert.NotNull(saved.Finding("smb1|zzzqa-alt|server"));
            var accepted = saved.Finding(srv01.Key)!;
            Assert.Equal(FindingDecision.Accepted, accepted.Decision);
            Assert.Equal("ZZZ QA eigene Empfehlung", accepted.Recommendation);
            Assert.Null(accepted.Priority); // unverändert: gilt die Priorität der Regel
            Assert.Equal("ZZZ QA eigener Befund", Assert.Single(saved.ManualFindings).Text);
            Assert.Equal(14, saved.Thresholds.SnapshotDays);
            Assert.All(vm.RedactionFindings, f => Assert.False(f.IsNew));

            // Zurück auf „offen“: Die Entscheidung verschwindet, die zum fremden Vorschlag bleibt.
            // Nach dem Speichern ist die Liste neu berechnet: den Eintrag neu holen; die Entscheidung ist erhalten.
            srv01 = FindingOf(vm, "zzzqa-srv01");
            Assert.Equal(FindingState.Accept, srv01.State);
            Assert.Equal("ZZZ QA eigene Empfehlung", srv01.Recommendation);
            srv01.State = FindingState.Open;
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            saved = CustomerRedactions.Load(root, "ZZZ QA Kunde")!;
            Assert.Null(saved.Finding(srv01.Key));
            Assert.NotNull(saved.Finding("smb1|zzzqa-alt|server"));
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
            // Neu aufgebaute Einträge tragen die Markierung ebenfalls.
            await vm.RecalculateFindingsCommand.ExecuteAsync(null);
            Assert.Equal(2, vm.RedactionFindings.Count);
            Assert.All(vm.RedactionFindings, f => Assert.True(f.ChapterHidden));
            windows.Hidden = false; // Gegenprobe
            Assert.All(vm.RedactionFindings, f => Assert.False(f.ChapterHidden));

            // Gerät ausgeblendet und gespeichert, ohne neu zu berechnen: Die Liste folgt dem gespeicherten Stand.
            FindingOf(vm, "zzzqa-srv02").State = FindingState.Reject;
            vm.RedactionDevices.Single(d => d.Label.Contains("zzzqa-srv01", StringComparison.OrdinalIgnoreCase)).Hidden = true;
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.StartsWith("Gespeichert", vm.RedactionStatus, StringComparison.Ordinal);
            Assert.DoesNotContain(vm.RedactionFindings, f => f.Text.Contains("zzzqa-srv01", StringComparison.OrdinalIgnoreCase));
            Assert.Equal(FindingState.Reject, FindingOf(vm, "zzzqa-srv02").State);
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
            // Word-Dokument „bearbeitet“ (deutlich jünger als die HTML-Fassung): Speichern würde nachfragen.
            var (word, _) = ReportWriter.MainFiles(run, "ZZZ QA Kunde", RedactionDate);
            File.SetLastWriteTimeUtc(word, DateTime.UtcNow.AddHours(1));
            vm.RedactionThresholds.Single(t => t.Label == "Snapshot-Alter").Value = "-5";
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.StartsWith("Nicht gespeichert: Snapshot-Alter", vm.RedactionStatus, StringComparison.Ordinal);
            Assert.Empty(shell.Confirmations);
            // Gegenprobe: gültig fragt es wegen des bearbeiteten Dokuments nach.
            vm.RedactionThresholds.Single(t => t.Label == "Snapshot-Alter").Value = "14";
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
            Assert.StartsWith("Neu berechnet", vm.FindingsStatus, StringComparison.Ordinal);
            Assert.DoesNotContain(vm.RedactionFindings, f => f.Text.Contains("zzzqa-srv01", StringComparison.OrdinalIgnoreCase));
            // Noch nicht gespeicherte Entscheidung bleibt beim Neuberechnen.
            Assert.Equal(FindingState.Reject, FindingOf(vm, "zzzqa-srv02").State);
            Assert.Equal(FindingPriority.Low, FindingOf(vm, "zzzqa-srv02").Priority);

            // Gegenprobe: wieder eingeblendet ist der Vorschlag zurück (offen: nicht gespeichert).
            vm.RedactionDevices.Single(d => d.Label.Contains("zzzqa-srv01", StringComparison.OrdinalIgnoreCase)).Hidden = false;
            await vm.RecalculateFindingsCommand.ExecuteAsync(null);
            Assert.Equal(FindingState.Open, FindingOf(vm, "zzzqa-srv01").State);

            // Ungültige Schwelle: nicht berechnet, nicht gespeichert.
            var file = CustomerRedactions.PathIn(RunStore.CustomerDirectory(root, "ZZZ QA Kunde"));
            Assert.False(File.Exists(file));
            vm.RedactionThresholds.Single(t => t.Label == "Freier Platz").Value = "abc";
            await vm.RecalculateFindingsCommand.ExecuteAsync(null);
            Assert.StartsWith("Nicht neu berechnet: Freier Platz", vm.FindingsStatus, StringComparison.Ordinal);
            vm.RedactionThresholds.Single(t => t.Label == "Freier Platz").Value = "100";
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.StartsWith("Nicht gespeichert: Freier Platz", vm.RedactionStatus, StringComparison.Ordinal);
            Assert.False(File.Exists(file));
            // Positivkontrolle: gültig wird gespeichert.
            vm.RedactionThresholds.Single(t => t.Label == "Freier Platz").Value = "20";
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.StartsWith("Gespeichert", vm.RedactionStatus, StringComparison.Ordinal);
            Assert.Equal(20, CustomerRedactions.Load(root, "ZZZ QA Kunde")!.Thresholds.FreePercent);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }
}
