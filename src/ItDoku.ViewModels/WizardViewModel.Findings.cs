using System.Collections.ObjectModel;
using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using ItDoku.Core.Model;
using ItDoku.Report;

namespace ItDoku.ViewModels;

/// <summary>
/// Card "Findings" in the "Edit document" step: accept or dismiss suggestions from this run's raw data, own findings and
/// thresholds per customer. Only accepted and own findings go into the document.
/// </summary>
public sealed partial class WizardViewModel
{
    private IReadOnlyList<CollectorOutput> _redactionOutputs = [];
    private IReadOnlyList<Target> _redactionTargets = [];
    /// <summary>Stored decisions at opening or last save: suggestions without a decision are "new".</summary>
    private List<FindingChoice> _savedFindings = [];

    /// <summary>
    /// Suggestions in the language of the run, like its document: the user interface may have another one, and texts and keys
    /// would no longer match what the document shows.
    /// </summary>
    private Task<IReadOnlyList<FindingSuggestion>> SuggestInRunLanguage(CustomerRedaction redaction, IReadOnlyList<Target> targets, IReadOnlyList<CollectorOutput> outputs)
    {
        var language = _redactionRun?.Language ?? Texts.Current;
        return Task.Run(() =>
        {
            using var _ = Texts.Use(language);
            return DocumentRedaction.SuggestFindings(redaction, targets, outputs);
        });
    }

    public ObservableCollection<RedactionFindingItem> RedactionFindings { get; } = [];
    public ObservableCollection<ManualFindingItem> ManualFindings { get; } = [];
    public ObservableCollection<RedactionThresholdItem> RedactionThresholds { get; } = [];

    [ObservableProperty] public partial string FindingsStatus { get; set; } = "";

    private void FillFindings(CustomerRedaction r, IReadOnlyList<FindingSuggestion> suggestions)
    {
        _savedFindings = [.. r.Findings];
        ShowSuggestions(suggestions, keepFromList: false);
        ManualFindings.Clear();
        foreach (var m in r.ManualFindings) ManualFindings.Add(ManualFindingItem.From(m));
        RedactionThresholds.Clear();
        foreach (var f in FindingThresholds.Fields)
            RedactionThresholds.Add(new RedactionThresholdItem(f.Label, f.Unit, f.Default, f.Min, f.Max, f.Set)
            {
                Value = f.Get(r.Thresholds)?.ToString(CultureInfo.InvariantCulture) ?? "",
            });
        FindingsStatus = suggestions.Count == 0 ? Tr("No suggestions in this run.") : Tr($"{suggestions.Count} suggestions.");
    }

    /// <summary>Shows suggestions; on recalculation the ones already shown keep their state from the UI.</summary>
    private void ShowSuggestions(IReadOnlyList<FindingSuggestion> suggestions, bool keepFromList)
    {
        var current = keepFromList
            ? RedactionFindings.GroupBy(f => f.Key, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase)
            : [];
        RedactionFindings.Clear();
        foreach (var s in suggestions)
        {
            var saved = _savedFindings.FirstOrDefault(f => string.Equals(f.Key, s.Key, StringComparison.OrdinalIgnoreCase));
            var item = new RedactionFindingItem(s) { IsNew = saved is null };
            if (current.TryGetValue(s.Key, out var shown)) item.CopyFrom(shown);
            else item.Load(saved);
            RedactionFindings.Add(item);
        }
        MarkHiddenChapters();
    }

    /// <summary>Findings from hidden chapters do not go into the document; the list says so instead of hiding them
    /// silently.</summary>
    private void MarkHiddenChapters()
    {
        var hidden = RedactionChapters.Where(c => c.Hidden).Select(c => c.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var f in RedactionFindings) f.ChapterHidden = hidden.Contains(f.Chapter);
    }

    /// <summary>Reads the thresholds from the UI; null with a message if an input is invalid.</summary>
    private (FindingThresholds? Thresholds, string? Problem) ReadThresholds()
    {
        var t = new FindingThresholds();
        foreach (var item in RedactionThresholds)
        {
            if (!item.TryApply(t)) return (null, Tr($"{item.Label}: enter a whole number or leave it empty."));
        }
        var problems = t.Validate().ToList();
        return problems.Count > 0 ? (null, string.Join(" ", problems)) : (t, null);
    }

    [RelayCommand(CanExecute = nameof(CanLeaveRedaction))]
    private async Task RecalculateFindingsAsync()
    {
        var (thresholds, problem) = ReadThresholds();
        if (thresholds is null)
        {
            FindingsStatus = Tr($"Not recalculated: {problem}");
            return;
        }
        // With the devices currently chosen: a device hidden here yields no suggestions even before saving.
        var redaction = new CustomerRedaction
        {
            HiddenDevices = RedactionDevices.Where(d => d.Hidden).Select(d => d.Facts).ToList(),
            Thresholds = thresholds,
        };
        var outputs = _redactionOutputs;
        var targets = _redactionTargets;
        RedactionBusy = true;
        try
        {
            var suggestions = await SuggestInRunLanguage(redaction, targets, outputs);
            ShowSuggestions(suggestions, keepFromList: true);
            FindingsStatus = suggestions.Count == 0 ? Tr("Recalculated: no suggestions.") : suggestions.Count == 1 ? Tr("Recalculated: 1 suggestion.") : Tr($"Recalculated: {suggestions.Count} suggestions.");
        }
        catch (Exception ex)
        {
            FindingsStatus = Tr($"Not recalculated: {ex.Message}");
        }
        finally
        {
            RedactionBusy = false;
        }
    }

    [RelayCommand(CanExecute = nameof(CanLeaveRedaction))]
    private void AddManualFinding() => ManualFindings.Add(new ManualFindingItem());

    [RelayCommand(CanExecute = nameof(CanLeaveRedaction))]
    private void RemoveManualFinding(ManualFindingItem? item)
    {
        if (item is not null) ManualFindings.Remove(item);
    }

    /// <summary>Decisions of the shown suggestions; "open" means no entry.</summary>
    private (HashSet<string> Shown, List<FindingChoice> Choices) FindingChoices() =>
        (RedactionFindings.Select(f => f.Key).ToHashSet(StringComparer.OrdinalIgnoreCase),
         RedactionFindings.Select(f => f.ToSaved()).OfType<FindingChoice>().ToList());

    /// <summary>Decisions on suggestions that this run does not show are kept for later runs.</summary>
    internal static List<FindingChoice> MergeFindings(IEnumerable<FindingChoice> saved, HashSet<string> shown, IEnumerable<FindingChoice> choices) =>
        [.. saved.Where(f => !shown.Contains(f.Key)), .. choices];

    private void FindingsSaved(List<FindingChoice> merged)
    {
        _savedFindings = merged;
        foreach (var f in RedactionFindings) f.IsNew = !merged.Any(m => string.Equals(m.Key, f.Key, StringComparison.OrdinalIgnoreCase));
    }
}

public enum FindingState { Open, Accept, Reject }

public sealed record FindingStateOption(FindingState Value, string Label)
{
    public static IReadOnlyList<FindingStateOption> Options => OptionsByLanguage.Value;

    private static readonly PerLanguage<IReadOnlyList<FindingStateOption>> OptionsByLanguage = new(() => [
        new(FindingState.Open, Tr("open")),
        new(FindingState.Accept, Tr("accept")),
        new(FindingState.Reject, Tr("dismiss")),
    ]);

    public override string ToString() => Label;
}

public sealed record FindingPriorityOption(FindingPriority Value, string Label)
{
    public static IReadOnlyList<FindingPriorityOption> Options => OptionsByLanguage.Value;

    private static readonly PerLanguage<IReadOnlyList<FindingPriorityOption>> OptionsByLanguage = new(() =>
        [.. Enum.GetValues<FindingPriority>().Select(p => new FindingPriorityOption(p, DocumentBuilder.PriorityText(p)))]);

    public override string ToString() => Label;
}

/// <summary>A suggestion of this run with the technician's decision.</summary>
public sealed partial class RedactionFindingItem(FindingSuggestion suggestion) : ObservableObject
{
    public string Key { get; } = suggestion.Key;
    public string Text { get; } = suggestion.Text;
    public string Subject { get; } = suggestion.Subject;
    public FindingPriority SuggestedPriority { get; } = suggestion.Priority;
    public string SuggestedRecommendation { get; } = suggestion.Recommendation;
    public string Chapter { get; } = suggestion.Chapter;

    [ObservableProperty] public partial FindingState State { get; set; }
    [ObservableProperty] public partial FindingPriority Priority { get; set; } = suggestion.Priority;
    [ObservableProperty] public partial string Recommendation { get; set; } = suggestion.Recommendation;
    [ObservableProperty] public partial bool IsNew { get; set; }
    [ObservableProperty] public partial bool ChapterHidden { get; set; }

    internal void Load(FindingChoice? saved)
    {
        State = saved?.Decision switch
        {
            FindingDecision.Accepted => FindingState.Accept,
            FindingDecision.Rejected => FindingState.Reject,
            _ => FindingState.Open,
        };
        Priority = saved?.Priority ?? SuggestedPriority;
        Recommendation = saved?.Recommendation ?? SuggestedRecommendation;
    }

    internal void CopyFrom(RedactionFindingItem other)
    {
        State = other.State;
        Priority = other.Priority;
        Recommendation = other.Recommendation;
    }

    /// <summary>Only deviations from the suggestion are stored: if the rule changes, its new text applies.</summary>
    public FindingChoice? ToSaved()
    {
        if (State == FindingState.Open) return null;
        var recommendation = Recommendation.Trim();
        return new FindingChoice
        {
            Key = Key,
            Decision = State == FindingState.Accept ? FindingDecision.Accepted : FindingDecision.Rejected,
            Priority = Priority == SuggestedPriority ? null : Priority,
            Recommendation = recommendation.Length == 0 || recommendation == SuggestedRecommendation.Trim() ? null : recommendation,
        };
    }
}

/// <summary>A finding entered by hand.</summary>
public sealed partial class ManualFindingItem : ObservableObject
{
    [ObservableProperty] public partial FindingPriority Priority { get; set; } = FindingPriority.Medium;
    [ObservableProperty] public partial string Subject { get; set; } = "";
    [ObservableProperty] public partial string Text { get; set; } = "";
    [ObservableProperty] public partial string Recommendation { get; set; } = "";

    internal static ManualFindingItem From(ManualFinding m) => new()
    {
        Priority = m.Priority, Subject = m.Subject ?? "", Text = m.Text, Recommendation = m.Recommendation ?? "",
    };

    /// <summary>null without text: a finding without text is not in the document.</summary>
    public ManualFinding? ToSaved() => string.IsNullOrWhiteSpace(Text) ? null : new ManualFinding
    {
        Priority = Priority, Text = Text.Trim(),
        Subject = string.IsNullOrWhiteSpace(Subject) ? null : Subject.Trim(),
        Recommendation = string.IsNullOrWhiteSpace(Recommendation) ? null : Recommendation.Trim(),
    };
}

/// <summary>A threshold; empty means default value.</summary>
public sealed partial class RedactionThresholdItem(string label, string unit, int? defaultValue, int min, int max, Action<FindingThresholds, int?> set)
    : ObservableObject
{
    public string Label { get; } = label;
    public string Unit { get; } = unit;
    public string Hint { get; } = Tr($"{(defaultValue is { } d ? Tr($"Default {d} {unit}") : Tr("Default: threshold of the run"))}; {min} "
                                     + $"to {max}");
    [ObservableProperty] public partial string Value { get; set; } = "";

    internal bool TryApply(FindingThresholds t)
    {
        var text = Value.Trim();
        if (text.Length == 0)
        {
            set(t, null);
            return true;
        }
        // As displayed (InvariantCulture), digits only: no sign, no thousands separators.
        if (!int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var v)) return false;
        set(t, v);
        return true;
    }
}
