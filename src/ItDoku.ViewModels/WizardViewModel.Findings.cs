using System.Collections.ObjectModel;
using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using ItDoku.Core.Model;
using ItDoku.Report;

namespace ItDoku.ViewModels;

/// <summary>
/// Karte „Befunde“ im Schritt „Redaktion“: Vorschläge aus den Rohdaten dieses Laufs übernehmen oder verwerfen, eigene Befunde
/// und Schwellen je Kunde. Ins Dokument kommen nur übernommene und eigene Befunde.
/// </summary>
public sealed partial class WizardViewModel
{
    private IReadOnlyList<CollectorOutput> _redactionOutputs = [];
    private IReadOnlyList<Target> _redactionTargets = [];
    /// <summary>Gespeicherte Entscheidungen beim Öffnen bzw. letzten Speichern: Vorschläge ohne Entscheidung sind „neu“.</summary>
    private List<FindingChoice> _savedFindings = [];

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
        FindingsStatus = suggestions.Count == 0 ? "Keine Vorschläge in diesem Lauf." : $"{suggestions.Count} Vorschläge.";
    }

    /// <summary>Zeigt Vorschläge; beim Neuberechnen behalten bereits gezeigte ihren Zustand aus der Oberfläche.</summary>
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

    /// <summary>Befunde aus ausgeblendeten Kapiteln kommen nicht ins Dokument; die Liste sagt das, statt sie still zu verstecken.</summary>
    private void MarkHiddenChapters()
    {
        var hidden = RedactionChapters.Where(c => c.Hidden).Select(c => c.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var f in RedactionFindings) f.ChapterHidden = hidden.Contains(f.Chapter);
    }

    /// <summary>Liest die Schwellen aus der Oberfläche; null mit Meldung, wenn eine Eingabe ungültig ist.</summary>
    private (FindingThresholds? Thresholds, string? Problem) ReadThresholds()
    {
        var t = new FindingThresholds();
        foreach (var item in RedactionThresholds)
        {
            if (!item.TryApply(t)) return (null, $"{item.Label}: bitte eine ganze Zahl eintragen oder leer lassen.");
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
            FindingsStatus = "Nicht neu berechnet: " + problem;
            return;
        }
        // Mit den gerade gewählten Geräten: Ein hier ausgeblendetes Gerät liefert auch vor dem Speichern keine Vorschläge.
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
            var suggestions = await Task.Run(() => DocumentRedaction.SuggestFindings(redaction, targets, outputs));
            ShowSuggestions(suggestions, keepFromList: true);
            FindingsStatus = suggestions.Count == 0 ? "Neu berechnet: keine Vorschläge." : $"Neu berechnet: {suggestions.Count} Vorschläge.";
        }
        catch (Exception ex)
        {
            FindingsStatus = "Nicht neu berechnet: " + ex.Message;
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

    /// <summary>Entscheidungen der gezeigten Vorschläge; „offen“ heißt kein Eintrag.</summary>
    private (HashSet<string> Shown, List<FindingChoice> Choices) FindingChoices() =>
        (RedactionFindings.Select(f => f.Key).ToHashSet(StringComparer.OrdinalIgnoreCase),
         RedactionFindings.Select(f => f.ToSaved()).OfType<FindingChoice>().ToList());

    /// <summary>Entscheidungen zu Vorschlägen, die dieser Lauf nicht zeigt, bleiben für spätere Läufe erhalten.</summary>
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
    public static IReadOnlyList<FindingStateOption> Options { get; } =
    [
        new(FindingState.Open, "offen"),
        new(FindingState.Accept, "übernehmen"),
        new(FindingState.Reject, "verwerfen"),
    ];

    public override string ToString() => Label;
}

public sealed record FindingPriorityOption(FindingPriority Value, string Label)
{
    public static IReadOnlyList<FindingPriorityOption> Options { get; } =
        [.. Enum.GetValues<FindingPriority>().Select(p => new FindingPriorityOption(p, DocumentBuilder.PriorityText(p)))];

    public override string ToString() => Label;
}

/// <summary>Ein Vorschlag dieses Laufs mit der Entscheidung des Technikers.</summary>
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

    /// <summary>Nur Abweichungen vom Vorschlag werden gespeichert: Ändert sich die Regel, gilt ihr neuer Text.</summary>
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

/// <summary>Ein von Hand eingetragener Befund.</summary>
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

    /// <summary>null ohne Text: Ein Befund ohne Text steht nicht im Dokument.</summary>
    public ManualFinding? ToSaved() => string.IsNullOrWhiteSpace(Text) ? null : new ManualFinding
    {
        Priority = Priority, Text = Text.Trim(),
        Subject = string.IsNullOrWhiteSpace(Subject) ? null : Subject.Trim(),
        Recommendation = string.IsNullOrWhiteSpace(Recommendation) ? null : Recommendation.Trim(),
    };
}

/// <summary>Eine Schwelle; leer heißt Standardwert.</summary>
public sealed partial class RedactionThresholdItem(string label, string unit, int? defaultValue, int min, int max, Action<FindingThresholds, int?> set)
    : ObservableObject
{
    public string Label { get; } = label;
    public string Unit { get; } = unit;
    public string Hint { get; } = (defaultValue is { } d ? $"Standard {d} {unit}" : "Standard: Schwelle des Laufs") + $"; {min} bis {max}";
    [ObservableProperty] public partial string Value { get; set; } = "";

    internal bool TryApply(FindingThresholds t)
    {
        var text = Value.Trim();
        if (text.Length == 0)
        {
            set(t, null);
            return true;
        }
        // Wie angezeigt (InvariantCulture), nur Ziffern: kein Vorzeichen, keine Tausenderpunkte.
        if (!int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var v)) return false;
        set(t, v);
        return true;
    }
}
