using System.Collections.ObjectModel;
using System.Net;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using ItDoku.Collectors.Discovery;
using ItDoku.Collectors.Engine;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Core.Scope;
using ItDoku.Transports.Probe;

namespace ItDoku.ViewModels;

/// <summary>DNS-Server des Kunden im Schritt Projekt: Eingabe und Vorschläge, ohne dafür eine DNS-Abfrage zu senden.</summary>
public sealed partial class WizardViewModel
{
    /// <summary>Eine IP-Adresse je Zeile; die Reihenfolge ist die Reihenfolge der Abfrage. Leer: Windows-Resolver wie bisher.</summary>
    [ObservableProperty] public partial string DnsServersText { get; set; } = "";

    public ObservableCollection<DnsSuggestionItem> DnsSuggestions { get; } = [];
    [ObservableProperty] public partial string DnsSuggestStatus { get; set; } = "";

    /// <summary>Private DNS-Server dieses Rechners; in Tests ersetzbar (sonst hinge das Ergebnis vom Testrechner ab).</summary>
    internal Func<IReadOnlyList<IPAddress>> LocalDnsServers { get; set; } = SafeDns.PrivateDnsServers;

    [RelayCommand]
    private async Task SuggestDnsServersAsync()
    {
        ScopePolicy? scope;
        try
        {
            var ranges = RunPlanning.SplitList(RangesText);
            scope = ranges.Count == 0 ? null : ScopePolicy.Parse(ranges, RunPlanning.SplitList(ExclusionsText));
        }
        catch (FormatException)
        {
            scope = null;
        }
        // Geräte der Suche dieses Laufs, sonst die des jüngsten vorhandenen Laufs dieses Kunden (dort stehen DCs mit Ports).
        var current = Targets.Select(t => t.Target).ToList();
        var lastRun = ProfileRuns.Where(r => r.Found && !r.Remote).OrderByDescending(r => r.Entry.Started).FirstOrDefault()?.FullPath;
        var listed = RunPlanning.SplitList(DnsServersText);
        IReadOnlyList<DnsSuggestion> found;
        try
        {
            found = await Task.Run(() =>
            {
                IEnumerable<Target> known = current;
                if (lastRun is not null && !LocalPaths.IsLink(lastRun) && !LocalPaths.IsLink(Path.Combine(lastRun, "targets.json")))
                    known = known.Concat(RunStore.ReadTargets(lastRun));
                return Collectors.Discovery.DnsSuggestions.Suggest(scope, LocalDnsServers(), known, listed);
            });
        }
        catch (Exception ex) when (IsFileProblem(ex))
        {
            DnsSuggestStatus = "Keine Vorschläge: " + ex.Message;
            return;
        }
        DnsSuggestions.Clear();
        foreach (var s in found) DnsSuggestions.Add(new DnsSuggestionItem(s));
        DnsSuggestStatus = found.Count > 0 ? "Vorschläge ohne DNS-Abfrage, Domänencontroller zuerst. Übernehmen trägt den Server unten ein."
            : current.Count == 0 && lastRun is null
                ? "Keine Vorschläge. Nach einer Gerätesuche oder mit einem früheren Lauf dieses Kunden findet ITDoku Domänencontroller und andere DNS-Server."
                : "Keine weiteren Vorschläge.";
    }

    [RelayCommand]
    private void AddDnsServer(DnsSuggestionItem? item)
    {
        if (item is null) return;
        var list = RunPlanning.SplitList(DnsServersText);
        if (!list.Contains(item.Address, StringComparer.OrdinalIgnoreCase)) list.Add(item.Address);
        DnsServersText = string.Join(Environment.NewLine, list);
        DnsSuggestions.Remove(item);
    }
}

public sealed class DnsSuggestionItem(DnsSuggestion suggestion)
{
    public string Address { get; } = suggestion.Address;
    public string Reason { get; } = suggestion.Reason;
    public string? Problem { get; } = suggestion.Problem;
    public bool HasProblem => Problem is not null;
}
