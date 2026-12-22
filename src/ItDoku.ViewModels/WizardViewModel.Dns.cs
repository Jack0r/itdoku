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

/// <summary>The customer's DNS servers in the Project step: input and suggestions, without sending a DNS query for
/// that.</summary>
public sealed partial class WizardViewModel
{
    /// <summary>One IP address per line; the order is the query order. Empty: Windows resolver as before.</summary>
    [ObservableProperty] public partial string DnsServersText { get; set; } = "";

    public ObservableCollection<DnsSuggestionItem> DnsSuggestions { get; } = [];
    [ObservableProperty] public partial string DnsSuggestStatus { get; set; } = "";

    /// <summary>Private DNS servers of this computer; replaceable in tests (otherwise the result would depend on the test
    /// machine).</summary>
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
        // Devices from this run's discovery, otherwise those of this customer's most recent existing run (DCs with ports are
        // there).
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
            DnsSuggestStatus = Tr($"No suggestions: {ex.Message}");
            return;
        }
        DnsSuggestions.Clear();
        foreach (var s in found) DnsSuggestions.Add(new DnsSuggestionItem(s));
        DnsSuggestStatus = found.Count > 0 ? Tr("Suggestions without a DNS query, domain controllers first. Apply enters the server "
                                                + "below.")
            : current.Count == 0 && lastRun is null
                ? Tr("No suggestions. After a device discovery or with an earlier run for this customer, ITDoku finds domain "
                     + "controllers and other DNS servers.")
                : Tr("No further suggestions.");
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
