using System.Text.Json.Nodes;
using ItDoku.Core.Model;
using static ItDoku.Report.Fmt;

namespace ItDoku.Report.Compare;

/// <summary>What a run delivers for the comparison (read from the run folder or built in tests).</summary>
/// <param name="TargetsKnown">false: targets.json is missing; then it is unknown which devices discovery found.</param>
public sealed record RunData(RunSide Side, IReadOnlyList<CollectorOutput> Outputs, IReadOnlyList<Target> Targets, bool TargetsKnown = true);

/// <summary>
/// Compares two runs of the same customer. Pure function without file or network access.
/// Principle: what was not (completely) read in one of the runs is "not comparable", never "removed".
/// </summary>
public static class RunComparer
{
    public static RunComparison Compare(RunData old, RunData @new, CancellationToken ct = default)
    {
        var result = new RunComparison { Old = old.Side, New = @new.Side };
        CompareDevices(old, @new, result);
        ct.ThrowIfCancellationRequested();
        CompareGroups(FactGroups.ActiveDirectory(old.Outputs).ToList(), FactGroups.ActiveDirectory(@new.Outputs).ToList(), CompareArea.ActiveDirectory, result);
        CompareGroups(FactGroups.Firewalls(old.Outputs).ToList(), FactGroups.Firewalls(@new.Outputs).ToList(), CompareArea.Firewall, result);
        CompareConfigs(old.Outputs, @new.Outputs, result, ct);
        return result;
    }

    // ---------- Devices and versions ----------

    private const string NoTopic = "";

    /// <summary>
    /// By what a device is recognized again in the new run, starting with the most reliable attribute. Key: key for the index;
    /// Conflict: both sides have a stronger attribute that does not match (a different device under the same address or the
    /// same name).
    /// </summary>
    private static (string Label, Func<Device, IEnumerable<string>> Keys, Func<Device, Device, bool> Same, Func<Device, Device, bool> Conflict)[] MatchOrder => MatchOrderByLanguage.Value;

    private static readonly PerLanguage<(string Label, Func<Device, IEnumerable<string>> Keys, Func<Device, Device, bool> Same, Func<Device, Device, bool> Conflict)[]> MatchOrderByLanguage = new(() => [
        (Tr("serial number"), d => d.Serials, (a, b) => a.Serials.Overlaps(b.Serials), (_, _) => false),
        (Tr("MAC address"), d => d.Macs, (a, b) => a.Macs.Overlaps(b.Macs), SerialConflict),
        // For the name, only the serial number counts as counter-evidence: MACs from different sources (ARP, base MAC of the
        // CLI) often differ.
        (Tr("name"), d => d.Names.Select(ShortName), (a, b) => a.Names.Any(x => b.Names.Any(y => DocumentBuilder.SameHostName(x, y))), SerialConflict),
        (ByAddress, d => d.Addresses, (a, b) => a.Addresses.Overlaps(b.Addresses), (a, b) => SerialConflict(a, b) || MacConflict(a, b)),
    ]);

    internal static string ByAddress => Tr("address");

    private static string ShortName(string name) => name.Split('.')[0].ToLowerInvariant();
    private static bool SerialConflict(Device a, Device b) => a.Serials.Count > 0 && b.Serials.Count > 0 && !a.Serials.Overlaps(b.Serials);
    private static bool MacConflict(Device a, Device b) => a.Macs.Count > 0 && b.Macs.Count > 0 && !a.Macs.Overlaps(b.Macs);

    /// <summary>Pairs (old, new); via an index per attribute instead of every device against every device.</summary>
    internal static List<(Device Old, Device New, string By)> Match(List<Device> olds, List<Device> news)
    {
        var pairs = new List<(Device, Device, string)>();
        var openOld = new HashSet<Device>(olds);
        var openNew = new List<Device>(news);
        foreach (var (label, keys, same, conflict) in MatchOrder)
        {
            var index = new Dictionary<string, List<Device>>(StringComparer.OrdinalIgnoreCase);
            foreach (var o in olds.Where(openOld.Contains))
                foreach (var k in keys(o).Distinct(StringComparer.OrdinalIgnoreCase))
                    (index.TryGetValue(k, out var list) ? list : index[k] = []).Add(o);
            foreach (var n in openNew.ToList())
            {
                var match = keys(n).SelectMany(k => index.GetValueOrDefault(k) ?? [])
                    .FirstOrDefault(o => openOld.Contains(o) && same(o, n) && !conflict(o, n));
                if (match is null) continue;
                pairs.Add((match, n, label));
                openOld.Remove(match);
                openNew.Remove(n);
            }
        }
        return pairs;
    }

    private static void CompareDevices(RunData oldRun, RunData newRun, RunComparison result)
    {
        var olds = DeviceFacts.Build(oldRun.Targets, oldRun.Outputs);
        var news = DeviceFacts.Build(newRun.Targets, newRun.Outputs);
        if (olds.Count + news.Count > 0) result.AreasRead.Add(CompareArea.Devices);
        var pairs = Match(olds, news);
        var matchedOld = pairs.Select(p => p.Old).ToHashSet();
        var matchedNew = pairs.Select(p => p.New).ToHashSet();

        foreach (var (o, n, by) in pairs.OrderBy(p => p.New.DisplayName, StringComparer.OrdinalIgnoreCase))
        {
            // The more reliable name (at equal rank the new one): if the device was not read in the new run, only the name
            // from discovery or the address would be there otherwise.
            var name = n.Title is { } nt0 && (o.Title is null || nt0.Rank <= o.Title.Value.Rank) ? n.DisplayName : o.DisplayName;
            var note = Tr($"recognized by {by}");
            if (!n.Read)
            {
                if (o.Read)
                    result.Changes.Add(new Change(CompareArea.Devices, name, NoTopic, ChangeKind.NotComparable, name,
                        Note: Tr($"not read in the new run{(n.Problem is { } p ? $": {p}" : "")}")));
                continue;
            }
            if (!o.Read)
            {
                result.Changes.Add(new Change(CompareArea.Devices, name, NoTopic, ChangeKind.FirstRead, name, Note: note));
                continue;
            }
            // Name only if both come from the device itself and from the same kind of source (otherwise "name changed" would
            // only be a different fallback).
            if (o.Title is { } ot && n.Title is { } nt && ot.Rank == nt.Rank && ot.Rank <= DeviceFacts.DeviceReportedRank
                && !DocumentBuilder.SameHostName(ot.Name, nt.Name))
                result.Changes.Add(new Change(CompareArea.Devices, name, NoTopic, ChangeKind.Changed, name, "Name", ot.Name, nt.Name, note));
            // Only between IP addresses: the same device entered once as a name, once as an IP is not a change.
            if (o.Primary is { } op && n.Primary is { } np && op.Rank == np.Rank && DeviceFacts.IsAddress(op.Address) && DeviceFacts.IsAddress(np.Address)
                && !string.Equals(op.Address, np.Address, StringComparison.OrdinalIgnoreCase))
                result.Changes.Add(new Change(CompareArea.Devices, name, NoTopic, ChangeKind.Changed, name, Tr("Address"), op.Address, np.Address, note));
            // Only details of the same source that both runs have read: if a source drops out, that is not a change.
            foreach (var (attr, newBySource) in n.Attributes)
                if (o.Attributes.TryGetValue(attr, out var oldBySource))
                    foreach (var (source, newValues) in newBySource)
                        if (oldBySource.TryGetValue(source, out var oldValues) && !oldValues.SetEquals(newValues))
                            result.Changes.Add(new Change(CompareArea.Devices, name, NoTopic, ChangeKind.Changed, name, attr,
                                string.Join(" / ", oldValues), string.Join(" / ", newValues), note));
        }

        // Reporters that read their list completely (vCenter with all hosts, BMC with all servers).
        var completeOld = olds.SelectMany(d => d.CompleteReporters).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var completeNew = news.SelectMany(d => d.CompleteReporters).ToHashSet(StringComparer.OrdinalIgnoreCase);

        // "New" only if the earlier run should have found it; otherwise first recorded (narrower range, no discovery,
        // deselected).
        foreach (var n in news.Where(d => !matchedNew.Contains(d)).OrderBy(d => d.DisplayName, StringComparer.OrdinalIgnoreCase))
        {
            var reason = Unsearched(n, oldRun, completeOld, Tr("previous"));
            result.Changes.Add(reason is null
                ? new Change(CompareArea.Devices, n.DisplayName, NoTopic, ChangeKind.Added, n.DisplayName, Note: Describe(n))
                : new Change(CompareArea.Devices, n.DisplayName, NoTopic, ChangeKind.FirstRead, n.DisplayName, Note: reason));
        }

        foreach (var o in olds.Where(d => !matchedOld.Contains(d)).OrderBy(d => d.DisplayName, StringComparer.OrdinalIgnoreCase))
        {
            var reason = Unsearched(o, newRun, completeNew, Tr("newer"));
            result.Changes.Add(reason is null
                ? new Change(CompareArea.Devices, o.DisplayName, NoTopic, ChangeKind.Removed, o.DisplayName, Note: Describe(o))
                : new Change(CompareArea.Devices, o.DisplayName, NoTopic, ChangeKind.NotComparable, o.DisplayName, Note: reason));
        }
    }

    /// <summary>
    /// Why a device that appears in only one run was not searched for in the other (<paramref name="which"/>: "new" or
    /// "earlier"); null if it was searched for there and not found. Searched means: address in the ranges of a complete
    /// discovery
    /// (whose device list is readable) or the reporting query has read its list completely.
    /// </summary>
    private static string? Unsearched(Device d, RunData other, HashSet<string> complete, string which)
    {
        if (d.Reporters.Any(complete.Contains)) return null;
        if (d.Addresses.Count == 0)
            return d.Origins.Count > 0
                ? Tr($"read only under a local address (e.g. 127.0.0.1) and not found under the same name in the {which} run")
                : Tr($"the reporting query (e.g. vCenter) was not read completely in the {which} run");
        if (!other.TargetsKnown) return Tr($"the device list of the {which} run (targets.json) is missing or not readable");
        var scope = d.Addresses.Select(a => DeviceFacts.InScope(a, other.Side)).ToList();
        if (scope.Contains(true)) return null;
        return scope.All(s => s is null)
            ? Tr($"there was no complete discovery in the {which} run")
            : Tr($"is outside the discovery range of the {which} run");
    }

    private static string Describe(Device d) =>
        string.Join("; ", new[]
        {
            d.AddressText is { Length: > 0 } a ? a : null,
            d.Macs.FirstOrDefault() is { } mac ? "MAC " + string.Join("-", Enumerable.Range(0, 6).Select(i => mac.Substring(i * 2, 2))) : null,
            d.Kind is { Length: > 0 } kind && kind != TargetFacts.KindLabel(TargetKind.Unknown) ? kind : null,
            d.Problem is { } p ? Tr($"not read: {p}") : null,
        }.OfType<string>());

    // ---------- Entries (AD, firewall rules) ----------

    private static void CompareGroups(IReadOnlyList<FactGroup> olds, IReadOnlyList<FactGroup> news, CompareArea area, RunComparison result)
    {
        if (olds.Concat(news).Any(g => g.Items is not null)) result.AreasRead.Add(area);
        static string Id(FactGroup g) => g.Key + "\u0001" + g.Topic;
        var oldById = olds.GroupBy(Id).ToDictionary(g => g.Key, g => g.First());
        var newById = news.GroupBy(Id).ToDictionary(g => g.Key, g => g.First());

        foreach (var n in news)
        {
            if (!oldById.TryGetValue(Id(n), out var o))
            {
                if (n.Items is not null)
                    result.Changes.Add(new Change(n.Area, n.Title, n.Topic, ChangeKind.FirstRead, n.Topic,
                        Note: Tr($"not included in the earlier run; {Count(n.Items.Count)}")));
                continue;
            }
            if (o.Items is null && n.Items is null) continue;
            if (o.Items is null || n.Items is null)
            {
                result.Changes.Add(new Change(n.Area, n.Title, n.Topic, ChangeKind.NotComparable, n.Topic,
                    Note: o.Items is null ? Tr($"in the earlier run {o.Unread}") : Tr($"in the new run {n.Unread}")));
                continue;
            }
            if (o.Schema != n.Schema)
            {
                result.Changes.Add(new Change(n.Area, n.Title, n.Topic, ChangeKind.NotComparable, n.Topic,
                    Note: Tr($"Data format changed (version {o.Schema} → {n.Schema}), please evaluate both runs with the same program "
                             + $"version")));
                continue;
            }
            CompareItems(o, n, result);
        }
        foreach (var o in olds.Where(o => !newById.ContainsKey(Id(o)) && o.Items is not null))
            result.Changes.Add(new Change(o.Area, o.Title, o.Topic, ChangeKind.NotComparable, o.Topic, Note: Tr("not queried in the new run")));
    }

    private static string Count(int n) => n == 1 ? Tr("1 entry") : Tr($"{n} entries");

    private static void CompareItems(FactGroup o, FactGroup n, RunComparison result)
    {
        var oldItems = Unique(o.Items!);
        var newItems = Unique(n.Items!);
        foreach (var item in newItems.Values)
        {
            if (!oldItems.TryGetValue(item.Key, out var before))
            {
                result.Changes.Add(new Change(n.Area, n.Title, n.Topic, ChangeKind.Added, item.Label, Note: Summary(item.Values)));
                continue;
            }
            foreach (var field in before.Values.Keys.Union(item.Values.Keys).Order(StringComparer.Ordinal))
            {
                var was = before.Values.GetValueOrDefault(field) ?? "";
                var now = item.Values.GetValueOrDefault(field) ?? "";
                if (was != now)
                    result.Changes.Add(new Change(n.Area, n.Title, n.Topic, ChangeKind.Changed, item.Label, field, was, now));
            }
        }
        foreach (var item in oldItems.Values.Where(i => !newItems.ContainsKey(i.Key)))
            result.Changes.Add(new Change(n.Area, n.Title, n.Topic, ChangeKind.Removed, item.Label, Note: Summary(item.Values)));

        if (!n.Ordered) return;
        // Order: rules that have changed place relative to the other common rules.
        var common = o.Items!.Select(i => i.Key).Where(newItems.ContainsKey).Distinct().ToList();
        var commonNew = n.Items!.Select(i => i.Key).Where(oldItems.ContainsKey).Distinct().ToList();
        if (ConfigDiff.Script(common, commonNew) is not { } edits)
        {
            // Without a shortest sequence it cannot be said which rules were moved: state this explicitly instead of silently
            // nothing.
            result.Changes.Add(new Change(n.Area, n.Title, n.Topic, ChangeKind.NotComparable, Tr("Order"),
                Note: Tr("Order of the rules not compared (too many moves)")));
            return;
        }
        var oldPos = o.Items!.Select((i, idx) => (i.Key, idx)).GroupBy(x => x.Key).ToDictionary(g => g.Key, g => g.First().idx + 1);
        var newPos = n.Items!.Select((i, idx) => (i.Key, idx)).GroupBy(x => x.Key).ToDictionary(g => g.Key, g => g.First().idx + 1);
        foreach (var e in edits.Where(e => !e.Removed))
        {
            var key = commonNew[e.Index];
            result.Changes.Add(new Change(n.Area, n.Title, n.Topic, ChangeKind.Moved, newItems[key].Label, "Position",
                oldPos[key].ToString(Texts.Culture), newPos[key].ToString(Texts.Culture)));
        }
    }

    /// <summary>Entries by key; duplicate keys (which should not exist) count once.</summary>
    private static Dictionary<string, FactItem> Unique(IReadOnlyList<FactItem> items) =>
        items.GroupBy(i => i.Key, StringComparer.Ordinal).ToDictionary(g => g.Key, g => g.First(), StringComparer.Ordinal);

    private static string Summary(IReadOnlyDictionary<string, string> values) =>
        string.Join("; ", values.Where(v => v.Value.Length > 0).Select(v => $"{v.Key}: {v.Value}"));

    // ---------- Device configurations ----------

    private static void CompareConfigs(IReadOnlyList<CollectorOutput> olds, IReadOnlyList<CollectorOutput> news, RunComparison result, CancellationToken ct)
    {
        static Dictionary<string, CollectorOutput> ByTarget(IEnumerable<CollectorOutput> outputs) =>
            outputs.Where(o => o.Collector == "netcli" && o.Status != CollectStatus.Covered)
                .GroupBy(o => o.Target, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
        static string? Config(CollectorOutput o) => DocumentBuilder.ConfigText(o);
        static bool? Privileged(CollectorOutput o) => Bool(o.Data["netcli"], "privileged");

        var oldBy = ByTarget(olds);
        var newBy = ByTarget(news);
        if (oldBy.Values.Concat(newBy.Values).Any(o => Config(o) is not null)) result.AreasRead.Add(CompareArea.Config);
        foreach (var (target, n) in newBy.OrderBy(x => DocumentBuilder.NetCliName(x.Value), StringComparer.OrdinalIgnoreCase))
        {
            ct.ThrowIfCancellationRequested();
            var title = $"{DocumentBuilder.NetCliName(n)} ({target})";
            if (!oldBy.TryGetValue(target, out var o))
            {
                if (Config(n) is not null)
                    result.Changes.Add(new Change(CompareArea.Config, title, NoTopic, ChangeKind.FirstRead, title, Note: Tr("not included in the earlier run")));
                continue;
            }
            var (before, after) = (Config(o), Config(n));
            if (before is null && after is null) continue;
            if (before is null || after is null)
            {
                result.Changes.Add(new Change(CompareArea.Config, title, NoTopic, ChangeKind.NotComparable, title,
                    Note: before is null ? Tr($"not read in the earlier run ({FactGroups.Reason(o)})") : Tr($"not read in the new run ({FactGroups.Reason(n)})")));
                continue;
            }
            // Without full permissions the device shows only part of the configuration; the difference would not be changed
            // content.
            // If the detail is missing in one run (older raw data), this cannot be judged: then compare.
            if (Privileged(o) is { } po && Privileged(n) is { } pn && po != pn)
            {
                result.Changes.Add(new Change(CompareArea.Config, title, NoTopic, ChangeKind.NotComparable, title,
                    Note: Tr("read with different permissions in the runs (privileged / non-privileged)")));
                continue;
            }
            if (ConfigDiff.Compare(title, before, after, ct) is { } change) result.Configs.Add(change);
        }
        foreach (var (target, o) in oldBy.Where(x => !newBy.ContainsKey(x.Key) && Config(x.Value) is not null))
        {
            var title = $"{DocumentBuilder.NetCliName(o)} ({target})";
            result.Changes.Add(new Change(CompareArea.Config, title, NoTopic, ChangeKind.NotComparable, title, Note: Tr("not queried in the new run")));
        }
    }
}
