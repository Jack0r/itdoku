using System.Text.Json.Nodes;
using ItDoku.Core.Model;
using static ItDoku.Report.Fmt;

namespace ItDoku.Report.Compare;

/// <summary>Was ein Lauf für den Vergleich liefert (aus dem Laufordner gelesen oder in Tests gebaut).</summary>
/// <param name="TargetsKnown">false: targets.json fehlt; dann ist unbekannt, welche Geräte die Suche gefunden hat.</param>
public sealed record RunData(RunSide Side, IReadOnlyList<CollectorOutput> Outputs, IReadOnlyList<Target> Targets, bool TargetsKnown = true);

/// <summary>
/// Vergleicht zwei Läufe desselben Kunden. Reine Funktion ohne Datei- oder Netzwerkzugriff.
/// Grundsatz: Was in einem der Läufe nicht (vollständig) gelesen wurde, ist „nicht vergleichbar“, nie „entfernt“.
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

    // ---------- Geräte und Versionen ----------

    private const string NoTopic = "";

    /// <summary>
    /// Woran ein Gerät im neuen Lauf wiedererkannt wird, vom sichersten Merkmal an. Key: Schlüssel für den Index;
    /// Conflict: beide Seiten haben ein stärkeres Merkmal, das nicht passt (anderes Gerät unter gleicher Adresse oder gleichem Namen).
    /// </summary>
    private static readonly (string Label, Func<Device, IEnumerable<string>> Keys, Func<Device, Device, bool> Same, Func<Device, Device, bool> Conflict)[] MatchOrder =
    [
        ("Seriennummer", d => d.Serials, (a, b) => a.Serials.Overlaps(b.Serials), (_, _) => false),
        ("MAC-Adresse", d => d.Macs, (a, b) => a.Macs.Overlaps(b.Macs), SerialConflict),
        // Beim Namen nur die Seriennummer als Gegenbeweis: MACs aus verschiedenen Quellen (ARP, Basis-MAC der CLI) weichen oft ab.
        ("Name", d => d.Names.Select(ShortName), (a, b) => a.Names.Any(x => b.Names.Any(y => DocumentBuilder.SameHostName(x, y))), SerialConflict),
        (ByAddress, d => d.Addresses, (a, b) => a.Addresses.Overlaps(b.Addresses), (a, b) => SerialConflict(a, b) || MacConflict(a, b)),
    ];

    internal const string ByAddress = "Adresse";

    private static string ShortName(string name) => name.Split('.')[0].ToLowerInvariant();
    private static bool SerialConflict(Device a, Device b) => a.Serials.Count > 0 && b.Serials.Count > 0 && !a.Serials.Overlaps(b.Serials);
    private static bool MacConflict(Device a, Device b) => a.Macs.Count > 0 && b.Macs.Count > 0 && !a.Macs.Overlaps(b.Macs);

    /// <summary>Paare (alt, neu); über einen Index je Merkmal statt jedes Gerät gegen jedes.</summary>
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
            // Der verlässlichere Name (bei gleichem Rang der neue): Ist das Gerät im neuen Lauf nicht gelesen, stünde sonst nur
            // der Name aus der Suche oder die Adresse da.
            var name = n.Title is { } nt0 && (o.Title is null || nt0.Rank <= o.Title.Value.Rank) ? n.DisplayName : o.DisplayName;
            var note = $"wiedererkannt über {by}";
            if (!n.Read)
            {
                if (o.Read)
                    result.Changes.Add(new Change(CompareArea.Devices, name, NoTopic, ChangeKind.NotComparable, name,
                        Note: "im neuen Lauf nicht gelesen" + (n.Problem is { } p ? $": {p}" : "")));
                continue;
            }
            if (!o.Read)
            {
                result.Changes.Add(new Change(CompareArea.Devices, name, NoTopic, ChangeKind.FirstRead, name, Note: note));
                continue;
            }
            // Name nur, wenn beide vom Gerät selbst und aus derselben Art Quelle stammen (sonst wäre „Name geändert“ nur ein anderer Fallback).
            if (o.Title is { } ot && n.Title is { } nt && ot.Rank == nt.Rank && ot.Rank <= DeviceFacts.DeviceReportedRank
                && !DocumentBuilder.SameHostName(ot.Name, nt.Name))
                result.Changes.Add(new Change(CompareArea.Devices, name, NoTopic, ChangeKind.Changed, name, "Name", ot.Name, nt.Name, note));
            // Nur zwischen IP-Adressen: Dasselbe Gerät einmal als Name, einmal als IP eingegeben ist keine Änderung.
            if (o.Primary is { } op && n.Primary is { } np && op.Rank == np.Rank && DeviceFacts.IsAddress(op.Address) && DeviceFacts.IsAddress(np.Address)
                && !string.Equals(op.Address, np.Address, StringComparison.OrdinalIgnoreCase))
                result.Changes.Add(new Change(CompareArea.Devices, name, NoTopic, ChangeKind.Changed, name, "Adresse", op.Address, np.Address, note));
            // Nur Angaben derselben Quelle, die beide Läufe gelesen haben: Fällt eine Quelle aus, ist das keine Änderung.
            foreach (var (attr, newBySource) in n.Attributes)
                if (o.Attributes.TryGetValue(attr, out var oldBySource))
                    foreach (var (source, newValues) in newBySource)
                        if (oldBySource.TryGetValue(source, out var oldValues) && !oldValues.SetEquals(newValues))
                            result.Changes.Add(new Change(CompareArea.Devices, name, NoTopic, ChangeKind.Changed, name, attr,
                                string.Join(" / ", oldValues), string.Join(" / ", newValues), note));
        }

        // Melder, die ihre Liste vollständig gelesen haben (vCenter mit allen Hosts, BMC mit allen Servern).
        var completeOld = olds.SelectMany(d => d.CompleteReporters).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var completeNew = news.SelectMany(d => d.CompleteReporters).ToHashSet(StringComparer.OrdinalIgnoreCase);

        // „Neu“ nur, wenn der frühere Lauf es hätte finden müssen; sonst erstmals erfasst (engerer Bereich, keine Suche, abgewählt).
        foreach (var n in news.Where(d => !matchedNew.Contains(d)).OrderBy(d => d.DisplayName, StringComparer.OrdinalIgnoreCase))
        {
            var reason = Unsearched(n, oldRun, completeOld, "früheren");
            result.Changes.Add(reason is null
                ? new Change(CompareArea.Devices, n.DisplayName, NoTopic, ChangeKind.Added, n.DisplayName, Note: Describe(n))
                : new Change(CompareArea.Devices, n.DisplayName, NoTopic, ChangeKind.FirstRead, n.DisplayName, Note: reason));
        }

        foreach (var o in olds.Where(d => !matchedOld.Contains(d)).OrderBy(d => d.DisplayName, StringComparer.OrdinalIgnoreCase))
        {
            var reason = Unsearched(o, newRun, completeNew, "neuen");
            result.Changes.Add(reason is null
                ? new Change(CompareArea.Devices, o.DisplayName, NoTopic, ChangeKind.Removed, o.DisplayName, Note: Describe(o))
                : new Change(CompareArea.Devices, o.DisplayName, NoTopic, ChangeKind.NotComparable, o.DisplayName, Note: reason));
        }
    }

    /// <summary>
    /// Warum ein Gerät, das nur in einem Lauf vorkommt, im anderen (<paramref name="which"/>: „neuen“ oder „früheren“) nicht gesucht
    /// wurde; null, wenn es dort gesucht und nicht gefunden wurde. Gesucht heißt: Adresse in den Bereichen einer vollständigen Suche
    /// (deren Geräteliste lesbar ist) oder die meldende Abfrage hat ihre Liste vollständig gelesen.
    /// </summary>
    private static string? Unsearched(Device d, RunData other, HashSet<string> complete, string which)
    {
        if (d.Reporters.Any(complete.Contains)) return null;
        if (d.Addresses.Count == 0)
            return d.Origins.Count > 0
                ? $"nur unter einer lokalen Adresse (z. B. 127.0.0.1) gelesen und im {which} Lauf nicht unter demselben Namen gefunden"
                : $"die meldende Abfrage (z. B. vCenter) wurde im {which} Lauf nicht vollständig gelesen";
        if (!other.TargetsKnown) return $"die Geräteliste des {which} Laufs (targets.json) fehlt oder ist nicht lesbar";
        var scope = d.Addresses.Select(a => DeviceFacts.InScope(a, other.Side)).ToList();
        if (scope.Contains(true)) return null;
        return scope.All(s => s is null)
            ? $"im {which} Lauf gab es keine vollständige Gerätesuche"
            : $"liegt außerhalb des Suchbereichs des {which} Laufs";
    }

    private static string Describe(Device d) =>
        string.Join("; ", new[]
        {
            d.AddressText is { Length: > 0 } a ? a : null,
            d.Macs.FirstOrDefault() is { } mac ? "MAC " + string.Join("-", Enumerable.Range(0, 6).Select(i => mac.Substring(i * 2, 2))) : null,
            d.Kind is { Length: > 0 } kind && kind != TargetFacts.KindLabel(TargetKind.Unknown) ? kind : null,
            d.Problem is { } p ? $"nicht gelesen: {p}" : null,
        }.OfType<string>());

    // ---------- Einträge (AD, Firewall-Regeln) ----------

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
                        Note: $"im früheren Lauf nicht enthalten; {Count(n.Items.Count)}"));
                continue;
            }
            if (o.Items is null && n.Items is null) continue;
            if (o.Items is null || n.Items is null)
            {
                result.Changes.Add(new Change(n.Area, n.Title, n.Topic, ChangeKind.NotComparable, n.Topic,
                    Note: o.Items is null ? $"im früheren Lauf {o.Unread}" : $"im neuen Lauf {n.Unread}"));
                continue;
            }
            if (o.Schema != n.Schema)
            {
                result.Changes.Add(new Change(n.Area, n.Title, n.Topic, ChangeKind.NotComparable, n.Topic,
                    Note: $"Datenformat geändert (Version {o.Schema} → {n.Schema}), bitte beide Läufe mit derselben Programmversion auswerten"));
                continue;
            }
            CompareItems(o, n, result);
        }
        foreach (var o in olds.Where(o => !newById.ContainsKey(Id(o)) && o.Items is not null))
            result.Changes.Add(new Change(o.Area, o.Title, o.Topic, ChangeKind.NotComparable, o.Topic, Note: "im neuen Lauf nicht abgefragt"));
    }

    private static string Count(int n) => n == 1 ? "1 Eintrag" : $"{n} Einträge";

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
        // Reihenfolge: Regeln, die gegenüber den übrigen gemeinsamen Regeln die Stelle gewechselt haben.
        var common = o.Items!.Select(i => i.Key).Where(newItems.ContainsKey).Distinct().ToList();
        var commonNew = n.Items!.Select(i => i.Key).Where(oldItems.ContainsKey).Distinct().ToList();
        if (ConfigDiff.Script(common, commonNew) is not { } edits)
        {
            // Ohne kürzeste Folge lässt sich nicht sagen, welche Regeln verschoben sind: ausdrücklich nennen statt still nichts.
            result.Changes.Add(new Change(n.Area, n.Title, n.Topic, ChangeKind.NotComparable, "Reihenfolge",
                Note: "Reihenfolge der Regeln nicht verglichen (zu viele Verschiebungen)"));
            return;
        }
        var oldPos = o.Items!.Select((i, idx) => (i.Key, idx)).GroupBy(x => x.Key).ToDictionary(g => g.Key, g => g.First().idx + 1);
        var newPos = n.Items!.Select((i, idx) => (i.Key, idx)).GroupBy(x => x.Key).ToDictionary(g => g.Key, g => g.First().idx + 1);
        foreach (var e in edits.Where(e => !e.Removed))
        {
            var key = commonNew[e.Index];
            result.Changes.Add(new Change(n.Area, n.Title, n.Topic, ChangeKind.Moved, newItems[key].Label, "Position",
                oldPos[key].ToString(De), newPos[key].ToString(De)));
        }
    }

    /// <summary>Einträge nach Schlüssel; doppelte Schlüssel (sollte es nicht geben) zählen einmal.</summary>
    private static Dictionary<string, FactItem> Unique(IReadOnlyList<FactItem> items) =>
        items.GroupBy(i => i.Key, StringComparer.Ordinal).ToDictionary(g => g.Key, g => g.First(), StringComparer.Ordinal);

    private static string Summary(IReadOnlyDictionary<string, string> values) =>
        string.Join("; ", values.Where(v => v.Value.Length > 0).Select(v => $"{v.Key}: {v.Value}"));

    // ---------- Gerätekonfigurationen ----------

    private static void CompareConfigs(IReadOnlyList<CollectorOutput> olds, IReadOnlyList<CollectorOutput> news, RunComparison result, CancellationToken ct)
    {
        static Dictionary<string, CollectorOutput> ByTarget(IEnumerable<CollectorOutput> outputs) =>
            outputs.Where(o => o.Collector == "netcli" && o.Status != CollectStatus.Covered)
                .GroupBy(o => o.Target, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
        static string? Config(CollectorOutput o) =>
            o.Data["netcli"]?["config"]?["text"] is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;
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
                    result.Changes.Add(new Change(CompareArea.Config, title, NoTopic, ChangeKind.FirstRead, title, Note: "im früheren Lauf nicht enthalten"));
                continue;
            }
            var (before, after) = (Config(o), Config(n));
            if (before is null && after is null) continue;
            if (before is null || after is null)
            {
                result.Changes.Add(new Change(CompareArea.Config, title, NoTopic, ChangeKind.NotComparable, title,
                    Note: before is null ? $"im früheren Lauf nicht gelesen ({FactGroups.Reason(o)})" : $"im neuen Lauf nicht gelesen ({FactGroups.Reason(n)})"));
                continue;
            }
            // Ohne volle Rechte zeigt das Gerät nur einen Teil der Konfiguration; der Unterschied wäre kein geänderter Inhalt.
            // Fehlt die Angabe in einem Lauf (ältere Rohdaten), lässt sich das nicht beurteilen: dann vergleichen.
            if (Privileged(o) is { } po && Privileged(n) is { } pn && po != pn)
            {
                result.Changes.Add(new Change(CompareArea.Config, title, NoTopic, ChangeKind.NotComparable, title,
                    Note: "in den Läufen mit unterschiedlichen Rechten gelesen (privilegiert / nicht privilegiert)"));
                continue;
            }
            if (ConfigDiff.Compare(title, before, after, ct) is { } change) result.Configs.Add(change);
        }
        foreach (var (target, o) in oldBy.Where(x => !newBy.ContainsKey(x.Key) && Config(x.Value) is not null))
        {
            var title = $"{DocumentBuilder.NetCliName(o)} ({target})";
            result.Changes.Add(new Change(CompareArea.Config, title, NoTopic, ChangeKind.NotComparable, title, Note: "im neuen Lauf nicht abgefragt"));
        }
    }
}
