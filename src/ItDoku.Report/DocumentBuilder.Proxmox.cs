using System.Text.Json.Nodes;
using ItDoku.Core.Model;
using static ItDoku.Report.Fmt;

namespace ItDoku.Report;

/// <summary>Virtualization chapter (Proxmox VE): one section per cluster or single node.</summary>
public static partial class DocumentBuilder
{
    private static Section? ProxmoxSection(IReadOnlyList<CollectorOutput> outputs, IReadOnlyList<CollectorOutput> windows)
    {
        var all = outputs.Where(o => o.Collector == "proxmox").ToList();
        if (all.Count == 0) return null;
        var section = new Section(Tr("Virtualization (Proxmox VE)"));
        // The same cluster can have data twice (one job hit the time limit, another read completely afterwards):
        // per identity only the best state.
        var read = all.Where(o => Field(o.Data["proxmox"], "nodes") is not null)
            .GroupBy(o => Str(o.Data["proxmox"], "identity") ?? o.Target, StringComparer.OrdinalIgnoreCase)
            // At equal state the view of a node with quorum (a partitioned one sees the others as offline).
            .Select(g => g.OrderBy(o => o.Status switch { CollectStatus.Ok => 0, CollectStatus.Partial => 1, _ => 2 })
                .ThenBy(o => Bool(Field(o.Data["proxmox"], "cluster"), "quorate") == false ? 1 : 0).First())
            .OrderBy(o => SourceTitleProxmox(o), StringComparer.OrdinalIgnoreCase).ToList();
        // Clusters (or single servers) with the same name: add the address read from to the title.
        var duplicateTitles = read.GroupBy(o => SourceTitleProxmox(o), StringComparer.OrdinalIgnoreCase).Where(g => g.Count() > 1)
            .Select(g => g.Key).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var clusters = read.Count(o => Field(o.Data["proxmox"], "cluster") is JsonObject);
        var single = read.Count - clusters;
        section.Paragraph(read.Count == 0
            ? Tr("Proxmox VE could not be read on any server.")
            : ReadText(new[]
            {
                clusters switch { 0 => null, 1 => Tr("1 cluster"), _ => Tr($"{clusters} clusters") },
                single switch { 0 => null, 1 => Tr("1 standalone server"), _ => Tr($"{single} standalone servers") },
            }.OfType<string>()));

        // Which nodes are documented via another one is stated openly here: it rests on information from the servers.
        var covered = all.Where(o => o.Status == CollectStatus.Covered).Select(o => o.HostName ?? o.Target)
            .Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase).ToList();
        if (covered.Count > 0)
            section.Paragraph(Tr($"Documented via another Proxmox node (same cluster or same server, see log): "
                                 + $"{string.Join(", ", covered)}."));

        foreach (var o in read)
        {
            var title = SourceTitleProxmox(o);
            AddProxmoxSource(section.Sub(duplicateTitles.Contains(title) ? $"{title} ({o.Target})" : title), o, windows);
        }

        // Nodes documented via their cluster are not a note.
        var messages = all.Where(o => o.Status != CollectStatus.Covered && o.Errors.Count + o.Warnings.Count > 0).ToList();
        if (messages.Count > 0)
            section.Sub(Tr("Query notes")).Table(["System", Tr("Note")],
                messages.Select(o => (IReadOnlyList<string>)[o.HostName ?? o.Target, string.Join("; ", o.Errors.Concat(o.Warnings))]));
        return section;
    }

    private static string SourceTitleProxmox(CollectorOutput o) =>
        Str(Field(o.Data["proxmox"], "cluster"), "name") is { } cluster ? $"Cluster {cluster}" : "Proxmox " + (o.HostName ?? o.Target);

    private static void AddProxmoxSource(Section s, CollectorOutput o, IReadOnlyList<CollectorOutput> windows)
    {
        var px = o.Data["proxmox"]!;
        var cluster = px["cluster"];
        s.KeyValues(
            ("Version", Str(px["about"], "version")),
            ("Cluster", Str(cluster, "name")),
            (Tr("Node"), Rows(px, "nodes").Count().ToString(Texts.Culture)),
            ("Quorum", cluster is JsonObject ? YesNo(Bool(cluster, "quorate")) : null),
            (Tr("Read via"), $"{o.Target}{(Str(px["about"], "readVia") is { } via ? Tr($" (node {via})") : "")}"),
            (Tr("Queried"), DateTimeText(o.CollectedAt)),
            ("Ceph", Str(px["ceph"], "health")));
        if (Bool(px, "truncated") == true)
            s.Note(Tr("Very many VMs and containers: configuration and snapshots were read for only some of them (see notes on the "
                      + "query)."));

        var hints = ProxmoxHints(px).ToList();
        if (hints.Count > 0) s.Note(Tr($"Notable: {string.Join("; ", hints)}."));

        AddIfFilled(s, Tr("Node"), sub => sub.Table([Tr("Node"), Tr("IP address"), "CPU", "RAM", "Version", "Kernel", "Subscription", Tr("State")],
            Rows(px, "nodes").OrderBy(n => Str(n, "name"), StringComparer.OrdinalIgnoreCase).Select(n => (IReadOnlyList<string>)
            [
                Str(n, "name") ?? "", Str(n, "ip") ?? "", CpuText(n) is { Length: > 0 } cpu ? cpu : Num(n, "maxcpu")?.ToString("0", Texts.Culture) ?? "",
                Bytes(Num(n, "memoryBytes")), PveVersion(Str(n, "pveVersion")), Str(n, "kernel") ?? "", SubscriptionText(n["subscription"]),
                Bool(n, "online") == false ? "offline" : "online",
            ])));

        AddIfFilled(s, "Storage", sub => sub.Table(["Storage", Tr("Type"), Tr("Node"), Tr("Content"), Tr("Capacity"), Tr("Free"), Tr("Free %"), Tr("State")],
            StorageEntries(px).Select(e => (IReadOnlyList<string>)
            [
                Str(e.Entry, "name") ?? "", Str(e.Entry, "type") ?? "",
                e.Shared ? Tr($"shared ({e.NodeCount} nodes)") : Str(e.Entry, "node") ?? "",
                Str(e.Entry, "content") ?? "",
                Bytes(Num(e.Entry, "capacityBytes")), Bytes(Free(e.Entry)), Percent(Free(e.Entry), Num(e.Entry, "capacityBytes")),
                StorageState(Str(e.Entry, "status")),
            ])));

        AddIfFilled(s, Tr("Network"), sub => sub.Table([Tr("Node"), Tr("Interface"), Tr("Kind"), Tr("Ports / members"), "VLAN", Tr("Address"), "Gateway", Tr("Active"), Tr("Comment")],
            Rows(px, "nodes").SelectMany(n => Rows(n, "network").Select(i => (IReadOnlyList<string>)
            [
                Str(n, "name") ?? "", Str(i, "iface") ?? "", Str(i, "type") ?? "",
                MembersText(i),
                Num(i, "vlanId")?.ToString("0", Texts.Culture) ?? (Bool(i, "vlanAware") == true ? Tr("VLAN-aware") : ""),
                string.Join(", ", new[] { Str(i, "cidr"), Str(i, "cidr6") }.Where(x => x is not null)), Str(i, "gateway") ?? "",
                // Proxmox omits "active" for inactive interfaces.
                YesNo(Bool(i, "active") ?? false), Str(i, "comment") ?? "",
            ]))));

        AddIfFilled(s, Tr("VMs and containers"), sub => sub.Table(["ID", "Name", Tr("Kind"), Tr("State"), Tr("Node"), Tr("Operating system"), "vCPU", "RAM", Tr("Virtual disks"), Tr("Network"), "HA", Tr("Windows servers")],
            Rows(px, "guests").Select(g => (IReadOnlyList<string>)
            [
                Num(g, "vmid")?.ToString("0", Texts.Culture) ?? "", Str(g, "name") ?? "",
                (Str(g, "kind") == "lxc" ? "Container" : "VM") + (Bool(g, "template") == true ? Tr(" (template)") : ""),
                GuestState(Str(g, "status")), Str(g, "node") ?? "", Str(g, "osType") ?? "",
                Num(g, "vcpu")?.ToString("0", Texts.Culture) ?? "", Bytes(Num(g, "memoryBytes")),
                // Without CD drives, EFI and TPM storage (a few KB, not data disks); scsi2 before scsi10.
                string.Join(", ", Rows(g, "disks").Where(d => Str(d, "media") != "cdrom" && Str(d, "key") is { } k && !k.StartsWith("efidisk", StringComparison.Ordinal) && !k.StartsWith("tpmstate", StringComparison.Ordinal))
                    .OrderBy(d => DiskOrder(Str(d, "key")))
                    .Select(d => $"{Str(d, "key")} {Str(d, "size")}{(Str(d, "storage") is { } st ? $" ({st})" : "")}".Trim())),
                string.Join(", ", Rows(g, "nics").Select(n => Str(n, "bridge") is { } br ? br + (Str(n, "vlan") is { } v ? $" VLAN {v}" : "") : "")
                    .Where(x => x.Length > 0)),
                Str(g, "haState") ?? "", WindowsServerOf(Str(g, "name"), Rows(g, "ips").Select(i => i.ToString()), windows) ?? "",
            ])));

        AddIfFilled(s, "Snapshots", sub => sub.Table([Tr("Guest"), "Snapshot", Tr("Created"), Tr("Age"), Tr("With RAM"), Tr("Description")],
            Rows(px, "guests").SelectMany(g => Rows(g, "snapshots").Select(sn => (Guest: g, Snapshot: sn)))
                .OrderBy(x => Date(x.Snapshot, "created") ?? DateTimeOffset.MaxValue)
                .Select(x => (IReadOnlyList<string>)
                [
                    GuestLabel(x.Guest), Str(x.Snapshot, "name") ?? "", DateTimeText(Date(x.Snapshot, "created")),
                    // Age at the time of reading, as with vSphere and Hyper-V.
                    Date(x.Snapshot, "created") is { } created ? AgeText(o.CollectedAt - created) : "",
                    YesNo(Bool(x.Snapshot, "withMemory")), Str(x.Snapshot, "description") ?? "",
                ])));

        // Notes are free text from Proxmox; they appear here as they are maintained there.
        AddIfFilled(s, Tr("Notes on VMs and containers"), sub => sub.Table([Tr("Guest"), Tr("Note text")],
            Rows(px, "guests").Where(g => !string.IsNullOrWhiteSpace(Str(g, "description")))
                .Select(g => (IReadOnlyList<string>)[GuestLabel(g), Str(g, "description")!])));

        AddIfFilled(s, Tr("Backup jobs"), sub => sub.Table(["Job", Tr("Active"), Tr("Schedule"), Tr("Target"), Tr("Selection"), Tr("Mode"), Tr("Retention"), Tr("Comment")],
            Rows(px, "backupJobs").Select(b => (IReadOnlyList<string>)
            [
                Str(b, "id") ?? "", YesNo(Bool(b, "enabled")), Str(b, "schedule") ?? "", Str(b, "storage") ?? "", BackupSelection(b),
                Str(b, "mode") ?? "", Str(b, "retention") ?? "", Str(b, "comment") ?? "",
            ])));

        AddIfFilled(s, Tr("Replication"), sub => sub.Table(["Job", Tr("Guest"), Tr("Target node"), Tr("Schedule"), Tr("Active")],
            Rows(px, "replication").Select(r => (IReadOnlyList<string>)
            [
                Str(r, "id") ?? "", Num(r, "guest")?.ToString("0", Texts.Culture) ?? "", Str(r, "target") ?? "", Str(r, "schedule") ?? "",
                YesNo(Bool(r, "disabled") is { } d ? !d : null),
            ])));
    }

    /// <summary>Only unambiguous cases (as with vSphere); a missing subscription is common with Proxmox and not a
    /// note.</summary>
    private static IEnumerable<string> ProxmoxHints(JsonNode px)
    {
        if (px["cluster"] is JsonObject c && Bool(c, "quorate") == false) yield return Tr($"Cluster {Str(c, "name")} without quorum");
        foreach (var n in Rows(px, "nodes"))
        {
            if (Bool(n, "online") == false) yield return Tr($"Node {Str(n, "name")} offline");
            if (Str(n["subscription"], "status") is "expired" or "invalid" or "suspended" && SubscriptionText(n["subscription"]) is var text)
                yield return Tr($"Subscription of {Str(n, "name")}: {text}");
        }
        // A failed node reports its storages as "unknown": that is already "node offline", not a separate note.
        // Check shared storages per node: if the mount is stuck only on a reachable node, that is a finding.
        var offline = Rows(px, "nodes").Where(n => Bool(n, "online") == false).Select(n => Str(n, "name")).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var d in Rows(px, "storages").Where(d => !offline.Contains(Str(d, "node")))
                     .Where(d => Str(d, "status") is { } st && st != "available"))
            yield return Tr($"Storage {Str(d, "name")} on {Str(d, "node")} not available");
        foreach (var (d, shared, _) in StorageEntries(px).Where(e => Str(e.Entry, "status") == "available"))
        {
            var where = shared ? "" : Tr($" on {Str(d, "node")}");
            if (IsLow(Free(d), Num(d, "capacityBytes"))) yield return Tr($"Storage {Str(d, "name")}{where}: less than "
                                                                         + $"{LowFreePercent:0}% free");
        }
        if (Str(px["ceph"], "health") is { } health && health != "HEALTH_OK") yield return Tr($"Ceph reports {health}");
    }

    /// <summary>Bridge: its ports; bond: members and mode; VLAN interface: the device below.</summary>
    private static string MembersText(JsonNode i)
    {
        if ((Str(i, "bridgePorts") ?? Str(i, "slaves")) is { } members)
            return members + (Str(i, "bondMode") is { } mode ? $" ({mode})" : "");
        return Str(i, "vlanRawDevice") ?? "";
    }

    private static decimal? Free(JsonNode d) => Num(d, "capacityBytes") is { } cap && Num(d, "usedBytes") is { } used ? cap - used : null;

    private static string GuestLabel(JsonNode g) => $"{Num(g, "vmid")?.ToString("0", Texts.Culture)} {Str(g, "name")}".Trim();

    private static string BackupSelection(JsonNode b)
    {
        if (Bool(b, "all") == true) return Tr("all") + (Str(b, "exclude") is { Length: > 0 } ex ? Tr($" except {ex}") : "") + (Str(b, "node") is { } n ? Tr($" on {n}") : "");
        if (Str(b, "pool") is { } pool) return "Pool " + pool;
        return Str(b, "vmid") ?? "";
    }

    /// <summary>
    /// Storages as shown in the document: shared ones are in the resource list per node and appear once (with the number
    /// of nodes, represented by an available entry if one node does not see it), local ones per node.
    /// </summary>
    private static IEnumerable<(JsonNode Entry, bool Shared, int NodeCount)> StorageEntries(JsonNode px) =>
        Rows(px, "storages").GroupBy(d => Bool(d, "shared") == true ? Str(d, "name") ?? "" : $"{Str(d, "name")}\u0000{Str(d, "node")}")
            .Select(g => (g.OrderBy(d => Str(d, "status") == "available" ? 0 : 1).First(), Bool(g.First(), "shared") == true, g.Count()));

    // "scsi10" after "scsi2": kind, then number.
    private static (string, int) DiskOrder(string? key)
    {
        var k = key ?? "";
        var digits = k.Length - k.Reverse().TakeWhile(char.IsAsciiDigit).Count();
        return (k[..digits], int.TryParse(k[digits..], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var n) ? n : -1);
    }

    // "pve-manager/8.2.4/faa83925c9641325" → "8.2.4"
    private static string PveVersion(string? text) => text?.Split('/') is [_, var v, ..] ? v : text ?? "";

    private static string SubscriptionText(JsonNode? sub)
    {
        if (sub is null) return "";
        var level = Str(sub, "level") switch { "c" => "Community", "b" => "Basic", "s" => "Standard", "p" => "Premium", var l => l };
        var status = Str(sub, "status") switch
        {
            "active" => Tr("active"),
            "notfound" => Tr("none"),
            "expired" => Tr("expired"),
            "invalid" => Tr("invalid"),
            "suspended" => Tr("suspended"),
            "new" => Tr("new, not yet checked"),
            var x => x,
        };
        return string.Join(", ", new[]
        {
            status, string.IsNullOrEmpty(level) ? null : level,
            Str(sub, "nextDueDate") is { Length: > 0 } due ? Tr($"until {(Date(sub, "nextDueDate") is { } d ? DateText(d) : due)}") : null,
            Str(sub, "keyEnd"),
        }.Where(x => !string.IsNullOrEmpty(x)));
    }

    private static string GuestState(string? status) => status switch
    {
        "running" => Tr("running"),
        "stopped" => Tr("off"),
        "paused" => Tr("paused"),
        "unknown" => Tr("unknown"),
        _ => status ?? "",
    };

    private static string StorageState(string? status) => status switch
    {
        "available" => Tr("available"),
        "unknown" => Tr("unknown"),
        null => "",
        var s => s,
    };
}
