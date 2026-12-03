using System.Text.Json.Nodes;
using ItDoku.Core.Model;
using static ItDoku.Report.Fmt;

namespace ItDoku.Report;

/// <summary>Kapitel Virtualisierung (Proxmox VE): je Cluster bzw. Einzelknoten ein Abschnitt.</summary>
public static partial class DocumentBuilder
{
    private static Section? ProxmoxSection(IReadOnlyList<CollectorOutput> outputs, IReadOnlyList<CollectorOutput> windows)
    {
        var all = outputs.Where(o => o.Collector == "proxmox").ToList();
        if (all.Count == 0) return null;
        var section = new Section("Virtualisierung (Proxmox VE)");
        // Derselbe Cluster kann zweimal Daten haben (ein Auftrag lief ins Zeitlimit, ein anderer las danach vollständig):
        // je Identität nur der beste Stand.
        var read = all.Where(o => Field(o.Data["proxmox"], "nodes") is not null)
            .GroupBy(o => Str(o.Data["proxmox"], "identity") ?? o.Target, StringComparer.OrdinalIgnoreCase)
            // Bei gleichem Stand der Blick eines Knotens mit Quorum (ein abgetrennter sieht die übrigen als offline).
            .Select(g => g.OrderBy(o => o.Status switch { CollectStatus.Ok => 0, CollectStatus.Partial => 1, _ => 2 })
                .ThenBy(o => Bool(Field(o.Data["proxmox"], "cluster"), "quorate") == false ? 1 : 0).First())
            .OrderBy(o => SourceTitleProxmox(o), StringComparer.OrdinalIgnoreCase).ToList();
        // Gleich benannte Cluster (oder Einzelserver): Titel um die gelesene Adresse ergänzen.
        var duplicateTitles = read.GroupBy(o => SourceTitleProxmox(o), StringComparer.OrdinalIgnoreCase).Where(g => g.Count() > 1)
            .Select(g => g.Key).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var clusters = read.Count(o => Field(o.Data["proxmox"], "cluster") is JsonObject);
        var single = read.Count - clusters;
        section.Paragraph(read.Count == 0
            ? "Proxmox VE konnte an keinem Server gelesen werden."
            : string.Join(", ", new[]
            {
                clusters switch { 0 => null, 1 => "1 Cluster", _ => $"{clusters} Cluster" },
                single switch { 0 => null, 1 => "1 einzelner Server", _ => $"{single} einzelne Server" },
            }.Where(x => x is not null)) + " gelesen.");

        // Welche Knoten über einen anderen dokumentiert sind, steht hier offen: Das beruht auf Angaben der Server.
        var covered = all.Where(o => o.Status == CollectStatus.Covered).Select(o => o.HostName ?? o.Target)
            .Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase).ToList();
        if (covered.Count > 0)
            section.Paragraph($"Über einen anderen Proxmox-Knoten dokumentiert (gleicher Cluster bzw. gleicher Server, siehe Protokoll): {string.Join(", ", covered)}.");

        foreach (var o in read)
        {
            var title = SourceTitleProxmox(o);
            AddProxmoxSource(section.Sub(duplicateTitles.Contains(title) ? $"{title} ({o.Target})" : title), o, windows);
        }

        // Knoten, die über ihren Cluster dokumentiert sind, sind kein Hinweis.
        var messages = all.Where(o => o.Status != CollectStatus.Covered && o.Errors.Count + o.Warnings.Count > 0).ToList();
        if (messages.Count > 0)
            section.Sub("Hinweise zur Abfrage").Table(["System", "Hinweis"],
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
            ("Knoten", Rows(px, "nodes").Count().ToString(De)),
            ("Quorum", cluster is JsonObject ? YesNo(Bool(cluster, "quorate")) : null),
            ("Gelesen über", $"{o.Target}{(Str(px["about"], "readVia") is { } via ? $" (Knoten {via})" : "")}"),
            ("Abgefragt", DateTimeText(o.CollectedAt)),
            ("Ceph", Str(px["ceph"], "health")));
        if (Bool(px, "truncated") == true)
            s.Note("Sehr viele VMs und Container: Konfiguration und Snapshots wurden nur für einen Teil gelesen (siehe Hinweise zur Abfrage).");

        var hints = ProxmoxHints(px).ToList();
        if (hints.Count > 0) s.Note("Auffällig: " + string.Join("; ", hints) + ".");

        AddIfFilled(s, "Knoten", sub => sub.Table(["Knoten", "IP-Adresse", "CPU", "RAM", "Version", "Kernel", "Subscription", "Zustand"],
            Rows(px, "nodes").OrderBy(n => Str(n, "name"), StringComparer.OrdinalIgnoreCase).Select(n => (IReadOnlyList<string>)
            [
                Str(n, "name") ?? "", Str(n, "ip") ?? "", CpuText(n) is { Length: > 0 } cpu ? cpu : Num(n, "maxcpu")?.ToString("0", De) ?? "",
                Bytes(Num(n, "memoryBytes")), PveVersion(Str(n, "pveVersion")), Str(n, "kernel") ?? "", SubscriptionText(n["subscription"]),
                Bool(n, "online") == false ? "offline" : "online",
            ])));

        AddIfFilled(s, "Storage", sub => sub.Table(["Storage", "Typ", "Knoten", "Inhalt", "Kapazität", "Frei", "Frei %", "Zustand"],
            StorageEntries(px).Select(e => (IReadOnlyList<string>)
            [
                Str(e.Entry, "name") ?? "", Str(e.Entry, "type") ?? "",
                e.Shared ? $"geteilt ({e.NodeCount} Knoten)" : Str(e.Entry, "node") ?? "",
                Str(e.Entry, "content") ?? "",
                Bytes(Num(e.Entry, "capacityBytes")), Bytes(Free(e.Entry)), Percent(Free(e.Entry), Num(e.Entry, "capacityBytes")),
                StorageState(Str(e.Entry, "status")),
            ])));

        AddIfFilled(s, "Netzwerk", sub => sub.Table(["Knoten", "Schnittstelle", "Art", "Ports / Mitglieder", "VLAN", "Adresse", "Gateway", "Aktiv", "Kommentar"],
            Rows(px, "nodes").SelectMany(n => Rows(n, "network").Select(i => (IReadOnlyList<string>)
            [
                Str(n, "name") ?? "", Str(i, "iface") ?? "", Str(i, "type") ?? "",
                MembersText(i),
                Num(i, "vlanId")?.ToString("0", De) ?? (Bool(i, "vlanAware") == true ? "VLAN-fähig" : ""),
                string.Join(", ", new[] { Str(i, "cidr"), Str(i, "cidr6") }.Where(x => x is not null)), Str(i, "gateway") ?? "",
                // Proxmox lässt „active“ bei inaktiven Schnittstellen weg.
                YesNo(Bool(i, "active") ?? false), Str(i, "comment") ?? "",
            ]))));

        AddIfFilled(s, "VMs und Container", sub => sub.Table(["ID", "Name", "Art", "Zustand", "Knoten", "Betriebssystem", "vCPU", "RAM", "Platten", "Netzwerk", "HA", "Windows-Server"],
            Rows(px, "guests").Select(g => (IReadOnlyList<string>)
            [
                Num(g, "vmid")?.ToString("0", De) ?? "", Str(g, "name") ?? "",
                (Str(g, "kind") == "lxc" ? "Container" : "VM") + (Bool(g, "template") == true ? " (Vorlage)" : ""),
                GuestState(Str(g, "status")), Str(g, "node") ?? "", Str(g, "osType") ?? "",
                Num(g, "vcpu")?.ToString("0", De) ?? "", Bytes(Num(g, "memoryBytes")),
                // Ohne CD-Laufwerke, EFI- und TPM-Speicher (wenige KB, keine Datenplatten); scsi2 vor scsi10.
                string.Join(", ", Rows(g, "disks").Where(d => Str(d, "media") != "cdrom" && Str(d, "key") is { } k && !k.StartsWith("efidisk", StringComparison.Ordinal) && !k.StartsWith("tpmstate", StringComparison.Ordinal))
                    .OrderBy(d => DiskOrder(Str(d, "key")))
                    .Select(d => $"{Str(d, "key")} {Str(d, "size")}{(Str(d, "storage") is { } st ? $" ({st})" : "")}".Trim())),
                string.Join(", ", Rows(g, "nics").Select(n => Str(n, "bridge") is { } br ? br + (Str(n, "vlan") is { } v ? $" VLAN {v}" : "") : "")
                    .Where(x => x.Length > 0)),
                Str(g, "haState") ?? "", WindowsServerOf(Str(g, "name"), Rows(g, "ips").Select(i => i.ToString()), windows) ?? "",
            ])));

        AddIfFilled(s, "Snapshots", sub => sub.Table(["Gast", "Snapshot", "Erstellt", "Alter", "Mit RAM", "Beschreibung"],
            Rows(px, "guests").SelectMany(g => Rows(g, "snapshots").Select(sn => (Guest: g, Snapshot: sn)))
                .OrderBy(x => Date(x.Snapshot, "created") ?? DateTimeOffset.MaxValue)
                .Select(x => (IReadOnlyList<string>)
                [
                    GuestLabel(x.Guest), Str(x.Snapshot, "name") ?? "", DateTimeText(Date(x.Snapshot, "created")),
                    // Alter zum Zeitpunkt des Lesens, wie bei vSphere und Hyper-V.
                    Date(x.Snapshot, "created") is { } created ? AgeText(o.CollectedAt - created) : "",
                    YesNo(Bool(x.Snapshot, "withMemory")), Str(x.Snapshot, "description") ?? "",
                ])));

        // Notizen sind Freitext aus Proxmox; sie stehen hier, wie sie dort gepflegt sind.
        AddIfFilled(s, "Notizen zu VMs und Containern", sub => sub.Table(["Gast", "Notiz"],
            Rows(px, "guests").Where(g => !string.IsNullOrWhiteSpace(Str(g, "description")))
                .Select(g => (IReadOnlyList<string>)[GuestLabel(g), Str(g, "description")!])));

        AddIfFilled(s, "Sicherungsjobs", sub => sub.Table(["Job", "Aktiv", "Zeitplan", "Ziel", "Auswahl", "Modus", "Aufbewahrung", "Kommentar"],
            Rows(px, "backupJobs").Select(b => (IReadOnlyList<string>)
            [
                Str(b, "id") ?? "", YesNo(Bool(b, "enabled")), Str(b, "schedule") ?? "", Str(b, "storage") ?? "", BackupSelection(b),
                Str(b, "mode") ?? "", Str(b, "retention") ?? "", Str(b, "comment") ?? "",
            ])));

        AddIfFilled(s, "Replikation", sub => sub.Table(["Job", "Gast", "Ziel-Knoten", "Zeitplan", "Aktiv"],
            Rows(px, "replication").Select(r => (IReadOnlyList<string>)
            [
                Str(r, "id") ?? "", Num(r, "guest")?.ToString("0", De) ?? "", Str(r, "target") ?? "", Str(r, "schedule") ?? "",
                YesNo(Bool(r, "disabled") is { } d ? !d : null),
            ])));
    }

    /// <summary>Nur eindeutige Fälle (wie bei vSphere); fehlende Subscription ist bei Proxmox üblich und kein Hinweis.</summary>
    private static IEnumerable<string> ProxmoxHints(JsonNode px)
    {
        if (px["cluster"] is JsonObject c && Bool(c, "quorate") == false) yield return $"Cluster {Str(c, "name")} ohne Quorum";
        foreach (var n in Rows(px, "nodes"))
        {
            if (Bool(n, "online") == false) yield return $"Knoten {Str(n, "name")} offline";
            if (Str(n["subscription"], "status") is "expired" or "invalid" or "suspended" && SubscriptionText(n["subscription"]) is var text)
                yield return $"Subscription von {Str(n, "name")}: {text}";
        }
        // Ein ausgefallener Knoten meldet seine Storages als „unknown“: Das ist schon „Knoten offline“, kein eigener Hinweis.
        // Geteilte Storages je Knoten prüfen: Hängt der Mount nur auf einem erreichbaren Knoten, ist das ein Befund.
        var offline = Rows(px, "nodes").Where(n => Bool(n, "online") == false).Select(n => Str(n, "name")).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var d in Rows(px, "storages").Where(d => !offline.Contains(Str(d, "node")))
                     .Where(d => Str(d, "status") is { } st && st != "available"))
            yield return $"Storage {Str(d, "name")} auf {Str(d, "node")} nicht verfügbar";
        foreach (var (d, shared, _) in StorageEntries(px).Where(e => Str(e.Entry, "status") == "available"))
        {
            var where = shared ? "" : $" auf {Str(d, "node")}";
            if (IsLow(Free(d), Num(d, "capacityBytes"))) yield return $"Storage {Str(d, "name")}{where}: weniger als {LowFreePercent:0} % frei";
        }
        if (Str(px["ceph"], "health") is { } health && health != "HEALTH_OK") yield return $"Ceph meldet {health}";
    }

    /// <summary>Bridge: ihre Ports; Bond: Mitglieder und Modus; VLAN-Schnittstelle: das Gerät darunter.</summary>
    private static string MembersText(JsonNode i)
    {
        if ((Str(i, "bridgePorts") ?? Str(i, "slaves")) is { } members)
            return members + (Str(i, "bondMode") is { } mode ? $" ({mode})" : "");
        return Str(i, "vlanRawDevice") ?? "";
    }

    private static decimal? Free(JsonNode d) => Num(d, "capacityBytes") is { } cap && Num(d, "usedBytes") is { } used ? cap - used : null;

    private static string GuestLabel(JsonNode g) => $"{Num(g, "vmid")?.ToString("0", De)} {Str(g, "name")}".Trim();

    private static string BackupSelection(JsonNode b)
    {
        if (Bool(b, "all") == true) return "alle" + (Str(b, "exclude") is { Length: > 0 } ex ? $" außer {ex}" : "") + (Str(b, "node") is { } n ? $" auf {n}" : "");
        if (Str(b, "pool") is { } pool) return "Pool " + pool;
        return Str(b, "vmid") ?? "";
    }

    /// <summary>
    /// Storages wie im Dokument gezeigt: Geteilte stehen in der Ressourcenliste je Knoten und erscheinen einmal (mit der Zahl
    /// der Knoten, vertreten durch einen verfügbaren Eintrag, falls ein Knoten ihn nicht sieht), lokale je Knoten.
    /// </summary>
    private static IEnumerable<(JsonNode Entry, bool Shared, int NodeCount)> StorageEntries(JsonNode px) =>
        Rows(px, "storages").GroupBy(d => Bool(d, "shared") == true ? Str(d, "name") ?? "" : $"{Str(d, "name")}\u0000{Str(d, "node")}")
            .Select(g => (g.OrderBy(d => Str(d, "status") == "available" ? 0 : 1).First(), Bool(g.First(), "shared") == true, g.Count()));

    // „scsi10“ nach „scsi2“: Art, dann Nummer.
    private static (string, int) DiskOrder(string? key)
    {
        var k = key ?? "";
        var digits = k.Length - k.Reverse().TakeWhile(char.IsAsciiDigit).Count();
        return (k[..digits], int.TryParse(k[digits..], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var n) ? n : -1);
    }

    // „pve-manager/8.2.4/faa83925c9641325“ → „8.2.4“
    private static string PveVersion(string? text) => text?.Split('/') is [_, var v, ..] ? v : text ?? "";

    private static string SubscriptionText(JsonNode? sub)
    {
        if (sub is null) return "";
        var level = Str(sub, "level") switch { "c" => "Community", "b" => "Basic", "s" => "Standard", "p" => "Premium", var l => l };
        var status = Str(sub, "status") switch
        {
            "active" => "aktiv",
            "notfound" => "keine",
            "expired" => "abgelaufen",
            "invalid" => "ungültig",
            "suspended" => "ausgesetzt",
            "new" => "neu, noch nicht geprüft",
            var x => x,
        };
        return string.Join(", ", new[]
        {
            status, string.IsNullOrEmpty(level) ? null : level,
            Str(sub, "nextDueDate") is { Length: > 0 } due ? "bis " + (Date(sub, "nextDueDate") is { } d ? DateText(d) : due) : null,
            Str(sub, "keyEnd"),
        }.Where(x => !string.IsNullOrEmpty(x)));
    }

    private static string GuestState(string? status) => status switch
    {
        "running" => "läuft",
        "stopped" => "aus",
        "paused" => "angehalten",
        "unknown" => "unbekannt",
        _ => status ?? "",
    };

    private static string StorageState(string? status) => status switch
    {
        "available" => "verfügbar",
        "unknown" => "unbekannt",
        null => "",
        var s => s,
    };
}
