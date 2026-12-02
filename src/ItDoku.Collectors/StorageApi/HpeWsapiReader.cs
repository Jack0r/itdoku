using System.Text.Json;
using System.Text.Json.Nodes;
using ItDoku.Collectors.Engine;
using ItDoku.Transports.Http;
using static ItDoku.Collectors.StorageApi.StorageJson;

namespace ItDoku.Collectors.StorageApi;

/// <summary>
/// HPE 3PAR, Primera und Alletra 9000/MP über WSAPI v1 ins Modell der Speichersysteme: System (Version, Knoten online, Kapazität,
/// Lizenzen), CPGs, Volumes (nur Basis-Volumes, Snapshots gezählt), Hosts mit Initiatoren, Host-Sets, LUN-Zuordnungen (VLUN-Vorlagen),
/// Ports, Laufwerke, Remote Copy, Konten und Ereignisse der letzten 24 Stunden. Übernommen werden nur benannte Felder (WSAPI kennt
/// keine Feldauswahl; die CHAP-Geheimnisse der Hosts liest der Leser nie). WSAPI v1 meldet keinen Zustand von Knoten, Gehäusen,
/// Netzteilen oder Lüftern: ein „OK“ gibt es deshalb nicht. Werte und Nummern nach den HPE-Handbüchern; an einem echten System
/// ist nichts geprüft.
/// </summary>
internal static class HpeWsapiReader
{
    private static readonly string[] ListKeys =
    [
        "pools", "volumes", "hosts", "hostSets", "mappings", "ports", "disks", "replication", "rcTargets", "rcLinks", "accounts", "licenses", "events",
    ];

    /// <summary>So viele Ereignisse kommen höchstens ins Dokument (die neuesten).</summary>
    internal const int MaxEvents = 50;

    private const long MiB = 1024 * 1024;

    public static async Task ReadAsync(CollectContext ctx, SafeHpeApi api, StorageApiPlatform platform, int port, CancellationToken ct)
    {
        var data = new JsonObject { ["system"] = new JsonObject() };
        foreach (var list in ListKeys) data[list] = new JsonArray();
        var system = data["system"]!.AsObject();

        // Erkennung und Anmeldung außerhalb eines Abschnitts: Ein fremder Dienst oder eine Ablehnung beendet den Auftrag.
        ctx.Step("Erkennen (ohne Kennwort)");
        await api.IdentifyAsync(ct).ConfigureAwait(false);
        ctx.Step("Anmelden");
        await api.LoginAsync(ct).ConfigureAwait(false);
        ctx.MarkLoginAccepted();

        // complete: false bei Listen, die bewusst nur einen Ausschnitt zeigen (Ereignisse). quiet: ein fehlender Abschnitt, der
        // nur Hilfsdaten liefert (Persona-Namen), ist keinen Hinweis wert.
        async Task Read(string what, string request, Action<JsonElement> map, bool complete = true, bool quiet = false)
        {
            await ctx.SectionAsync($"{what} lesen", async () =>
            {
                if (api.Stopped) return;
                var reply = await api.GetAsync(request, ct).ConfigureAwait(false);
                if (reply.Problem is { } problem)
                {
                    // Ohne Lizenz (z. B. Remote Copy) fehlt nichts, was es gäbe: kein Teilergebnis.
                    if (problem == SafeHpeApi.UnlicensedProblem)
                    {
                        SetText(system, "unlicensed", Join(", ", Str(system, "unlicensed"), what));
                        return;
                    }
                    if (quiet) return;
                    ctx.Output.Warnings.Add($"{what}: {problem}");
                    ctx.Output.Status = Core.Model.CollectStatus.Partial;
                    return;
                }
                if (reply.Truncated && complete)
                {
                    ctx.Output.Warnings.Add($"{what}: weniger Einträge geliefert als gemeldet; nur die gelieferten übernommen");
                    ctx.Output.Status = Core.Model.CollectStatus.Partial;
                }
                map(reply.Body!.Value);
            }).ConfigureAwait(false);
        }

        await Read("System", StorageApiPolicy.HpeSystem, s => System(data, system, s)).ConfigureAwait(false);
        string? wsapi = api.Version;
        await Read("WSAPI-Konfiguration", StorageApiPolicy.HpeWsapiConfiguration, w => wsapi = Text(w, "version") ?? wsapi, quiet: true).ConfigureAwait(false);
        await Read("CPGs", StorageApiPolicy.HpeCpgs, b => Each(b, c => Add(data, "pools", Cpg(c)))).ConfigureAwait(false);
        var snapshots = 0;
        await Read("Volumes", StorageApiPolicy.HpeVolumes, b => Each(b, v =>
        {
            // Nur Basis-Volumes der Kunden; virtuelle Kopien (Snapshots, copyType 3) nur zählen, Systemvolumes (z. B. für
            // Deduplizierung) weglassen. Physische Kopien (copyType 2) sind eigene, volle Volumes und stehen in der Tabelle.
            if (Long(v, "copyType") == 3)
            {
                snapshots++;
                return;
            }
            if (Bool(v, "policies.system") == true) return;
            Add(data, "volumes", Volume(v));
        })).ConfigureAwait(false);
        if (snapshots > 0) system["snapshots"] = snapshots.ToString(Inv);

        var personas = new Dictionary<long, string>();
        await Read("Host-Personas", StorageApiPolicy.HpeHostPersonas, b => Each(b, p =>
        {
            if ((Long(p, "wsapiAssignedId") ?? Long(p, "id")) is { } id && Text(p, "name") is { } name) personas[id] = name;
        }), quiet: true).ConfigureAwait(false);
        await Read("Hosts", StorageApiPolicy.HpeHosts, b => Each(b, h => Add(data, "hosts", Host(h, personas)))).ConfigureAwait(false);
        await Read("Host-Sets", StorageApiPolicy.HpeHostSets, b => Each(b, h => Add(data, "hostSets", Row(
            ("name", Text(h, "name")), ("domain", Text(h, "domain")), ("members", Strings(h, "setmembers")),
            ("comment", Redacted(h, "comment")))))).ConfigureAwait(false);
        await Read("LUN-Zuordnungen", StorageApiPolicy.HpeVluns, b => Vluns(data, b)).ConfigureAwait(false);
        await Read("Ports", StorageApiPolicy.HpePorts, b => Each(b, p => Add(data, "ports", Port(p)))).ConfigureAwait(false);
        await Read("Laufwerke", StorageApiPolicy.HpeDisks, b => Each(b, d => Add(data, "disks", Disk(d)))).ConfigureAwait(false);

        await Read("Remote Copy", StorageApiPolicy.HpeRemoteCopy, r => SetText(system, "remoteCopy", Join(", ",
            Enum(r, "mode", RcMode), Enum(r, "status", RcStatus)))).ConfigureAwait(false);
        // Ohne Lizenz für Remote Copy liefern auch Ziele, Gruppen und Verbindungen nichts: nicht fragen.
        var rcLicensed = Str(system, "unlicensed") is not { } unlicensed || !unlicensed.Split(", ").Contains("Remote Copy");
        if (rcLicensed) await Read("Remote-Copy-Ziele", StorageApiPolicy.HpeRemoteCopyTargets, b => Each(b, t => Add(data, "rcTargets", Row(
            ("name", Text(t, "name")), ("type", Enum(t, "type", RcTargetType)), ("partner", Text(t, "systemName") ?? Text(t, "remoteName")),
            ("status", Enum(t, "status", RcTargetStatus)), ("quorum", Enum(t, "quorumStatus", QuorumStatus)))))).ConfigureAwait(false);
        if (rcLicensed) await Read("Remote-Copy-Gruppen", StorageApiPolicy.HpeRemoteCopyGroups, b => Each(b, g => RcGroup(data, g))).ConfigureAwait(false);
        if (rcLicensed) await Read("Remote-Copy-Verbindungen", StorageApiPolicy.HpeRemoteCopyLinks, b => Each(b, l => Add(data, "rcLinks", Row(
            ("target", Text(l, "targetName")), ("name", Text(l, "name")), ("address", Text(l, "address")), ("port", PortPos(l, "portPos")),
            ("status", Enum(l, "status", RcLinkStatus)))))).ConfigureAwait(false);

        await Read("Konten", StorageApiPolicy.HpeUsers, b => Each(b, u => Add(data, "accounts", Row(
            ("name", Text(u, "name") ?? Text(u, "username")),
            ("role", string.Join(", ", Items(u, "privileges").Select(p => Join(": ", Text(p, "domain"), Text(p, "role"))).Where(x => x is not null))
                is { Length: > 0 } r ? r : null))))).ConfigureAwait(false);

        var events = new List<JsonElement>();
        await Read("Ereignisse", StorageApiPolicy.HpeEvents, b => Each(b, events.Add), complete: false).ConfigureAwait(false);
        // Nur Fatal, Critical und Major, die neuesten zuerst; gezählt werden alle, gezeigt die neuesten MaxEvents.
        var serious = events.Where(e => Long(e, "severity") is >= 1 and <= 3).ToList();
        if (serious.Count > MaxEvents) data["eventsTotal"] = serious.Count;
        foreach (var e in serious.OrderByDescending(e => Long(e, "timeSecs") ?? 0).ThenByDescending(e => Text(e, "time"), StringComparer.Ordinal).Take(MaxEvents))
            Add(data, "events", Row(("time", Text(e, "time")), ("severity", Enum(e, "severity", Severity)),
                ("node", Join(" ", Enum(e, "resource", Resource), Text(e, "resourceName"))), ("text", Redacted(e, "description"))));

        var problems = Problems(data, system);
        data["problems"] = problems;
        // Nie „OK“: WSAPI v1 meldet keinen Zustand der Hardware (Knoten, Gehäuse, Netzteile, Lüfter, Batterien).
        SetText(system, "health", problems.Count > 0 ? "Probleme gemeldet" : null);

        data["platform"] = platform.Id;
        data["vendor"] = platform.Vendor;
        data["family"] = platform.Family;
        data["port"] = port;
        data["detectedBy"] = "Projektliste";
        data["api"] = "HPE WSAPI" + (wsapi is null ? "" : " " + wsapi) + " (Sitzung, nur GET; Abmelden per DELETE)";
        // Nach einem Abbruch (Sitzung beendet) bleibt das Teilergebnis stehen, beansprucht das System aber nicht.
        if (api.Stopped)
        {
            ctx.Output.Data["storageapi"] = data;
            ctx.Output.Status = Core.Model.CollectStatus.Partial;
            return;
        }
        // Ein Schlüssel für beide Plattform-IDs: Dasselbe System unter 3par und alletra eingetragen ist trotzdem ein System.
        var key = "storageapi:hpe-wsapi:" + (Str(system, "serial") ?? ctx.Target.Address.Trim().ToLowerInvariant());
        var first = await ctx.OnceAsync(key, () =>
        {
            ctx.Output.Data["storageapi"] = data;
            ctx.Publish(StorageApiCollector.ReadByKey, key, replace: true);
            return Task.FromResult(true);
        }).ConfigureAwait(false);
        if (!first)
        {
            var reader = ctx.Published(StorageApiCollector.ReadByKey).GetValueOrDefault(key) ?? "eine andere Adresse";
            ctx.Output.Data.Clear();
            ctx.Output.Status = Core.Model.CollectStatus.Covered;
            ctx.Output.Warnings.Add($"Wird über {reader} dokumentiert (gleiches System)");
        }
    }

    /// <summary>Einträge einer Sammlung ({"total":…,"members":[…]}).</summary>
    private static void Each(JsonElement body, Action<JsonElement> map)
    {
        foreach (var member in Items(body, "members")) map(member);
    }

    // ---------- Abbildung ----------

    private static void System(JsonObject data, JsonObject system, JsonElement s)
    {
        SetText(system, "name", Text(s, "name"));
        SetText(system, "model", Text(s, "model"));
        SetText(system, "serial", Text(s, "serialNumber"));
        SetText(system, "firmware", Join(" ", Text(s, "systemVersion"), Text(s, "patches") is { } p ? $"(Patches: {p})" : null));
        SetText(system, "managementIp", Text(s, "IPv4Addr") ?? Text(s, "IPv6Addr"));
        SetText(system, "location", Redacted(s, "location"));
        SetText(system, "contact", Join(", ", Redacted(s, "owner"), Redacted(s, "contact")));
        SetText(system, "timezone", Text(s, "timeZone"));
        SetText(system, "syslog", Text(s, "parameters.remoteSyslogHost"));
        var total = Long(s, "totalNodes");
        var online = At(s, "onlineNodes") is { ValueKind: JsonValueKind.Array } nodes ? nodes.GetArrayLength() : (int?)null;
        if (total is > 0) SetText(system, "nodes", online is { } o ? $"{o.ToString(Inv)} von {total.Value.ToString(Inv)} online" : total.Value.ToString(Inv));
        if (total is > 0 && online is { } on && on < total) system["nodesMissing"] = (total.Value - on).ToString(Inv);
        var capacity = Long(s, "totalCapacityMiB");
        var free = Long(s, "freeCapacityMiB");
        SetText(system, "capacity", Join(", ", Mib(capacity) is { } t ? t + " gesamt" : null, Mib(free) is { } f ? f + " frei" : null));
        if (Long(s, "failedCapacityMiB") is > 0 and var failed) SetText(system, "failedCapacity", Mib(failed));
        foreach (var l in Items(s, "licenseInfo.licenses"))
            Add(data, "licenses", Row(("name", Text(l, "name")),
                ("expiry", Text(l, "expiryTime8601") ?? (Long(l, "expiryTimeSec") is { } sec ? Expiry(sec) : "unbefristet"))));
    }

    /// <summary>Ablauf aus Sekunden seit 1970 (UTC), wenn das System die ISO-Angabe nicht liefert.</summary>
    private static string? Expiry(long seconds)
    {
        if (seconds is < 0 or > 253402300799) return null;
        return DateTimeOffset.FromUnixTimeSeconds(seconds).UtcDateTime.ToString("yyyy-MM-dd HH:mm 'UTC'", Inv);
    }

    private static JsonObject Cpg(JsonElement c)
    {
        var size = Long(c, "totalSpaceMiB");
        var free = Long(c, "freeSpaceMiB");
        var used = size is { } s && free is { } f && f <= s ? s - f : Sum(Long(c, "UsrUsage.usedMiB"), Long(c, "SAUsage.usedMiB"), Long(c, "SDUsage.usedMiB"));
        size ??= Sum(Long(c, "UsrUsage.totalMiB"), Long(c, "SAUsage.totalMiB"), Long(c, "SDUsage.totalMiB"));
        var volumes = Sum(Long(c, "numFPVVs"), Long(c, "numTPVVs"), Long(c, "numTDVVs"));
        return Row(("name", Text(c, "name")), ("domain", Text(c, "domain")), ("size", Mib(size)), ("used", Mib(used)), ("free", Mib(free)),
            ("usedPercent", Percent(used, size)), ("volumes", volumes?.ToString(Inv)), ("status", Enum(c, "state", State)));
    }

    private static JsonObject Volume(JsonElement v)
    {
        var size = Long(v, "sizeMiB");
        var used = Long(v, "totalUsedMiB") ?? Long(v, "userSpace.usedMiB");
        var efficiency = Join(", ", Long(v, "deduplicationState") == 1 ? "Deduplizierung" : null,
            Long(v, "compressionState") is 1 or 5 or 6 ? "Komprimierung" : null);
        var type = Join(", ", Enum(v, "provisioningType", Provisioning), Long(v, "copyType") == 2 ? "physische Kopie" : null);
        return Row(("name", Text(v, "name")), ("pool", Text(v, "userCPG")), ("type", type),
            ("size", Mib(size)), ("used", Mib(used)), ("usedPercent", Percent(used, size)), ("wwn", Text(v, "wwn")), ("efficiency", efficiency),
            ("replication", Text(v, "rcopyGroup")), ("status", Enum(v, "state", State)));
    }

    private static JsonObject Host(JsonElement h, Dictionary<long, string> personas)
    {
        // FC-WWN laut Handbuch „WWN“, in älteren Clients „wwn“: beides.
        var ids = Items(h, "FCPaths").Select(p => Text(p, "WWN") ?? Text(p, "wwn"))
            .Concat(Items(h, "iSCSIPaths").Select(p => Text(p, "name")));
        var chap = Join(", ", Bool(h, "initiatorChapEnabled") == true ? "Initiator" : null, Bool(h, "targetChapEnabled") == true ? "Ziel" : null);
        // Nur ob CHAP aktiv ist; Namen und die verschlüsselten Geheimnisse übernimmt ITDoku nicht.
        if (chap is null && (Bool(h, "initiatorChapEnabled") is not null || Bool(h, "targetChapEnabled") is not null)) chap = "nein";
        return Row(("name", Text(h, "name")), ("domain", Text(h, "domain")),
            ("type", Long(h, "persona") is { } p ? personas.GetValueOrDefault(p, "Persona " + p.ToString(Inv)) : null),
            ("os", Text(h, "descriptors.os")), ("ids", JoinDistinct(ids)), ("chap", chap));
    }

    /// <summary>
    /// LUN-Zuordnungen: die VLUN-Vorlagen (active = false) sind die Konfiguration; aktive VLUNs gibt es je Pfad. Ohne Vorlagen in
    /// der Antwort die aktiven, je Volume, Host und LUN eine Zeile mit allen Ports.
    /// </summary>
    private static void Vluns(JsonObject data, JsonElement body)
    {
        var all = Items(body, "members").ToList();
        var templates = all.Where(v => Bool(v, "active") == false).ToList();
        if (templates.Count > 0)
        {
            foreach (var row in templates.Select(v => Row(("volume", Text(v, "volumeName")), ("host", Text(v, "hostname")), ("lun", Text(v, "lun")),
                         ("port", PortPos(v, "portPos")), ("type", Enum(v, "type", VlunType))))
                         .DistinctBy(r => (Str(r, "volume"), Str(r, "host"), Str(r, "lun"), Str(r, "port"))))
                Add(data, "mappings", row);
            return;
        }
        foreach (var group in all.GroupBy(v => (Text(v, "volumeName"), Text(v, "hostname"), Text(v, "lun"))))
            Add(data, "mappings", Row(("volume", group.Key.Item1), ("host", group.Key.Item2), ("lun", group.Key.Item3),
                ("port", JoinDistinct(group.Select(v => PortPos(v, "portPos")))), ("type", Enum(group.First(), "type", VlunType))));
    }

    private static JsonObject Port(JsonElement p) => Row(
        ("name", PortPos(p, "portPos")), ("label", Text(p, "label")), ("mode", Enum(p, "mode", PortMode)), ("type", Enum(p, "type", PortType)),
        ("protocol", Enum(p, "protocol", Protocol)), ("wwn", Text(p, "portWWN")),
        ("ip", Text(p, "IPAddr") ?? Text(p, "iSCSIPortInfo.ipAddr")), ("status", Enum(p, "linkState", LinkState)),
        ("failover", Enum(p, "failoverState", Failover)));

    private static JsonObject Disk(JsonElement d)
    {
        var position = Join(":", Text(d, "position.cage"), Text(d, "position.slot"), Text(d, "position.diskPos"));
        return Row(("location", position), ("type", Join(" ", Enum(d, "protocol", DiskProtocol), Enum(d, "mediaType", Media))),
            ("size", Mib(Long(d, "totalSizeMiB"))), ("rpm", Long(d, "RPM") is > 0 and long rpm ? rpm.ToString(Inv) : null),
            ("model", Join(" ", Text(d, "manufacturer"), Text(d, "model"))), ("serial", Text(d, "serialNumber")), ("firmware", Text(d, "fwVersion")),
            ("status", Enum(d, "state", DiskState)));
    }

    private static void RcGroup(JsonObject data, JsonElement g)
    {
        var targets = Items(g, "targets").ToList();
        // Je Ziel eine Zeile (eine Gruppe kann an mehrere Systeme spiegeln).
        foreach (var t in targets.Count > 0 ? targets : [default])
            Add(data, "replication", Row(("name", Text(g, "name")), ("role", Enum(g, "role", RcRole)),
                ("partner", t.ValueKind == JsonValueKind.Object ? Text(t, "targetName") : null),
                ("mode", t.ValueKind == JsonValueKind.Object ? Enum(t, "mode", RcGroupMode) : null),
                ("lastSync", t.ValueKind == JsonValueKind.Object ? Text(t, "groupLastSyncTime") : null),
                ("volumes", Items(g, "volumes").Count().ToString(Inv)),
                ("status", t.ValueKind == JsonValueKind.Object ? Enum(t, "state", RcGroupState) : null)));
    }

    private static string? PortPos(JsonElement e, string path) =>
        At(e, path) is { ValueKind: JsonValueKind.Object } p ? Join(":", Text(p, "node"), Text(p, "slot"), Text(p, "cardPort")) : null;

    private static string? Mib(long? mib) => mib is >= 0 ? Size(mib.Value * MiB) : null;

    private static long? Sum(params long?[] values) => values.All(v => v is null) ? null : values.Sum(v => v ?? 0);

    /// <summary>Nummer eines Aufzählungswerts als Text; Unbekanntes bleibt als Nummer lesbar.</summary>
    private static string? Enum(JsonElement e, string path, IReadOnlyDictionary<long, string> names) =>
        Long(e, path) is { } n ? names.GetValueOrDefault(n, "Wert " + n.ToString(Inv)) : null;

    // ---------- Nummern laut WSAPI-Handbuch (99 bzw. 999 heißt „vom Server nicht erkannt“) ----------

    internal static readonly Dictionary<long, string> State = new() { [1] = "normal", [2] = "beeinträchtigt", [3] = "ausgefallen", [99] = "unbekannt" };

    private static readonly Dictionary<long, string> Provisioning = new()
    {
        [1] = "voll", [2] = "thin", [3] = "Snapshot", [4] = "Peer", [5] = "unbekannt", [6] = "thin, dedupliziert", [7] = "Deduplizierungsspeicher",
    };

    private static readonly Dictionary<long, string> PortMode = new() { [1] = "ausgesetzt", [2] = "Target", [3] = "Initiator", [4] = "Peer" };

    private static readonly Dictionary<long, string> PortType = new()
    {
        [1] = "Host", [2] = "Laufwerke", [3] = "frei", [4] = "iPort", [5] = "Remote Copy (FC)", [6] = "Peer", [7] = "Remote Copy (IP)",
        [8] = "iSCSI", [9] = "CNA", [10] = "Dateidienste",
    };

    private static readonly Dictionary<long, string> Protocol = new() { [1] = "FC", [2] = "iSCSI", [3] = "FCoE", [4] = "IP", [5] = "SAS", [6] = "NVMe" };

    internal static readonly Dictionary<long, string> LinkState = new()
    {
        [1] = "wartet auf Konfiguration", [2] = "wartet auf ALPA", [3] = "wartet auf Anmeldung", [4] = "bereit", [5] = "kein Signal",
        [6] = "Fehler", [7] = "unbekannt (XXX)", [8] = "nicht beteiligt", [9] = "Speicherabbild", [10] = "offline", [11] = "Firmware ausgefallen",
        [12] = "wartet auf Reset", [13] = "DHCP läuft", [14] = "Reset ausstehend", [15] = "neu", [16] = "deaktiviert", [17] = "aus",
        [18] = "ausgefallen", [19] = "wird entfernt",
    };

    internal static readonly Dictionary<long, string> Failover = new()
    {
        [1] = "keins", [2] = "Failover ausstehend", [3] = "übernommen vom Partner", [4] = "übernimmt Partner", [5] = "aktiv, Partner aus",
        [6] = "aktiv, Partner ausgefallen", [7] = "Failback ausstehend",
    };

    internal static readonly Dictionary<long, string> DiskState = new()
    {
        [1] = "normal", [2] = "beeinträchtigt", [3] = "neu", [4] = "ausgefallen", [99] = "unbekannt",
    };

    private static readonly Dictionary<long, string> Media = new()
    {
        [1] = "HDD", [2] = "SSD (SLC)", [3] = "SSD (MLC)", [4] = "SSD (cMLC)", [5] = "SCM (3DX)", [6] = "SSD (QLC)", [99] = "unbekannt",
    };

    private static readonly Dictionary<long, string> DiskProtocol = new() { [1] = "FC", [2] = "SATA", [3] = "SAS", [4] = "NVMe", [99] = "unbekannt" };

    private static readonly Dictionary<long, string> VlunType = new()
    {
        [1] = "leer", [2] = "Port", [3] = "Host", [4] = "Host und Port", [5] = "Host-Set",
    };

    private static readonly Dictionary<long, string> RcMode = new() { [1] = "nicht eingerichtet", [2] = "gestartet", [3] = "gestoppt" };

    private static readonly Dictionary<long, string> RcStatus = new()
    {
        [1] = "normal", [2] = "startet", [3] = "fährt herunter", [4] = "wird aktiviert", [5] = "wird deaktiviert", [6] = "ungültig",
        [7] = "Knoten startet", [8] = "Aktualisierung",
    };

    private static readonly Dictionary<long, string> RcTargetType = new() { [0] = "unbekannt", [1] = "IP", [2] = "FC" };

    internal static readonly Dictionary<long, string> RcTargetStatus = new()
    {
        [1] = "deaktiviert", [2] = "neu", [3] = "bereit", [4] = "nicht unterstützt", [5] = "gestört", [6] = "ausgefallen", [99] = "unbekannt",
    };

    private static readonly Dictionary<long, string> QuorumStatus = new()
    {
        [1] = "nicht eingerichtet", [2] = "wird eingerichtet", [3] = "Bereitschaft", [4] = "aktiv", [5] = "Failsafe", [6] = "Failover",
        [7] = "Neustart", [99] = "unbekannt",
    };

    private static readonly Dictionary<long, string> RcRole = new()
    {
        [1] = "primär", [2] = "sekundär", [3] = "primär (umgekehrt)", [4] = "sekundär (umgekehrt)",
    };

    // 2 und 3 sind laut Handbuch beide periodisch (3 = „periodisch, alt“ älterer Versionen); ITDoku unterscheidet sie nicht.
    private static readonly Dictionary<long, string> RcGroupMode = new() { [1] = "synchron", [2] = "periodisch", [3] = "periodisch", [4] = "asynchron" };

    internal static readonly Dictionary<long, string> RcGroupState = new()
    {
        [1] = "neu", [2] = "startet", [3] = "gestartet", [4] = "Neustart", [5] = "gestoppt", [6] = "Sicherung", [7] = "Failsafe",
        [8] = "unbekannt", [9] = "protokolliert (Verbindung unterbrochen)",
    };

    internal static readonly Dictionary<long, string> RcLinkStatus = new()
    {
        [1] = "nicht gestartet", [2] = "startet", [3] = "aktiv", [4] = "unterbrochen", [5] = "beendet", [7] = "beeinträchtigt",
        [8] = "Laufzeit-Warnung",
    };

    private static readonly Dictionary<long, string> Severity = new()
    {
        [1] = "Fatal", [2] = "Kritisch", [3] = "Schwer", [4] = "Leicht", [5] = "beeinträchtigt", [6] = "Information", [7] = "Debug", [99] = "unbekannt",
    };

    private static readonly Dictionary<long, string> Resource = new() { [2] = "VLUN", [3] = "Port", [4] = "Volume" };

    // ---------- Vom System gemeldete Probleme (keine eigenen Schwellen) ----------

    private static readonly HashSet<string> BadState = [State[2], State[3]];
    private static readonly HashSet<string> BadLink = [LinkState[6], LinkState[11], LinkState[18]];
    private static readonly HashSet<string> BadFailover = [Failover[3], Failover[5], Failover[6]];
    // „neu“ heißt eingesetzt, noch nicht in Gebrauch: kein Problem.
    private static readonly HashSet<string> BadDisk = [DiskState[2], DiskState[4]];
    private static readonly HashSet<string> BadRcTarget = [RcTargetStatus[5], RcTargetStatus[6]];
    private static readonly HashSet<string> BadRcGroup = [RcGroupState[5], RcGroupState[7], RcGroupState[8], RcGroupState[9]];
    private static readonly HashSet<string> BadRcLink = [RcLinkStatus[4], RcLinkStatus[5], RcLinkStatus[7], RcLinkStatus[8]];

    internal static JsonArray Problems(JsonObject data, JsonObject system)
    {
        var problems = new List<string>();
        void Check(string array, string field, Func<string, bool> bad, string what, string nameKey)
        {
            var found = data[array]!.AsArray().Where(x => Str(x, field) is { } s && bad(s)).ToList();
            if (found.Count == 0) return;
            var names = string.Join(", ", found.Take(5).Select(x => $"{Str(x, nameKey) ?? "?"} ({Str(x, field)})"));
            problems.Add($"{found.Count} {what} nicht in Ordnung: {names}{(found.Count > 5 ? " …" : "")}");
        }
        if (Str(system, "nodesMissing") is { } missing) problems.Add($"{missing} Knoten nicht online ({Str(system, "nodes")})");
        if (Str(system, "failedCapacity") is { } failed) problems.Add($"ausgefallene Kapazität: {failed}");
        Check("pools", "status", BadState.Contains, "CPG(s)", "name");
        Check("volumes", "status", BadState.Contains, "Volume(s)", "name");
        Check("disks", "status", BadDisk.Contains, "Laufwerk(e)", "location");
        Check("ports", "status", BadLink.Contains, "Port(s)", "name");
        Check("ports", "failover", BadFailover.Contains, "Port(s) im Failover", "name");
        Check("rcTargets", "status", BadRcTarget.Contains, "Remote-Copy-Ziel(e)", "name");
        Check("replication", "status", BadRcGroup.Contains, "Remote-Copy-Gruppe(n)", "name");
        Check("rcLinks", "status", BadRcLink.Contains, "Remote-Copy-Verbindung(en)", "target");
        var shown = data["events"]!.AsArray().Count;
        var total = data["eventsTotal"]?.GetValue<int>() ?? shown;
        if (total > 0)
            problems.Add($"{total} Ereignisse der Stufen Fatal, Kritisch oder Schwer in den letzten 24 Stunden "
                         + (total > shown ? $"(die neuesten {shown} im Abschnitt Ereignisse)" : "(siehe Abschnitt Ereignisse)"));
        return new JsonArray(problems.Select(p => (JsonNode)JsonValue.Create(p)).ToArray());
    }
}
