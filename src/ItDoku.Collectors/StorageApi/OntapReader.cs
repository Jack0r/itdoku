using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using ItDoku.Collectors.Engine;
using ItDoku.Collectors.Snmp;
using ItDoku.Collectors.StorageCli;
using ItDoku.Transports.Http;

namespace ItDoku.Collectors.StorageApi;

/// <summary>
/// NetApp ONTAP über die REST-API ins Modell der Speichersysteme (dieselben Listen wie bei der SSH-CLI, dazu SVMs, Freigaben,
/// Exporte, Netzwerk, Snapshot-Richtlinien, Lizenzen und Konten). Übernommen werden nur benannte Felder, auch wenn ONTAP mehr
/// schickt. Feldnamen nach der REST-Referenz von ONTAP; an einem echten System ist nichts geprüft.
/// </summary>
internal static class OntapReader
{
    private static readonly CultureInfo Inv = CultureInfo.InvariantCulture;

    /// <summary>Höchstlänge eines übernommenen Textes (Kommentare, Ereignisse).</summary>
    internal const int MaxText = 500;

    private static readonly string[] ListKeys =
    [
        "controllers", "disks", "groups", "pools", "volumes", "hosts", "mappings", "replication", "events",
        "luns", "svms", "shares", "exports", "interfaces", "ports", "snapshotPolicies", "shelves", "licenses", "accounts",
    ];

    public static async Task ReadAsync(CollectContext ctx, SafeOntapApi api, StorageApiPlatform platform, int port, CancellationToken ct)
    {
        var data = new JsonObject { ["system"] = new JsonObject() };
        foreach (var list in ListKeys) data[list] = new JsonArray();
        var system = data["system"]!.AsObject();

        // Erste Anfrage außerhalb eines Abschnitts: Eine Ablehnung des Kontos soll den Auftrag beenden, nicht als Hinweis enden.
        ctx.Step("Cluster lesen (Anmeldung)");
        var cluster = await api.GetAsync(StorageApiPolicy.OntapCluster, ct).ConfigureAwait(false);
        // Ein leeres Objekt zeigt nicht, dass hier ONTAP das Konto geprüft hat: dann nicht weiterlesen.
        if (cluster.Body is { } c && Text(c, "uuid") is null && Text(c, "name") is null)
            throw new IOException("ONTAP: Antwort auf die erste Anfrage ohne Cluster-Name und -Kennung (kein ONTAP-System?)");
        ctx.MarkLoginAccepted();
        if (cluster.Problem is { } clusterProblem) Missing(ctx, "Cluster", clusterProblem);
        else Cluster(cluster.Body!.Value, system);

        // complete: false bei Listen, die bewusst nur einen Ausschnitt holen (die letzten Ereignisse); dort ist „mehr da“ normal.
        async Task Read(string what, string request, Action<JsonElement> map, bool complete = true)
        {
            await ctx.SectionAsync($"{what} lesen", async () =>
            {
                // Nach einem 401 geht keine Anfrage mehr hinaus; der Abbruch steht schon als Hinweis da.
                if (api.Stopped) return;
                var reply = await api.GetAsync(request, ct).ConfigureAwait(false);
                if (reply.Problem is { } problem)
                {
                    Missing(ctx, what, problem);
                    return;
                }
                if (reply.Truncated && complete)
                {
                    ctx.Output.Warnings.Add($"{what}: mehr als {StorageApiPolicy.OntapMaxRecords} Einträge oder Zeitlimit von ONTAP erreicht; nur die gelieferten übernommen");
                    ctx.Output.Status = Core.Model.CollectStatus.Partial;
                }
                foreach (var record in Records(reply.Body!.Value)) map(record);
            }).ConfigureAwait(false);
        }

        await Read("Knoten", StorageApiPolicy.OntapNodes, n => Add(data, "controllers", Node(n))).ConfigureAwait(false);
        await Read("Aggregates", StorageApiPolicy.OntapAggregates, a => Add(data, "pools", Aggregate(a))).ConfigureAwait(false);
        await Read("Volumes", StorageApiPolicy.OntapVolumes, v => Add(data, "volumes", Volume(v))).ConfigureAwait(false);
        await Read("LUNs", StorageApiPolicy.OntapLuns, l =>
        {
            Add(data, "luns", Lun(l));
            foreach (var map in Items(l, "lun_maps"))
                Add(data, "mappings", Row(("volume", Text(l, "name")), ("host", Text(map, "igroup.name")), ("lun", Text(map, "logical_unit_number")),
                    ("svm", Text(l, "svm.name"))));
        }).ConfigureAwait(false);
        await Read("Initiatorgruppen", StorageApiPolicy.OntapIgroups, g => Add(data, "hosts", Row(
            ("name", Text(g, "name")), ("svm", Text(g, "svm.name")), ("type", Join(" ", Text(g, "protocol"), Text(g, "os_type"))),
            ("ids", Names(g, "initiators", "name"))))).ConfigureAwait(false);
        await Read("SVMs", StorageApiPolicy.OntapSvms, s => Add(data, "svms", Svm(s))).ConfigureAwait(false);
        await Read("SMB-Freigaben", StorageApiPolicy.OntapCifsShares, s => Add(data, "shares", Share(s))).ConfigureAwait(false);
        await Read("NFS-Export-Richtlinien", StorageApiPolicy.OntapExportPolicies, e => Add(data, "exports", Export(e))).ConfigureAwait(false);
        await Read("Netzwerkschnittstellen", StorageApiPolicy.OntapInterfaces, i => Add(data, "interfaces", Interface(i))).ConfigureAwait(false);
        await Read("Ports", StorageApiPolicy.OntapPorts, p => Add(data, "ports", Port(p))).ConfigureAwait(false);
        await Read("SnapMirror", StorageApiPolicy.OntapSnapMirror, r => Add(data, "replication", SnapMirror(r))).ConfigureAwait(false);
        await Read("Snapshot-Richtlinien", StorageApiPolicy.OntapSnapshotPolicies, p => Add(data, "snapshotPolicies", SnapshotPolicy(p))).ConfigureAwait(false);
        await Read("Laufwerke", StorageApiPolicy.OntapDisks, d => Add(data, "disks", Disk(d))).ConfigureAwait(false);
        await Read("Shelves", StorageApiPolicy.OntapShelves, s => Add(data, "shelves", Row(
            ("name", Text(s, "name")), ("model", Text(s, "model")), ("serial", Text(s, "serial_number")), ("module", Text(s, "module_type")),
            ("disks", Text(s, "disk_count")), ("status", Text(s, "state"))))).ConfigureAwait(false);
        await Read("Lizenzen", StorageApiPolicy.OntapLicenses, l => Add(data, "licenses", License(l))).ConfigureAwait(false);
        await Read("Konten", StorageApiPolicy.OntapAccounts, a => Add(data, "accounts", Account(a))).ConfigureAwait(false);
        await Read("Ereignisse", StorageApiPolicy.OntapEvents, e => Add(data, "events", Row(
            ("time", Text(e, "time")), ("severity", Text(e, "message.severity")), ("node", Text(e, "node.name")), ("name", Text(e, "message.name")),
            // Freitext des Systems: wie die Ausgaben der Speicher-CLIs schwärzen.
            ("text", Redacted(e, "log_message")))), complete: false).ConfigureAwait(false);

        // Gesamtbild aus den Knoten: Modell, Seriennummern, Zustand.
        var nodes = data["controllers"]!.AsArray();
        SetText(system, "model", JoinDistinct(nodes.Select(n => Str(n, "model"))));
        SetText(system, "serial", JoinDistinct(nodes.Select(n => Str(n, "serial"))));
        var problems = Problems(data);
        data["problems"] = problems;
        // ONTAP meldet keinen Gesamtzustand: aus den Problemen ableiten, aber „OK“ nur, wenn alle Abschnitte gelesen wurden.
        SetText(system, "health", problems.Count > 0 ? "Probleme gemeldet"
            : ctx.Output.Status == Core.Model.CollectStatus.Partial ? null : "OK");

        data["platform"] = platform.Id;
        data["vendor"] = platform.Vendor;
        data["family"] = platform.Family;
        data["port"] = port;
        data["detectedBy"] = "Projektliste";
        data["api"] = "ONTAP REST (Benutzer und Kennwort, nur GET)";
        // Nach einem Abbruch (401 nach Annahme) bleibt das Teilergebnis stehen, beansprucht das System aber nicht: Eine andere
        // eingetragene Adresse desselben Clusters darf es mit einem anderen Profil noch vollständig lesen (dieses ist gesperrt).
        if (api.Stopped)
        {
            ctx.Output.Data["storageapi"] = data;
            ctx.Output.Status = Core.Model.CollectStatus.Partial;
            return;
        }
        var key = "storageapi:" + platform.Id + ":" + (Str(system, "uuid") ?? ctx.Target.Address.Trim().ToLowerInvariant());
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

    private static void Missing(CollectContext ctx, string what, string problem)
    {
        ctx.Output.Warnings.Add($"{what}: {problem}");
        ctx.Output.Status = Core.Model.CollectStatus.Partial;
    }

    // ---------- Abbildung ----------

    private static void Cluster(JsonElement c, JsonObject system)
    {
        SetText(system, "name", Text(c, "name"));
        SetText(system, "uuid", Text(c, "uuid"));
        SetText(system, "firmware", Version(Text(c, "version.full")));
        // Freitexte der Administratoren (Standort, Kontakt, Kommentare): wie die Ausgaben der Speicher-CLIs schwärzen.
        SetText(system, "location", Redacted(c, "location"));
        SetText(system, "contact", Redacted(c, "contact"));
        SetText(system, "timezone", Text(c, "timezone.name"));
        SetText(system, "dnsDomains", Strings(c, "dns_domains"));
        SetText(system, "dnsServers", Strings(c, "name_servers"));
        SetText(system, "ntpServers", Strings(c, "ntp_servers"));
        SetText(system, "managementIp", Names(c, "management_interfaces", "ip.address"));
    }

    /// <summary>„NetApp Release 9.13.1P5: Tue Oct 01 …“ wird „ONTAP 9.13.1P5“.</summary>
    internal static string? Version(string? full)
    {
        if (full is null) return null;
        var head = full.Split(':', 2)[0].Trim();
        const string prefix = "NetApp Release ";
        return head.StartsWith(prefix, StringComparison.Ordinal) ? "ONTAP " + head[prefix.Length..].Trim() : head;
    }

    private static JsonObject Node(JsonElement n) => Row(
        ("name", Text(n, "name")), ("model", Text(n, "model")), ("serial", Text(n, "serial_number")), ("status", Text(n, "state")),
        ("ip", Names(n, "management_interfaces", "ip.address")), ("version", Version(Text(n, "version.full"))),
        ("haPartner", Names(n, "ha.partners", "name")), ("spIp", Text(n, "service_processor.ipv4_interface.address")),
        ("spState", Text(n, "service_processor.state")), ("location", Redacted(n, "location")), ("uptime", Uptime(Long(n, "uptime"))));

    private static JsonObject Aggregate(JsonElement a)
    {
        var size = Long(a, "space.block_storage.size");
        var used = Long(a, "space.block_storage.used");
        return Row(("name", Text(a, "name")), ("node", Text(a, "node.name")), ("size", Size(size)), ("used", Size(used)),
            ("free", Size(Long(a, "space.block_storage.available"))), ("usedPercent", Percent(used, size)),
            ("raid", Text(a, "block_storage.primary.raid_type")), ("diskCount", Text(a, "block_storage.primary.disk_count")),
            ("diskClass", Text(a, "block_storage.primary.disk_class")), ("status", Text(a, "state")));
    }

    private static JsonObject Volume(JsonElement v)
    {
        var size = Long(v, "space.size");
        var used = Long(v, "space.used");
        return Row(("name", Text(v, "name")), ("svm", Text(v, "svm.name")), ("pool", Names(v, "aggregates", "name")), ("size", Size(size)),
            ("used", Size(used)), ("free", Size(Long(v, "space.available"))), ("usedPercent", Percent(used, size)), ("status", Text(v, "state")),
            ("type", Text(v, "type")), ("style", Text(v, "style")), ("svmRoot", Bool(v, "is_svm_root") == true ? "ja" : null),
            ("path", Text(v, "nas.path")), ("securityStyle", Text(v, "nas.security_style")), ("snapshotPolicy", Text(v, "snapshot_policy.name")),
            ("guarantee", Text(v, "guarantee.type")),
            ("efficiency", Join(", ", Text(v, "efficiency.dedupe") is { } d ? "Dedupe " + d : null,
                Text(v, "efficiency.compression") is { } k ? "Kompression " + k : null)));
    }

    private static JsonObject Lun(JsonElement l) => Row(
        ("name", Text(l, "name")), ("svm", Text(l, "svm.name")), ("size", Size(Long(l, "space.size"))), ("used", Size(Long(l, "space.used"))),
        ("osType", Text(l, "os_type")), ("serial", Text(l, "serial_number")), ("status", Text(l, "status.state")),
        ("mapped", Bool(l, "status.mapped") is { } m ? (m ? "ja" : "nein") : null));

    private static JsonObject Svm(JsonElement s)
    {
        var protocols = new[] { ("cifs", "SMB"), ("nfs", "NFS"), ("iscsi", "iSCSI"), ("fcp", "FC"), ("nvme", "NVMe") }
            .Where(p => Bool(s, p.Item1 + ".enabled") == true).Select(p => p.Item2);
        return Row(("name", Text(s, "name")), ("status", Text(s, "state")), ("subtype", Text(s, "subtype")),
            ("protocols", string.Join(", ", protocols) is { Length: > 0 } list ? list : null),
            ("cifsName", Text(s, "cifs.name")), ("adDomain", Text(s, "cifs.ad_domain.fqdn")));
    }

    private static JsonObject Share(JsonElement s)
    {
        var acls = Items(s, "acls").Select(a => Join(": ", Text(a, "user_or_group"), Text(a, "permission"))).Where(x => x is not null);
        return Row(("svm", Text(s, "svm.name")), ("name", Text(s, "name")), ("path", Text(s, "path")), ("volume", Text(s, "volume.name")),
            ("comment", Redacted(s, "comment")), ("acls", string.Join("; ", acls) is { Length: > 0 } a ? a : null),
            ("abe", Bool(s, "access_based_enumeration") is { } abe ? (abe ? "ja" : "nein") : null),
            ("encryption", Bool(s, "encryption") is { } enc ? (enc ? "ja" : "nein") : null));
    }

    private static JsonObject Export(JsonElement e)
    {
        var rules = Items(e, "rules").Select(r =>
        {
            var clients = Names(r, "clients", "match") ?? "?";
            var parts = new[]
            {
                Strings(r, "ro_rule") is { } ro ? "ro " + ro : null,
                Strings(r, "rw_rule") is { } rw ? "rw " + rw : null,
                Strings(r, "superuser") is { } su ? "root " + su : null,
                Strings(r, "protocols") is { } p ? p : null,
                Text(r, "anonymous_user") is { } anon ? "anon " + anon : null,
            }.Where(x => x is not null);
            return $"{clients} ({string.Join("; ", parts)})";
        });
        return Row(("svm", Text(e, "svm.name")), ("name", Text(e, "name")), ("rules", string.Join(" | ", rules) is { Length: > 0 } x ? x : null));
    }

    private static JsonObject Interface(JsonElement i) => Row(
        ("name", Text(i, "name")), ("svm", Text(i, "svm.name")), ("scope", Text(i, "scope")),
        ("ip", Text(i, "ip.address") is { } ip ? (Text(i, "ip.netmask") is { } mask ? $"{ip}/{mask}" : ip) : null),
        ("home", Join(" ", Text(i, "location.home_node.name"), Text(i, "location.home_port.name"))),
        ("current", Join(" ", Text(i, "location.node.name"), Text(i, "location.port.name"))),
        ("status", Text(i, "state")), ("enabled", Bool(i, "enabled") is { } en ? (en ? "ja" : "nein") : null), ("services", Strings(i, "services")));

    private static JsonObject Port(JsonElement p) => Row(
        ("node", Text(p, "node.name")), ("name", Text(p, "name")), ("type", Text(p, "type")),
        ("speed", Long(p, "speed") is { } s ? s.ToString(Inv) + " Mbit/s" : null), ("status", Text(p, "state")), ("mtu", Text(p, "mtu")),
        ("broadcastDomain", Text(p, "broadcast_domain.name")),
        ("vlan", Text(p, "vlan.tag") is { } tag ? Join(" auf ", tag, Text(p, "vlan.base_port.name")) : null),
        ("lagMembers", Names(p, "lag.member_ports", "name")));

    private static JsonObject SnapMirror(JsonElement r)
    {
        var healthy = Bool(r, "healthy");
        var state = Text(r, "state");
        return Row(("name", Text(r, "destination.path")), ("partner", Text(r, "source.path")),
            ("status", healthy == false ? Join(", ", state, "nicht gesund") : state), ("healthy", healthy is { } h ? (h ? "ja" : "nein") : null),
            // Erst schwärzen, dann kürzen (wie bei Redacted), damit kein halbes Geheimnis stehen bleibt.
            ("reason", string.Join(", ", Items(r, "unhealthy_reason").Select(x => Redacted(x, "message")).Where(x => x is not null)) is { Length: > 0 } reason ? reason : null), ("lag", Text(r, "lag_time")),
            ("policy", Join(" ", Text(r, "policy.name"), Text(r, "policy.type") is { } t ? $"({t})" : null)));
    }

    private static JsonObject SnapshotPolicy(JsonElement p)
    {
        var copies = Items(p, "copies").Select(c => Join(" ", Text(c, "schedule.name"), Text(c, "count") is { } n ? "×" + n : null)).Where(x => x is not null);
        return Row(("svm", Text(p, "svm.name")), ("name", Text(p, "name")), ("enabled", Bool(p, "enabled") is { } e ? (e ? "ja" : "nein") : null),
            ("copies", string.Join(", ", copies) is { Length: > 0 } c ? c : null), ("comment", Redacted(p, "comment")));
    }

    private static JsonObject Disk(JsonElement d) => Row(
        ("location", Text(d, "name")), ("bay", Text(d, "bay")), ("shelf", Text(d, "shelf.uid")), ("type", Text(d, "type")), ("class", Text(d, "class")),
        ("size", Size(Long(d, "usable_size"))), ("usage", Text(d, "container_type")), ("pool", Names(d, "aggregates", "name")),
        ("node", Text(d, "home_node.name")), ("model", Text(d, "model")), ("vendor", Text(d, "vendor")), ("firmware", Text(d, "firmware_version")),
        ("serial", Text(d, "serial_number")), ("status", Text(d, "state")));

    private static JsonObject License(JsonElement l)
    {
        var entries = Items(l, "licenses").ToList();
        return Row(("name", Text(l, "name")), ("scope", Text(l, "scope")), ("state", Text(l, "state")),
            ("owners", JoinDistinct(entries.Select(e => Text(e, "owner")))),
            ("expiry", JoinDistinct(entries.Select(e => Text(e, "expiry_time")))),
            ("compliance", JoinDistinct(entries.Select(e => Text(e, "compliance.state")))));
    }

    /// <summary>Nur Name, Besitzer, Rolle, Sperre und Anmeldewege; Kennwörter liefert die API nicht, und sonst nichts wird übernommen.</summary>
    private static JsonObject Account(JsonElement a)
    {
        var apps = Items(a, "applications").Select(x =>
        {
            var methods = Strings(x, "authentication_methods");
            var second = Text(x, "second_authentication_method") is { } s && s != "none" ? " + " + s : "";
            return Text(x, "application") is { } app ? $"{app}{(methods is null ? "" : $" ({methods}{second})")}" : null;
        }).Where(x => x is not null);
        return Row(("name", Text(a, "name")), ("owner", Text(a, "owner.name")), ("role", Text(a, "role.name")),
            ("locked", Bool(a, "locked") is { } l ? (l ? "ja" : "nein") : null),
            ("applications", string.Join(", ", apps) is { Length: > 0 } list ? list : null));
    }

    // ---------- Vom System gemeldete Probleme (keine eigenen Schwellen) ----------

    private static readonly HashSet<string> GoodNode = new(StringComparer.OrdinalIgnoreCase) { "up" };
    private static readonly HashSet<string> GoodAggregate = new(StringComparer.OrdinalIgnoreCase) { "online" };
    private static readonly HashSet<string> GoodVolume = new(StringComparer.OrdinalIgnoreCase) { "online" };
    /// <summary>Laufwerke: in Gebrauch, Reserve, beim Partner oder beim Nullen (neue Reserve) sind normal.</summary>
    private static readonly HashSet<string> GoodDisk = new(StringComparer.OrdinalIgnoreCase) { "present", "spare", "partner", "zeroing" };
    private static readonly HashSet<string> GoodShelf = new(StringComparer.OrdinalIgnoreCase) { "ok" };

    internal static JsonArray Problems(JsonObject data)
    {
        var problems = new List<string>();
        void Check(string array, HashSet<string> good, string what, string nameKey)
        {
            var bad = data[array]!.AsArray().Where(x => Str(x, "status") is { } s && !good.Contains(s)).ToList();
            if (bad.Count == 0) return;
            var names = string.Join(", ", bad.Take(5).Select(x => $"{Str(x, nameKey) ?? "?"} ({Str(x, "status")})"));
            problems.Add($"{bad.Count} {what} nicht in Ordnung: {names}{(bad.Count > 5 ? " …" : "")}");
        }
        Check("controllers", GoodNode, "Knoten", "name");
        Check("pools", GoodAggregate, "Aggregate(s)", "name");
        Check("volumes", GoodVolume, "Volume(s)", "name");
        Check("disks", GoodDisk, "Laufwerk(e)", "location");
        Check("shelves", GoodShelf, "Shelf(s)", "name");
        var unhealthy = data["replication"]!.AsArray().Where(r => Str(r, "healthy") == "nein").ToList();
        if (unhealthy.Count > 0)
            problems.Add($"{unhealthy.Count} SnapMirror-Beziehung(en) nicht gesund: "
                         + string.Join(", ", unhealthy.Take(5).Select(r => Str(r, "name") ?? "?")) + (unhealthy.Count > 5 ? " …" : ""));
        var down = data["interfaces"]!.AsArray().Where(i => Str(i, "enabled") == "ja" && Str(i, "status") is { } s && s != "up").ToList();
        if (down.Count > 0)
            problems.Add($"{down.Count} eingeschaltete Netzwerkschnittstelle(n) nicht aktiv: "
                         + string.Join(", ", down.Take(5).Select(i => Str(i, "name") ?? "?")) + (down.Count > 5 ? " …" : ""));
        var events = data["events"]!.AsArray();
        if (events.Count > 0)
            problems.Add($"{events.Count} Notfälle, Alarme oder Fehler unter den letzten Ereignissen (siehe Abschnitt Ereignisse)");
        return new JsonArray(problems.Select(p => (JsonNode)JsonValue.Create(p)).ToArray());
    }

    // ---------- JSON-Hilfen (nur benannte Felder) ----------

    private static IEnumerable<JsonElement> Records(JsonElement body) =>
        body.TryGetProperty("records", out var r) && r.ValueKind == JsonValueKind.Array ? r.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.Object) : [];

    /// <summary>Wert unter einem Punkt-Pfad („space.block_storage.size“) durch Objekte hindurch; null, wenn ein Teil fehlt.</summary>
    internal static JsonElement? At(JsonElement e, string path)
    {
        foreach (var part in path.Split('.'))
        {
            if (e.ValueKind != JsonValueKind.Object || !e.TryGetProperty(part, out e)) return null;
        }
        return e;
    }

    /// <summary>Text, Zahl oder Wahrheitswert als Text (gekürzt); Objekte und Listen nie.</summary>
    internal static string? Text(JsonElement e, string path) => At(e, path) is { } v ? v.ValueKind switch
    {
        JsonValueKind.String => Clean(v.GetString()),
        JsonValueKind.Number => v.GetRawText(),
        JsonValueKind.True => "true",
        JsonValueKind.False => "false",
        _ => null,
    } : null;

    /// <summary>Freitext geschwärzt wie die Ausgaben der Speicher-CLIs; geschwärzt wird vor dem Kürzen, damit kein halbes Geheimnis stehen bleibt.</summary>
    private static string? Redacted(JsonElement e, string path) =>
        At(e, path) is { ValueKind: JsonValueKind.String } v && v.GetString() is { } raw && !string.IsNullOrWhiteSpace(raw)
            ? Clean(StorageCliCollector.Redact(raw))
            : null;

    private static long? Long(JsonElement e, string path) => At(e, path) is { ValueKind: JsonValueKind.Number } v && v.TryGetInt64(out var n) ? n : null;

    private static bool? Bool(JsonElement e, string path) => At(e, path)?.ValueKind switch
    {
        JsonValueKind.True => true,
        JsonValueKind.False => false,
        _ => null,
    };

    private static IEnumerable<JsonElement> Items(JsonElement e, string path) =>
        At(e, path) is { ValueKind: JsonValueKind.Array } a ? a.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.Object) : [];

    /// <summary>Ein Feld aus jedem Eintrag einer Liste, verbunden.</summary>
    private static string? Names(JsonElement e, string path, string field) =>
        string.Join(", ", Items(e, path).Select(x => Text(x, field)).Where(x => x is not null)) is { Length: > 0 } s ? s : null;

    /// <summary>Liste einfacher Werte („dns_domains“, „services“), verbunden.</summary>
    private static string? Strings(JsonElement e, string path) =>
        At(e, path) is { ValueKind: JsonValueKind.Array } a
        && string.Join(", ", a.EnumerateArray().Where(x => x.ValueKind is JsonValueKind.String or JsonValueKind.Number)
            .Select(x => x.ValueKind == JsonValueKind.String ? Clean(x.GetString()) : x.GetRawText()).Where(x => x is not null)) is { Length: > 0 } s
            ? s
            : null;

    private static string? Clean(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        var t = new string(text.Trim().Select(ch => char.IsControl(ch) ? ' ' : ch).ToArray());
        return t.Length > MaxText ? t[..MaxText] + "…" : t;
    }

    private static string? Size(long? bytes) => bytes is >= 0 ? ProfileReader.Bytes(bytes.Value) : null;

    private static string? Percent(long? used, long? size) =>
        used is >= 0 && size is > 0 ? ((decimal)used.Value * 100 / size.Value).ToString("0", CultureInfo.GetCultureInfo("de-DE")) + " %" : null;

    private static string? Uptime(long? seconds) => seconds is >= 0
        ? (seconds.Value / 86400) is var days && days == 1 ? "1 Tag" : $"{days.ToString(Inv)} Tage"
        : null;

    private static string? Join(string separator, params string?[] parts) =>
        string.Join(separator, parts.Where(p => p is not null)) is { Length: > 0 } s ? s : null;

    private static string? JoinDistinct(IEnumerable<string?> values) =>
        string.Join(", ", values.Where(v => v is not null).Distinct(StringComparer.OrdinalIgnoreCase)) is { Length: > 0 } s ? s : null;

    private static JsonObject Row(params (string Key, string? Value)[] fields)
    {
        var row = new JsonObject();
        foreach (var (key, value) in fields)
            if (value is not null) row[key] = value;
        return row;
    }

    private static void Add(JsonObject data, string key, JsonObject row)
    {
        var list = data[key]!.AsArray();
        if (row.Count > 0 && list.Count < StorageCliParser.MaxRows) list.Add(row);
    }

    private static void SetText(JsonObject o, string key, string? value)
    {
        if (value is not null) o[key] = value;
    }

    private static string? Str(JsonNode? node, string key) => node?[key] is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;
}
