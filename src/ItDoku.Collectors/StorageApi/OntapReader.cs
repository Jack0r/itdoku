using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using ItDoku.Collectors.Engine;
using ItDoku.Collectors.Snmp;
using ItDoku.Collectors.StorageCli;
using ItDoku.Transports.Http;
using static ItDoku.Collectors.StorageApi.StorageJson;

namespace ItDoku.Collectors.StorageApi;

/// <summary>
/// NetApp ONTAP via the REST API into the storage system model (the same lists as with the SSH CLI, plus SVMs, shares, exports,
/// network, snapshot policies, licenses and accounts). Only named fields are taken over, even if ONTAP sends more. Field names
/// according to the ONTAP REST reference; nothing has been verified on a real system.
/// </summary>
internal static class OntapReader
{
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

        // First request outside a section: a rejection of the account should end the job, not end up as a hint.
        ctx.Step(Tr("Read cluster (logon)"));
        var cluster = await api.GetAsync(StorageApiPolicy.OntapCluster, ct).ConfigureAwait(false);
        // An empty object does not show that ONTAP checked the account here: then do not read further.
        if (cluster.Body is { } c && Text(c, "uuid") is null && Text(c, "name") is null)
            throw new IOException(Tr("ONTAP: reply to the first request has no cluster name or ID (not an ONTAP system?)"));
        ctx.MarkLoginAccepted();
        if (cluster.Problem is { } clusterProblem) Missing(ctx, "Cluster", clusterProblem);
        else Cluster(cluster.Body!.Value, system);

        // complete: false for lists that deliberately fetch only an excerpt (the latest events); there "more available" is
        // normal.
        async Task Read(string what, string request, Action<JsonElement> map, bool complete = true)
        {
            await ctx.SectionAsync(Tr($"Read {what}"), async () =>
            {
                // After a 401 no further request goes out; the abort is already recorded as a hint.
                if (api.Stopped) return;
                var reply = await api.GetAsync(request, ct).ConfigureAwait(false);
                if (reply.Problem is { } problem)
                {
                    Missing(ctx, what, problem);
                    return;
                }
                if (reply.Truncated && complete)
                {
                    ctx.Output.Warnings.Add(Tr($"{what}: more than {StorageApiPolicy.OntapMaxRecords} entries or ONTAP time limit "
                                               + $"reached; only those returned were used"));
                    ctx.Output.Status = Core.Model.CollectStatus.Partial;
                }
                foreach (var record in Records(reply.Body!.Value)) map(record);
            }).ConfigureAwait(false);
        }

        await Read(Tr("Node"), StorageApiPolicy.OntapNodes, n => Add(data, "controllers", Node(n))).ConfigureAwait(false);
        await Read("Aggregates", StorageApiPolicy.OntapAggregates, a => Add(data, "pools", Aggregate(a))).ConfigureAwait(false);
        await Read("Volumes", StorageApiPolicy.OntapVolumes, v => Add(data, "volumes", Volume(v))).ConfigureAwait(false);
        await Read("LUNs", StorageApiPolicy.OntapLuns, l =>
        {
            Add(data, "luns", Lun(l));
            foreach (var map in Items(l, "lun_maps"))
                Add(data, "mappings", Row(("volume", Text(l, "name")), ("host", Text(map, "igroup.name")), ("lun", Text(map, "logical_unit_number")),
                    ("svm", Text(l, "svm.name"))));
        }).ConfigureAwait(false);
        await Read(Tr("Initiator groups"), StorageApiPolicy.OntapIgroups, g => Add(data, "hosts", Row(
            ("name", Text(g, "name")), ("svm", Text(g, "svm.name")), ("type", Join(" ", Text(g, "protocol"), Text(g, "os_type"))),
            ("ids", Names(g, "initiators", "name"))))).ConfigureAwait(false);
        await Read("SVMs", StorageApiPolicy.OntapSvms, s => Add(data, "svms", Svm(s))).ConfigureAwait(false);
        await Read(Tr("SMB shares"), StorageApiPolicy.OntapCifsShares, s => Add(data, "shares", Share(s))).ConfigureAwait(false);
        await Read(Tr("NFS export policies"), StorageApiPolicy.OntapExportPolicies, e => Add(data, "exports", Export(e))).ConfigureAwait(false);
        await Read(Tr("Network interfaces"), StorageApiPolicy.OntapInterfaces, i => Add(data, "interfaces", Interface(i))).ConfigureAwait(false);
        await Read("Ports", StorageApiPolicy.OntapPorts, p => Add(data, "ports", Port(p))).ConfigureAwait(false);
        await Read("SnapMirror", StorageApiPolicy.OntapSnapMirror, r => Add(data, "replication", SnapMirror(r))).ConfigureAwait(false);
        await Read(Tr("Snapshot policies"), StorageApiPolicy.OntapSnapshotPolicies, p => Add(data, "snapshotPolicies", SnapshotPolicy(p))).ConfigureAwait(false);
        await Read(Tr("Drives"), StorageApiPolicy.OntapDisks, d => Add(data, "disks", Disk(d))).ConfigureAwait(false);
        await Read("Shelves", StorageApiPolicy.OntapShelves, s => Add(data, "shelves", Row(
            ("name", Text(s, "name")), ("model", Text(s, "model")), ("serial", Text(s, "serial_number")), ("module", Text(s, "module_type")),
            ("disks", Text(s, "disk_count")), ("status", Text(s, "state"))))).ConfigureAwait(false);
        await Read(Tr("Licenses"), StorageApiPolicy.OntapLicenses, l => Add(data, "licenses", License(l))).ConfigureAwait(false);
        await Read(Tr("Accounts"), StorageApiPolicy.OntapAccounts, a => Add(data, "accounts", Account(a))).ConfigureAwait(false);
        await Read(Tr("Events"), StorageApiPolicy.OntapEvents, e => Add(data, "events", Row(
            ("time", Text(e, "time")), ("severity", Text(e, "message.severity")), ("node", Text(e, "node.name")), ("name", Text(e, "message.name")),
            // Free text of the system: redact like the output of the storage CLIs.
            ("text", Redacted(e, "log_message")))), complete: false).ConfigureAwait(false);

        // Overall picture from the nodes: model, serial numbers, status.
        var nodes = data["controllers"]!.AsArray();
        SetText(system, "model", JoinDistinct(nodes.Select(n => Str(n, "model"))));
        SetText(system, "serial", JoinDistinct(nodes.Select(n => Str(n, "serial"))));
        var problems = Problems(data);
        data["problems"] = problems;
        // ONTAP reports no overall status: derive it from the problems, but "OK" only if all sections were read.
        SetText(system, "health", problems.Count > 0 ? Tr("Problems reported")
            : ctx.Output.Status == Core.Model.CollectStatus.Partial ? null : "OK");

        data["platform"] = platform.Id;
        data["vendor"] = platform.Vendor;
        data["family"] = platform.Family;
        data["port"] = port;
        data["detectedBy"] = Tr("Project list");
        data["api"] = Tr("ONTAP REST (user and password, GET only)");
        // After an abort (401 after acceptance) the partial result remains but does not claim the system: another entered
        // address of the same cluster may still read it completely with a different profile (this one is disabled for this
        // run).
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
            var reader = ctx.Published(StorageApiCollector.ReadByKey).GetValueOrDefault(key) ?? Tr("another address");
            ctx.Output.Data.Clear();
            ctx.Output.Status = Core.Model.CollectStatus.Covered;
            ctx.Output.Warnings.Add(Tr($"Documented via {reader} (same system)"));
        }
    }

    private static void Missing(CollectContext ctx, string what, string problem)
    {
        ctx.Output.Warnings.Add($"{what}: {problem}");
        ctx.Output.Status = Core.Model.CollectStatus.Partial;
    }

    // ---------- Mapping ----------

    private static void Cluster(JsonElement c, JsonObject system)
    {
        SetText(system, "name", Text(c, "name"));
        SetText(system, "uuid", Text(c, "uuid"));
        SetText(system, "firmware", Version(Text(c, "version.full")));
        // Free text written by administrators (location, contact, comments): redact like the output of the storage CLIs.
        SetText(system, "location", Redacted(c, "location"));
        SetText(system, "contact", Redacted(c, "contact"));
        SetText(system, "timezone", Text(c, "timezone.name"));
        SetText(system, "dnsDomains", Strings(c, "dns_domains"));
        SetText(system, "dnsServers", Strings(c, "name_servers"));
        SetText(system, "ntpServers", Strings(c, "ntp_servers"));
        SetText(system, "managementIp", Names(c, "management_interfaces", "ip.address"));
    }

    /// <summary>"NetApp Release 9.13.1P5: Tue Oct 01 …" becomes "ONTAP 9.13.1P5".</summary>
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
            ("type", Text(v, "type")), ("style", Text(v, "style")), ("svmRoot", Bool(v, "is_svm_root") == true ? Tr("yes") : null),
            ("path", Text(v, "nas.path")), ("securityStyle", Text(v, "nas.security_style")), ("snapshotPolicy", Text(v, "snapshot_policy.name")),
            ("guarantee", Text(v, "guarantee.type")),
            ("efficiency", Join(", ", Text(v, "efficiency.dedupe") is { } d ? "Dedupe " + d : null,
                Text(v, "efficiency.compression") is { } k ? Tr($"Compression {k}") : null)));
    }

    private static JsonObject Lun(JsonElement l) => Row(
        ("name", Text(l, "name")), ("svm", Text(l, "svm.name")), ("size", Size(Long(l, "space.size"))), ("used", Size(Long(l, "space.used"))),
        ("osType", Text(l, "os_type")), ("serial", Text(l, "serial_number")), ("status", Text(l, "status.state")),
        ("mapped", Bool(l, "status.mapped") is { } m ? (m ? Tr("yes") : Tr("no")) : null));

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
            ("abe", Bool(s, "access_based_enumeration") is { } abe ? (abe ? Tr("yes") : Tr("no")) : null),
            ("encryption", Bool(s, "encryption") is { } enc ? (enc ? Tr("yes") : Tr("no")) : null));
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
        ("status", Text(i, "state")), ("enabled", Bool(i, "enabled") is { } en ? (en ? Tr("yes") : Tr("no")) : null), ("services", Strings(i, "services")));

    private static JsonObject Port(JsonElement p) => Row(
        ("node", Text(p, "node.name")), ("name", Text(p, "name")), ("type", Text(p, "type")),
        ("speed", Long(p, "speed") is { } s ? s.ToString(Inv) + " Mbit/s" : null), ("status", Text(p, "state")), ("mtu", Text(p, "mtu")),
        ("broadcastDomain", Text(p, "broadcast_domain.name")),
        ("vlan", Text(p, "vlan.tag") is { } tag ? Join(Tr(" on "), tag, Text(p, "vlan.base_port.name")) : null),
        ("lagMembers", Names(p, "lag.member_ports", "name")));

    private static JsonObject SnapMirror(JsonElement r)
    {
        var healthy = Bool(r, "healthy");
        var state = Text(r, "state");
        return Row(("name", Text(r, "destination.path")), ("partner", Text(r, "source.path")),
            ("status", healthy == false ? Join(", ", state, Tr("not healthy")) : state), ("healthy", healthy is { } h ? (h ? Tr("yes") : Tr("no")) : null),
            // Redact first, then truncate (as in Redacted), so that no half secret remains.
            ("reason", string.Join(", ", Items(r, "unhealthy_reason").Select(x => Redacted(x, "message")).Where(x => x is not null)) is { Length: > 0 } reason ? reason : null), ("lag", Text(r, "lag_time")),
            ("policy", Join(" ", Text(r, "policy.name"), Text(r, "policy.type") is { } t ? $"({t})" : null)));
    }

    private static JsonObject SnapshotPolicy(JsonElement p)
    {
        var copies = Items(p, "copies").Select(c => Join(" ", Text(c, "schedule.name"), Text(c, "count") is { } n ? "×" + n : null)).Where(x => x is not null);
        return Row(("svm", Text(p, "svm.name")), ("name", Text(p, "name")), ("enabled", Bool(p, "enabled") is { } e ? (e ? Tr("yes") : Tr("no")) : null),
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

    /// <summary>Only name, owner, role, lock and login methods; the API delivers no passwords, and nothing else is taken
    /// over.</summary>
    private static JsonObject Account(JsonElement a)
    {
        var apps = Items(a, "applications").Select(x =>
        {
            var methods = Strings(x, "authentication_methods");
            var second = Text(x, "second_authentication_method") is { } s && s != "none" ? " + " + s : "";
            return Text(x, "application") is { } app ? $"{app}{(methods is null ? "" : $" ({methods}{second})")}" : null;
        }).Where(x => x is not null);
        return Row(("name", Text(a, "name")), ("owner", Text(a, "owner.name")), ("role", Text(a, "role.name")),
            ("locked", Bool(a, "locked") is { } l ? (l ? Tr("yes") : Tr("no")) : null),
            ("applications", string.Join(", ", apps) is { Length: > 0 } list ? list : null));
    }

    // ---------- Problems reported by the system (no thresholds of our own) ----------

    private static readonly HashSet<string> GoodNode = new(StringComparer.OrdinalIgnoreCase) { "up" };
    private static readonly HashSet<string> GoodAggregate = new(StringComparer.OrdinalIgnoreCase) { "online" };
    private static readonly HashSet<string> GoodVolume = new(StringComparer.OrdinalIgnoreCase) { "online" };
    /// <summary>Drives: in use, spare, at the partner or zeroing (new spare) are normal.</summary>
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
            problems.Add(Tr($"{bad.Count} {what} not OK: {names}{(bad.Count > 5 ? " …" : "")}"));
        }
        Check("controllers", GoodNode, Tr("Node"), "name");
        Check("pools", GoodAggregate, Tr("aggregate(s)"), "name");
        Check("volumes", GoodVolume, Tr("volume(s)"), "name");
        Check("disks", GoodDisk, Tr("drive(s)"), "location");
        Check("shelves", GoodShelf, Tr("shelf/shelves"), "name");
        var unhealthy = data["replication"]!.AsArray().Where(r => Str(r, "healthy") == Tr("no")).ToList();
        if (unhealthy.Count > 0)
            problems.Add(Tr($"{unhealthy.Count} SnapMirror relationship(s) not healthy: "
                            + $"{string.Join(", ", unhealthy.Take(5).Select(r => Str(r, "name") ?? "?"))}{(unhealthy.Count > 5 ? " …" : "")}"));
        var down = data["interfaces"]!.AsArray().Where(i => Str(i, "enabled") == Tr("yes") && Str(i, "status") is { } s && s != "up").ToList();
        if (down.Count > 0)
            problems.Add(Tr($"{down.Count} enabled network interface(s) not active: "
                            + $"{string.Join(", ", down.Take(5).Select(i => Str(i, "name") ?? "?"))}{(down.Count > 5 ? " …" : "")}"));
        var events = data["events"]!.AsArray();
        if (events.Count > 0)
            problems.Add(Tr($"{events.Count} emergencies, alerts or errors among the latest events (see the Events section)"));
        return new JsonArray(problems.Select(p => (JsonNode)JsonValue.Create(p)).ToArray());
    }

    // ---------- JSON helpers (named fields only) ----------

    private static IEnumerable<JsonElement> Records(JsonElement body) =>
        body.TryGetProperty("records", out var r) && r.ValueKind == JsonValueKind.Array ? r.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.Object) : [];
}
