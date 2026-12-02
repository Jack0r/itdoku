using System.Text.Json;
using System.Text.Json.Nodes;
using ItDoku.Collectors.Engine;
using ItDoku.Transports.Http;
using static ItDoku.Collectors.StorageApi.StorageJson;

namespace ItDoku.Collectors.StorageApi;

/// <summary>
/// Dell PowerStore über die REST-API ins Modell der Speichersysteme: Appliances, Hardware (Knoten, Gehäuse, Laufwerke, Netzteile,
/// Lüfter), Volumes, Hosts und Zuordnungen, NAS-Server mit Dateisystemen, SMB-Freigaben und NFS-Exporten, Netzwerk, Replikation,
/// Schutzrichtlinien, Konten und aktive Alarme. Übernommen werden nur benannte Felder. Feldnamen nach dem OpenAPI-Spec 4.1 von Dell;
/// an einem echten System ist nichts geprüft.
/// </summary>
internal static class PowerStoreReader
{
    private static readonly string[] ListKeys =
    [
        "controllers", "hardware", "disks", "shelves", "volumes", "hosts", "mappings", "svms", "filesystems", "shares", "exports",
        "interfaces", "ports", "replication", "snapshotPolicies", "accounts", "events",
    ];

    /// <summary>So viele aktive Alarme kommen höchstens ins Dokument (die neuesten).</summary>
    internal const int MaxEvents = 50;

    public static async Task ReadAsync(CollectContext ctx, SafePowerStoreApi api, StorageApiPlatform platform, int port, CancellationToken ct)
    {
        var data = new JsonObject { ["system"] = new JsonObject() };
        foreach (var list in ListKeys) data[list] = new JsonArray();
        var system = data["system"]!.AsObject();

        // Anmeldung außerhalb eines Abschnitts: Eine Ablehnung des Kontos soll den Auftrag beenden, nicht als Hinweis enden.
        ctx.Step("Anmelden");
        await api.LoginAsync(ct).ConfigureAwait(false);
        ctx.MarkLoginAccepted();

        // complete: false bei Listen, die bewusst nur einen Ausschnitt zeigen (Alarme); dort ist „mehr da“ kein Hinweis wert.
        async Task Read(string what, string request, Action<JsonElement> map, bool complete = true)
        {
            await ctx.SectionAsync($"{what} lesen", async () =>
            {
                if (api.Stopped) return;
                var reply = await api.GetAsync(request, ct).ConfigureAwait(false);
                if (reply.Problem is { } problem)
                {
                    ctx.Output.Warnings.Add($"{what}: {problem}");
                    ctx.Output.Status = Core.Model.CollectStatus.Partial;
                    return;
                }
                if (reply.Truncated && complete)
                {
                    ctx.Output.Warnings.Add($"{what}: mehr als {StorageApiPolicy.PowerStoreMaxRecords} Einträge; nur die gelieferten übernommen");
                    ctx.Output.Status = Core.Model.CollectStatus.Partial;
                }
                foreach (var record in reply.Body!.Value.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.Object)) map(record);
            }).ConfigureAwait(false);
        }

        // Version zuerst: Davon hängt ab, ob die Volumes mit Belegung gelesen werden können (Feld erst ab PowerStoreOS 3.0).
        var versions = new List<(string? Appliance, string? Release, bool Cluster)>();
        await Read("Software", StorageApiPolicy.PowerStoreSoftware,
            s => versions.Add((Text(s, "appliance.name"), Text(s, "release_version"), Bool(s, "is_cluster") == true))).ConfigureAwait(false);
        var release = versions.FirstOrDefault(v => v.Cluster).Release ?? versions.Select(v => v.Release).FirstOrDefault(r => r is not null);
        SetText(system, "firmware", release is null ? null : "PowerStoreOS " + release);

        await Read("Cluster", StorageApiPolicy.PowerStoreCluster, c =>
        {
            SetText(system, "name", Text(c, "name"));
            SetText(system, "uuid", Text(c, "global_id"));
            SetText(system, "managementIp", Text(c, "management_address"));
            SetText(system, "state", Text(c, "state"));
            SetText(system, "encryption", Bool(c, "is_encryption_enabled") is { } e ? (e ? "ja" : "nein") : null);
        }).ConfigureAwait(false);
        await Read("Appliances", StorageApiPolicy.PowerStoreAppliances, a => Add(data, "controllers", Row(
            ("name", Text(a, "name")), ("model", Text(a, "model")), ("serial", Text(a, "service_tag")),
            ("expressCode", Text(a, "express_service_code")), ("faultTolerance", Text(a, "drive_failure_tolerance_level")),
            ("version", versions.FirstOrDefault(v => !v.Cluster && v.Appliance == Text(a, "name")).Release)))).ConfigureAwait(false);
        await Read("Hardware", StorageApiPolicy.PowerStoreHardware, h => Hardware(data, h)).ConfigureAwait(false);
        await Read("Volumes", AtLeast(release, 3) ? StorageApiPolicy.PowerStoreVolumesUsed : StorageApiPolicy.PowerStoreVolumes,
            v => Add(data, "volumes", Volume(v))).ConfigureAwait(false);
        await Read("Hosts", StorageApiPolicy.PowerStoreHosts, h => Add(data, "hosts", Row(
            ("name", Text(h, "name")), ("group", Text(h, "host_group.name")), ("type", Text(h, "os_type")),
            ("ids", Names(h, "host_initiators", "port_name"))))).ConfigureAwait(false);
        await Read("Zuordnungen", StorageApiPolicy.PowerStoreMappings, m => Add(data, "mappings", Row(
            ("volume", Text(m, "volume.name")),
            ("host", Text(m, "host.name") ?? (Text(m, "host_group.name") is { } g ? g + " (Hostgruppe)" : null)),
            ("lun", Text(m, "logical_unit_number"))))).ConfigureAwait(false);
        await Read("NAS-Server", StorageApiPolicy.PowerStoreNasServers, n => Add(data, "svms", Row(
            ("name", Text(n, "name")), ("status", Text(n, "operational_status"))))).ConfigureAwait(false);
        await Read("Dateisysteme", StorageApiPolicy.PowerStoreFileSystems, f =>
        {
            var size = Long(f, "size_total");
            var used = Long(f, "size_used");
            Add(data, "filesystems", Row(("name", Text(f, "name")), ("svm", Text(f, "nas_server.name")), ("size", Size(size)), ("used", Size(used)),
                ("usedPercent", Percent(used, size)), ("access", Text(f, "access_policy")), ("protectionPolicy", Text(f, "protection_policy.name"))));
        }).ConfigureAwait(false);
        await Read("SMB-Freigaben", StorageApiPolicy.PowerStoreSmbShares, s => Add(data, "shares", Row(
            ("name", Text(s, "name")), ("path", Text(s, "path")), ("filesystem", Text(s, "file_system.name")), ("comment", Redacted(s, "description")),
            ("abe", YesNo(s, "is_ABE_enabled")), ("encryption", YesNo(s, "is_encryption_enabled"))))).ConfigureAwait(false);
        await Read("NFS-Exporte", StorageApiPolicy.PowerStoreNfsExports, e => Add(data, "exports", Export(e))).ConfigureAwait(false);
        await Read("Netzwerkadressen", StorageApiPolicy.PowerStoreAddresses, a => Add(data, "interfaces", Row(
            ("name", Text(a, "name")), ("ip", Text(a, "address") is { } ip ? (Text(a, "network.prefix_length") is { } len ? $"{ip}/{len}" : ip) : null),
            ("network", Text(a, "network.name")), ("vlan", Text(a, "network.vlan_id")), ("gateway", Text(a, "network.gateway")),
            ("appliance", Text(a, "appliance.name")), ("services", Strings(a, "purposes"))))).ConfigureAwait(false);
        await Read("Ethernet-Ports", StorageApiPolicy.PowerStoreEthPorts, p => Add(data, "ports", Port(p, "Ethernet"))).ConfigureAwait(false);
        await Read("FC-Ports", StorageApiPolicy.PowerStoreFcPorts, p => Add(data, "ports", Port(p, "FC"))).ConfigureAwait(false);
        await Read("Replikation", StorageApiPolicy.PowerStoreReplication, r => Add(data, "replication", Row(
            ("name", Text(r, "resource_type")), ("partner", Text(r, "remote_system.name")), ("role", Text(r, "role")), ("status", Text(r, "state")),
            ("lastSync", Text(r, "last_sync_timestamp"))))).ConfigureAwait(false);
        await Read("Schutzrichtlinien", StorageApiPolicy.PowerStorePolicies, p => Add(data, "snapshotPolicies", Policy(p))).ConfigureAwait(false);

        var roles = new Dictionary<string, string>(StringComparer.Ordinal);
        await Read("Rollen", StorageApiPolicy.PowerStoreRoles, r =>
        {
            if (Text(r, "id") is { } id && Text(r, "name") is { } name) roles[id] = name;
        }).ConfigureAwait(false);
        await Read("Konten", StorageApiPolicy.PowerStoreUsers, u => Add(data, "accounts", Row(
            ("name", Text(u, "name")), ("role", Text(u, "role_id") is { } id ? roles.GetValueOrDefault(id, id) : null),
            ("locked", YesNo(u, "is_locked")), ("builtIn", YesNo(u, "is_built_in")),
            ("defaultPassword", YesNo(u, "is_default_password"))))).ConfigureAwait(false);

        var alerts = new List<JsonElement>();
        await Read("Alarme", StorageApiPolicy.PowerStoreAlerts, alerts.Add, complete: false).ConfigureAwait(false);
        // Nur Major und Critical, die neuesten zuerst (wie bei ONTAP: Notfälle, Alarme und Fehler).
        foreach (var e in alerts.Where(a => Text(a, "severity") is "Critical" or "Major")
                     .OrderByDescending(a => Text(a, "generated_timestamp"), StringComparer.Ordinal).Take(MaxEvents))
            Add(data, "events", Row(("time", Text(e, "generated_timestamp")), ("severity", Text(e, "severity")),
                ("node", Join(" ", Text(e, "resource_type"), Text(e, "resource_name"))), ("text", Redacted(e, "description_l10n")),
                ("acknowledged", YesNo(e, "is_acknowledged"))));

        await Read("NTP", StorageApiPolicy.PowerStoreNtp, n => SetText(system, "ntpServers", Strings(n, "addresses"))).ConfigureAwait(false);
        await Read("DNS", StorageApiPolicy.PowerStoreDns, d => SetText(system, "dnsServers", Strings(d, "addresses"))).ConfigureAwait(false);

        // Gesamtbild aus den Appliances: Modell und Service-Tags.
        var appliances = data["controllers"]!.AsArray();
        SetText(system, "model", JoinDistinct(appliances.Select(n => Str(n, "model"))));
        SetText(system, "serial", JoinDistinct(appliances.Select(n => Str(n, "serial"))));
        var problems = Problems(data);
        data["problems"] = problems;
        SetText(system, "health", problems.Count > 0 ? "Probleme gemeldet"
            : ctx.Output.Status == Core.Model.CollectStatus.Partial ? null : "OK");

        data["platform"] = platform.Id;
        data["vendor"] = platform.Vendor;
        data["family"] = platform.Family;
        data["port"] = port;
        data["detectedBy"] = "Projektliste";
        data["api"] = "PowerStore REST (Sitzung, nur GET; Abmelden per POST)";
        // Nach einem Abbruch (401 mitten im Lesen) bleibt das Teilergebnis stehen, beansprucht das System aber nicht.
        if (api.Stopped)
        {
            ctx.Output.Data["storageapi"] = data;
            ctx.Output.Status = Core.Model.CollectStatus.Partial;
            return;
        }
        // Ohne Cluster-Kennung (z. B. 403 auf cluster) erkennen die Service-Tags der Appliances dasselbe System an zweiter Adresse.
        var key = "storageapi:" + platform.Id + ":"
                  + (Str(system, "uuid") ?? Str(system, "serial") ?? ctx.Target.Address.Trim().ToLowerInvariant());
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

    /// <summary>Ob eine Version wie „3.6.0.0“ mindestens die Hauptversion hat; ohne lesbare Version nein (dann die ältere Anfrage).</summary>
    internal static bool AtLeast(string? release, int major) =>
        release is not null && int.TryParse(release.Split('.', 2)[0], System.Globalization.NumberStyles.None, Inv, out var m) && m >= major;

    // ---------- Abbildung ----------

    private static void Hardware(JsonObject data, JsonElement h)
    {
        var type = Text(h, "type");
        var status = Text(h, "lifecycle_state");
        switch (type)
        {
            // Leere Einschübe sind keine Laufwerke.
            case "Drive" when status == "Empty":
                break;
            case "Drive":
                Add(data, "disks", Row(("location", Text(h, "name")), ("slot", Text(h, "slot")), ("type", Text(h, "extra_details.drive_type")),
                    ("size", Size(Long(h, "extra_details.size"))), ("firmware", Text(h, "extra_details.firmware_version")),
                    ("serial", Text(h, "serial_number")), ("part", Text(h, "part_number")), ("appliance", Text(h, "appliance.name")), ("status", status)));
                break;
            case "Base_Enclosure" or "Expansion_Enclosure":
                Add(data, "shelves", Row(("name", Text(h, "name")), ("type", type == "Base_Enclosure" ? "Basisgehäuse" : "Erweiterungsgehäuse"),
                    ("model", Text(h, "extra_details.enclosure_model_description")), ("serial", Text(h, "serial_number")),
                    ("part", Text(h, "part_number")), ("appliance", Text(h, "appliance.name")), ("status", status)));
                break;
            default:
                Add(data, "hardware", Row(("name", Text(h, "name")), ("type", type), ("model", Text(h, "extra_details.model_name") ?? Text(h, "extra_details.cpu_model")),
                    ("serial", Text(h, "serial_number")), ("part", Text(h, "part_number")), ("appliance", Text(h, "appliance.name")), ("status", status)));
                break;
        }
    }

    private static JsonObject Volume(JsonElement v)
    {
        var size = Long(v, "size");
        var used = Long(v, "logical_used");
        return Row(("name", Text(v, "name")), ("pool", Text(v, "appliance.name")), ("size", Size(size)), ("used", Size(used)),
            ("usedPercent", Percent(used, size)), ("wwn", Text(v, "wwn")), ("status", Text(v, "state")),
            ("snapshotPolicy", Text(v, "protection_policy.name")), ("replicationTarget", Bool(v, "is_replication_destination") == true ? "ja" : null));
    }

    private static JsonObject Export(JsonElement e)
    {
        var rules = new[]
        {
            Strings(e, "read_write_hosts") is { } rw ? "rw " + rw : null,
            Strings(e, "read_only_hosts") is { } ro ? "ro " + ro : null,
            Strings(e, "read_write_root_hosts") is { } rwr ? "rw+root " + rwr : null,
            Strings(e, "read_only_root_hosts") is { } ror ? "ro+root " + ror : null,
            Strings(e, "no_access_hosts") is { } no ? "kein Zugriff " + no : null,
        }.Where(x => x is not null);
        return Row(("name", Text(e, "name")), ("path", Text(e, "path")), ("filesystem", Text(e, "file_system.name")),
            ("defaultAccess", Text(e, "default_access")), ("security", Text(e, "min_security")),
            ("rules", string.Join("; ", rules) is { Length: > 0 } r ? r : null));
    }

    private static JsonObject Port(JsonElement p, string kind) => Row(
        ("node", Text(p, "appliance.name")), ("name", Text(p, "name")), ("type", kind), ("speed", Text(p, "current_speed")?.Replace('_', ' ')),
        ("mtu", Text(p, "current_mtu")), ("wwn", Text(p, "wwn")), ("status", Bool(p, "is_link_up") is { } up ? (up ? "verbunden" : "nicht verbunden") : null));

    private static JsonObject Policy(JsonElement p)
    {
        var rules = Items(p, "snapshot_rules").Select(r => Join(" ", Text(r, "name"),
            Text(r, "interval") is { } i ? $"({Interval(i)})" : Text(r, "time_of_day") is { } t ? $"(täglich {t})" : null,
            Text(r, "desired_retention") is { } keep ? $"{keep} h aufbewahren" : null)).Where(x => x is not null);
        return Row(("name", Text(p, "name")), ("copies", string.Join(", ", rules) is { Length: > 0 } c ? c : null),
            ("replication", Names(p, "replication_rules", "name")), ("comment", Redacted(p, "description")));
    }

    /// <summary>Intervall einer Snapshot-Regel auf Deutsch (Werte laut Spec); Unbekanntes bleibt lesbar stehen.</summary>
    internal static string Interval(string value) => value switch
    {
        "Five_Minutes" => "alle 5 Minuten",
        "Fifteen_Minutes" => "alle 15 Minuten",
        "Thirty_Minutes" => "alle 30 Minuten",
        "One_Hour" => "stündlich",
        "Two_Hours" => "alle 2 Stunden",
        "Three_Hours" => "alle 3 Stunden",
        "Four_Hours" => "alle 4 Stunden",
        "Six_Hours" => "alle 6 Stunden",
        "Eight_Hours" => "alle 8 Stunden",
        "Twelve_Hours" => "alle 12 Stunden",
        "One_Day" => "täglich",
        _ => "alle " + value.Replace('_', ' '),
    };

    private static string? YesNo(JsonElement e, string path) => Bool(e, path) is { } b ? (b ? "ja" : "nein") : null;

    // ---------- Vom System gemeldete Probleme (keine eigenen Schwellen) ----------

    /// <summary>Hardware: gesund oder ein leerer Steckplatz sind normal.</summary>
    private static readonly HashSet<string> GoodHardware = new(StringComparer.OrdinalIgnoreCase) { "Healthy", "Empty" };
    private static readonly HashSet<string> GoodVolume = new(StringComparer.OrdinalIgnoreCase) { "Ready" };
    private static readonly HashSet<string> BadNasServer = new(StringComparer.OrdinalIgnoreCase) { "Degraded", "Failover", "Unknown" };
    private static readonly HashSet<string> BadReplication = new(StringComparer.OrdinalIgnoreCase) { "Error", "Fractured", "System_Paused" };

    internal static JsonArray Problems(JsonObject data)
    {
        var problems = new List<string>();
        void Check(string array, Func<string, bool> bad, string what, string nameKey)
        {
            var found = data[array]!.AsArray().Where(x => Str(x, "status") is { } s && bad(s)).ToList();
            if (found.Count == 0) return;
            var names = string.Join(", ", found.Take(5).Select(x => $"{Str(x, nameKey) ?? "?"} ({Str(x, "status")})"));
            problems.Add($"{found.Count} {what} nicht in Ordnung: {names}{(found.Count > 5 ? " …" : "")}");
        }
        Check("hardware", s => !GoodHardware.Contains(s), "Hardware-Komponente(n)", "name");
        Check("shelves", s => !GoodHardware.Contains(s), "Gehäuse", "name");
        Check("disks", s => !GoodHardware.Contains(s), "Laufwerk(e)", "location");
        Check("volumes", s => !GoodVolume.Contains(s), "Volume(s)", "name");
        Check("svms", BadNasServer.Contains, "NAS-Server", "name");
        Check("replication", BadReplication.Contains, "Replikation(en)", "partner");
        var defaults = data["accounts"]!.AsArray().Where(a => Str(a, "defaultPassword") == "ja").ToList();
        if (defaults.Count > 0)
            problems.Add($"{defaults.Count} Konto/Konten mit Standardkennwort: " + string.Join(", ", defaults.Take(5).Select(a => Str(a, "name") ?? "?")));
        var events = data["events"]!.AsArray();
        if (events.Count > 0)
            problems.Add($"{events.Count} aktive Alarme der Stufe Major oder Critical (siehe Abschnitt Alarme)");
        return new JsonArray(problems.Select(p => (JsonNode)JsonValue.Create(p)).ToArray());
    }
}
