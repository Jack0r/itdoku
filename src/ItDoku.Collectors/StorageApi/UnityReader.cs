using System.Text.Json;
using System.Text.Json.Nodes;
using ItDoku.Collectors.Engine;
using ItDoku.Transports.Http;
using static ItDoku.Collectors.StorageApi.StorageJson;

namespace ItDoku.Collectors.StorageApi;

/// <summary>
/// Dell Unity / Unity XT über die REST-API ins Modell der Speichersysteme: Storage-Prozessoren, Gehäuse (DPE, DAE), Hardware
/// (Netzteile, Lüfter, Batterien, I/O-Module), Laufwerke, Pools, LUNs, Hosts mit Initiatoren und Zuordnungen, NAS-Server mit
/// Dateisystemen, SMB-Freigaben und NFS-Exporten, Netzwerk, Replikation, Konten, Lizenzen und aktive Alarme. Übernommen werden nur
/// benannte Felder, aus „health“ nur der Wert (nie die Texte des Geräts). Feldnamen nach dem REST API Reference Guide 5.4 von Dell;
/// an einem echten System ist nichts geprüft.
/// </summary>
internal static class UnityReader
{
    private static readonly string[] ListKeys =
    [
        "controllers", "shelves", "hardware", "disks", "pools", "volumes", "hosts", "mappings", "svms", "filesystems", "shares", "exports",
        "interfaces", "ports", "replication", "accounts", "licenses", "events",
    ];

    /// <summary>So viele aktive Alarme kommen höchstens ins Dokument (die neuesten; so viele fragt ITDoku auch nur an).</summary>
    internal const int MaxEvents = 50;

    public static async Task ReadAsync(CollectContext ctx, SafeUnityApi api, StorageApiPlatform platform, int port, CancellationToken ct)
    {
        var data = new JsonObject { ["system"] = new JsonObject() };
        foreach (var list in ListKeys) data[list] = new JsonArray();
        var system = data["system"]!.AsObject();

        // Erkennung und Anmeldung außerhalb eines Abschnitts: Ein fremder Dienst oder eine Ablehnung beendet den Auftrag.
        ctx.Step("Erkennen");
        await api.IdentifyAsync(ct).ConfigureAwait(false);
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
                    ctx.Output.Warnings.Add($"{what}: mehr als {StorageApiPolicy.UnityMaxRecords} Einträge; nur die gelieferten übernommen");
                    ctx.Output.Status = Core.Model.CollectStatus.Partial;
                }
                foreach (var record in reply.Body!.Value.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.Object)) map(record);
            }).ConfigureAwait(false);
        }

        await Read("System", StorageApiPolicy.UnitySystem, s =>
        {
            SetText(system, "name", Text(s, "name"));
            SetText(system, "model", Text(s, "model"));
            SetText(system, "serial", Text(s, "serialNumber"));
            SetText(system, "platform", Text(s, "platform"));
            SetText(system, "allFlash", YesNo(s, "isAllFlash"));
            SetText(system, "systemHealth", Health(s));
        }).ConfigureAwait(false);
        // Mehrere Einträge sind nicht zu erwarten; dann gilt der erste.
        await Read("Software", StorageApiPolicy.UnitySoftware, v =>
        {
            if (Str(system, "firmware") is null)
                SetText(system, "firmware", (Text(v, "fullVersion") ?? Text(v, "version")) is { } ver ? "Unity OE " + ver : null);
        }).ConfigureAwait(false);
        // Rückfall auf die Erkennung (ohne Anmeldung gelesen, daher wie jeder Gerätetext bereinigt und gekürzt).
        if (Str(system, "firmware") is null && Clean(api.Identity.Version) is { } identified) SetText(system, "firmware", "Unity OE " + identified);
        if (Str(system, "model") is null) SetText(system, "model", Clean(api.Identity.Model));
        if (Str(system, "name") is null) SetText(system, "name", Clean(api.Identity.Name));

        await Read("Storage-Prozessoren", StorageApiPolicy.UnityStorageProcessors, p => Add(data, "controllers", Row(
            ("name", Text(p, "name")), ("model", Text(p, "model")), ("serial", Text(p, "emcSerialNumber")),
            ("memory", Long(p, "memorySize") is { } mb ? Size(mb * 1024 * 1024) : null), ("status", Status(p))))).ConfigureAwait(false);
        string? dpeSerial = null;
        await Read("DPE", StorageApiPolicy.UnityDpes, e =>
        {
            dpeSerial ??= Text(e, "emcSerialNumber");
            Add(data, "shelves", Enclosure(e, "DPE (mit Storage-Prozessoren)"));
        }).ConfigureAwait(false);
        await Read("DAE", StorageApiPolicy.UnityDaes, e => Add(data, "shelves", Enclosure(e, "DAE (Erweiterung)"))).ConfigureAwait(false);
        await Read("Netzteile", StorageApiPolicy.UnityPowerSupplies, h => Add(data, "hardware", Part(h, "Netzteil"))).ConfigureAwait(false);
        await Read("Lüfter", StorageApiPolicy.UnityFans, h => Add(data, "hardware", Part(h, "Lüfter"))).ConfigureAwait(false);
        await Read("Batterien", StorageApiPolicy.UnityBatteries, h => Add(data, "hardware", Part(h, "Batterie"))).ConfigureAwait(false);
        await Read("I/O-Module", StorageApiPolicy.UnityIoModules, h => Add(data, "hardware", Part(h, "I/O-Modul"))).ConfigureAwait(false);
        await Read("Laufwerke", StorageApiPolicy.UnityDisks, d => Add(data, "disks", Row(
            ("location", Text(d, "name")), ("type", Tier(Long(d, "tierType"))), ("size", Size(Long(d, "size"))),
            ("rpm", Long(d, "rpm") is > 0 and long rpm ? rpm.ToString(Inv) : null), ("firmware", Text(d, "version")), ("pool", Text(d, "pool.name")),
            ("model", Text(d, "model")), ("serial", Text(d, "emcSerialNumber")), ("status", Status(d))))).ConfigureAwait(false);

        await Read("Pools", StorageApiPolicy.UnityPools, p =>
        {
            var size = Long(p, "sizeTotal");
            var used = Long(p, "sizeUsed");
            Add(data, "pools", Row(("name", Text(p, "name")), ("raid", Raid(Long(p, "raidType"))), ("size", Size(size)), ("used", Size(used)),
                ("free", Size(Long(p, "sizeFree"))), ("usedPercent", Percent(used, size)), ("subscribed", Size(Long(p, "sizeSubscribed"))),
                ("status", Status(p))));
        }).ConfigureAwait(false);
        await Read("LUNs", StorageApiPolicy.UnityLuns, l =>
        {
            var size = Long(l, "sizeTotal");
            var allocated = Long(l, "sizeAllocated");
            Add(data, "volumes", Row(("name", Text(l, "name")), ("pool", Text(l, "pool.name")), ("size", Size(size)), ("used", Size(allocated)),
                ("usedPercent", Percent(allocated, size)), ("wwn", Text(l, "wwn")), ("thin", YesNo(l, "isThinEnabled")),
                ("snapshotPolicy", Text(l, "snapSchedule.name")), ("replicationTarget", Bool(l, "isReplicationDestination") == true ? "ja" : null),
                ("status", Status(l))));
        }).ConfigureAwait(false);

        // Initiatoren über die Host-ID zuordnen (Namen müssen nicht eindeutig sein).
        var initiators = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        await Read("Host-Initiatoren", StorageApiPolicy.UnityHostInitiators, i =>
        {
            if (Text(i, "parentHost.id") is { } host && Text(i, "initiatorId") is { } id)
                (initiators.TryGetValue(host, out var ids) ? ids : initiators[host] = []).Add(id);
        }).ConfigureAwait(false);
        await Read("Hosts", StorageApiPolicy.UnityHosts, h => Add(data, "hosts", Row(
            ("name", Text(h, "name")), ("type", Text(h, "osType")),
            ("ids", Text(h, "id") is { } hostId && initiators.TryGetValue(hostId, out var ids) ? string.Join(", ", ids) : null),
            ("status", Status(h))))).ConfigureAwait(false);
        await Read("Zuordnungen", StorageApiPolicy.UnityHostLuns, m => Add(data, "mappings", Row(
            ("volume", Text(m, "lun.name") ?? (Text(m, "snap.name") is { } snap ? snap + " (Snapshot)" : null)), ("host", Text(m, "host.name")),
            ("lun", Text(m, "hlu"))))).ConfigureAwait(false);

        await Read("NAS-Server", StorageApiPolicy.UnityNasServers, n => Add(data, "svms", Row(
            ("name", Text(n, "name")), ("sp", Text(n, "homeSP.name")), ("pool", Text(n, "pool.name")),
            ("replicationTarget", Bool(n, "isReplicationDestination") == true ? "ja" : null), ("status", Status(n))))).ConfigureAwait(false);
        await Read("Dateisysteme", StorageApiPolicy.UnityFileSystems, f =>
        {
            var size = Long(f, "sizeTotal");
            var used = Long(f, "sizeUsed");
            Add(data, "filesystems", Row(("name", Text(f, "name")), ("svm", Text(f, "nasServer.name")), ("pool", Text(f, "pool.name")),
                ("size", Size(size)), ("used", Size(used)), ("usedPercent", Percent(used, size)), ("status", Status(f))));
        }).ConfigureAwait(false);
        await Read("SMB-Freigaben", StorageApiPolicy.UnityCifsShares, x => Add(data, "shares", Row(
            ("name", Text(x, "name")), ("filesystem", Text(x, "filesystem.name")), ("path", Text(x, "path")), ("abe", YesNo(x, "isABEEnabled")),
            ("encryption", YesNo(x, "isEncryptionEnabled")), ("ca", YesNo(x, "isContinuousAvailabilityEnabled")),
            ("comment", Redacted(x, "description"))))).ConfigureAwait(false);
        await Read("NFS-Exporte", StorageApiPolicy.UnityNfsShares, x => Add(data, "exports", Row(
            ("name", Text(x, "name")), ("filesystem", Text(x, "filesystem.name")), ("path", Text(x, "path")),
            ("defaultAccess", NfsAccess(Long(x, "defaultAccess"))), ("security", NfsSecurity(Long(x, "minSecurity")))))).ConfigureAwait(false);

        var management = new List<string>();
        await Read("Verwaltungsadressen", StorageApiPolicy.UnityMgmtInterfaces, i =>
        {
            if (Address(i) is { } ip) management.Add(ip);
            Add(data, "interfaces", Interface(i, "Verwaltung", Text(i, "ethernetPort.name")));
        }).ConfigureAwait(false);
        SetText(system, "managementIp", management.Count > 0 ? string.Join(", ", management) : null);
        await Read("Dateischnittstellen", StorageApiPolicy.UnityFileInterfaces, i =>
            Add(data, "interfaces", Interface(i, "Datei (NAS)", Text(i, "nasServer.name")))).ConfigureAwait(false);
        await Read("iSCSI-Portale", StorageApiPolicy.UnityIscsiPortals, i =>
            Add(data, "interfaces", Interface(i, "iSCSI", Text(i, "ethernetPort.name")))).ConfigureAwait(false);
        await Read("Ethernet-Ports", StorageApiPolicy.UnityEthernetPorts, p => Add(data, "ports", Row(
            ("node", Text(p, "storageProcessor.name")), ("name", Text(p, "name")), ("type", "Ethernet"),
            ("speed", Long(p, "speed") is > 0 and long mbit ? (mbit % 1000 == 0 ? $"{mbit / 1000} Gbit/s" : $"{mbit} Mbit/s") : null),
            ("mtu", Text(p, "mtu")), ("link", Bool(p, "isLinkUp") is { } up ? (up ? "verbunden" : "nicht verbunden") : null),
            ("status", Status(p))))).ConfigureAwait(false);
        await Read("FC-Ports", StorageApiPolicy.UnityFcPorts, p => Add(data, "ports", Row(
            ("node", Text(p, "storageProcessor.name")), ("name", Text(p, "name")), ("type", "Fibre Channel"),
            ("speed", Long(p, "currentSpeed") is > 0 and long gbit ? $"{gbit} Gbit/s" : null), ("wwn", Text(p, "wwn")),
            ("status", Status(p))))).ConfigureAwait(false);

        await Read("Replikation", StorageApiPolicy.UnityReplication, r => Add(data, "replication", Row(
            ("name", Text(r, "name")), ("partner", Text(r, "remoteSystem.name")), ("role", Role(Long(r, "localRole"))),
            ("lastSync", Text(r, "lastSyncTime")), ("status", Status(r))))).ConfigureAwait(false);
        await Read("Konten", StorageApiPolicy.UnityUsers, u => Add(data, "accounts", Row(
            ("name", Text(u, "name")), ("role", Text(u, "role.id"))))).ConfigureAwait(false);
        await Read("Lizenzen", StorageApiPolicy.UnityLicenses, l => Add(data, "licenses", Row(
            ("name", Text(l, "name")), ("installed", YesNo(l, "isInstalled")), ("valid", YesNo(l, "isValid")),
            ("expiry", Bool(l, "isPermanent") == true ? "unbefristet" : Text(l, "expires"))))).ConfigureAwait(false);

        var alerts = new List<JsonElement>();
        await Read("Alarme", StorageApiPolicy.UnityAlerts, alerts.Add, complete: false).ConfigureAwait(false);
        // Nur aktive Alarme der Stufen Error und schlimmer, die neuesten zuerst (der Filter steht auch in der Anfrage).
        foreach (var e in alerts.Where(a => Long(a, "severity") is >= 0 and <= 3 && Long(a, "state") is 0 or 1)
                     .OrderByDescending(a => Text(a, "timestamp"), StringComparer.Ordinal).Take(MaxEvents))
            Add(data, "events", Row(("time", Text(e, "timestamp")), ("severity", Severity(Long(e, "severity"))),
                ("text", Redacted(e, "message")), ("acknowledged", YesNo(e, "isAcknowledged"))));

        await Read("NTP", StorageApiPolicy.UnityNtp, n => SetText(system, "ntpServers", Strings(n, "addresses"))).ConfigureAwait(false);
        await Read("DNS", StorageApiPolicy.UnityDns, d =>
        {
            SetText(system, "dnsServers", Strings(d, "addresses"));
            SetText(system, "dnsDomains", Text(d, "domain"));
        }).ConfigureAwait(false);

        var problems = Problems(data, Str(system, "systemHealth"));
        data["problems"] = problems;
        SetText(system, "health", problems.Count > 0 ? "Probleme gemeldet"
            : ctx.Output.Status == Core.Model.CollectStatus.Partial ? null : "OK");

        data["platform"] = platform.Id;
        data["vendor"] = platform.Vendor;
        data["family"] = platform.Family;
        data["port"] = port;
        data["detectedBy"] = "Projektliste";
        data["api"] = "Unity REST (Sitzung, nur GET; Abmelden per POST)";
        if (!api.CanLogOut)
            ctx.Output.Warnings.Add("Abmelden nicht möglich (Unity schickte kein gültiges CSRF-Token); die Sitzung läuft von selbst ab");
        // Nach einem Abbruch (401 mitten im Lesen) bleibt das Teilergebnis stehen, beansprucht das System aber nicht.
        if (api.Stopped)
        {
            ctx.Output.Data["storageapi"] = data;
            ctx.Output.Status = Core.Model.CollectStatus.Partial;
            return;
        }
        // Ohne System-Abschnitt (z. B. 403) erkennt die Seriennummer des DPE dasselbe System an zweiter Adresse.
        var key = "storageapi:" + platform.Id + ":" + (Str(system, "serial") ?? dpeSerial ?? ctx.Target.Address.Trim().ToLowerInvariant());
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

    // ---------- Abbildung ----------

    private static JsonObject Enclosure(JsonElement e, string type) => Row(
        ("name", Text(e, "name")), ("type", type), ("model", Text(e, "model")), ("serial", Text(e, "emcSerialNumber")),
        ("part", Text(e, "emcPartNumber")), ("status", Status(e)));

    private static JsonObject Part(JsonElement h, string type) => Row(
        ("name", Text(h, "name")), ("type", type), ("model", Text(h, "model")), ("serial", Text(h, "emcSerialNumber")), ("status", Status(h)));

    private static JsonObject Interface(JsonElement i, string kind, string? owner) => Row(
        ("name", Text(i, "name")), ("ip", Address(i)), ("gateway", Text(i, "gateway")), ("vlan", Long(i, "vlanId") is > 0 and long v ? v.ToString(Inv) : null),
        ("services", kind), ("owner", owner));

    /// <summary>Adresse mit Präfix (IPv4 aus der Netzmaske, IPv6 aus v6PrefixLength).</summary>
    private static string? Address(JsonElement i)
    {
        if (Text(i, "ipAddress") is not { } ip) return null;
        if (Long(i, "v6PrefixLength") is > 0 and long v6 && ip.Contains(':')) return $"{ip}/{v6}";
        if (Text(i, "netmask") is { } mask && System.Net.IPAddress.TryParse(mask, out var m) && m.GetAddressBytes().Length == 4)
        {
            var bits = m.GetAddressBytes().Sum(b => System.Numerics.BitOperations.PopCount(b));
            return $"{ip}/{bits}";
        }
        return ip;
    }

    /// <summary>Zustand aus „health.value“, dazu „Austausch nötig“, wenn das System es meldet.</summary>
    private static string? Status(JsonElement e)
    {
        var health = Health(e);
        return Bool(e, "needsReplacement") == true ? Join(", ", health, "Austausch nötig") : health;
    }

    private static string? Health(JsonElement e) => Long(e, "health.value") switch
    {
        null => null,
        0 => "unbekannt",
        5 => "OK",
        7 => "OK mit Hinweis",
        10 => "beeinträchtigt",
        15 => "geringer Fehler",
        20 => "schwerer Fehler",
        25 => "kritisch",
        30 => "nicht behebbar",
        var v => $"Zustand {v}",
    };

    /// <summary>Zustände, die das System selbst als Fehler meldet (ab „beeinträchtigt“, Wert 10).</summary>
    private static readonly HashSet<string> GoodHealth = new(StringComparer.Ordinal) { "OK", "OK mit Hinweis", "unbekannt" };

    internal static string? Severity(long? value) => value switch
    {
        0 => "Notfall",
        1 => "Alarm",
        2 => "Kritisch",
        3 => "Fehler",
        null => null,
        var v => v.Value.ToString(Inv),
    };

    private static string? Tier(long? value) => value switch
    {
        10 => "Extreme Performance (SSD)",
        20 => "Performance (SAS)",
        30 => "Capacity (NL-SAS)",
        null or 0 => null,
        var v => v.Value.ToString(Inv),
    };

    private static string? Raid(long? value) => value switch
    {
        1 => "RAID 5",
        2 => "RAID 0",
        3 => "RAID 1",
        4 => "RAID 3",
        7 => "RAID 10",
        10 => "RAID 6",
        12 => "gemischt",
        48879 => "automatisch",
        null or 0 => null,
        var v => v.Value.ToString(Inv),
    };

    private static string? NfsAccess(long? value) => value switch
    {
        0 => "kein Zugriff",
        1 => "nur lesen",
        2 => "lesen und schreiben",
        3 => "Root",
        4 => "nur lesen, Root",
        null => null,
        var v => v.Value.ToString(Inv),
    };

    private static string? NfsSecurity(long? value) => value switch
    {
        0 => "Sys",
        1 => "Kerberos",
        2 => "Kerberos mit Integrität",
        3 => "Kerberos mit Verschlüsselung",
        null => null,
        var v => v.Value.ToString(Inv),
    };

    private static string? Role(long? value) => value switch
    {
        0 => "Quelle",
        1 => "Ziel",
        2 => "Loopback",
        3 => "lokal",
        null or 4 => null,
        var v => v.Value.ToString(Inv),
    };

    private static string? YesNo(JsonElement e, string path) => Bool(e, path) is { } b ? (b ? "ja" : "nein") : null;

    // ---------- Vom System gemeldete Probleme (keine eigenen Schwellen) ----------

    internal static JsonArray Problems(JsonObject data, string? systemHealth)
    {
        var problems = new List<string>();
        if (systemHealth is { } h && !GoodHealth.Contains(h)) problems.Add($"Gesamtzustand des Systems: {h}");
        void Check(string array, string what, string nameKey)
        {
            var found = data[array]!.AsArray().Where(x => Str(x, "status") is { } s && !GoodHealth.Contains(s)).ToList();
            if (found.Count == 0) return;
            var names = string.Join(", ", found.Take(5).Select(x => $"{Str(x, nameKey) ?? "?"} ({Str(x, "status")})"));
            problems.Add($"{found.Count} {what} nicht in Ordnung: {names}{(found.Count > 5 ? " …" : "")}");
        }
        Check("controllers", "Storage-Prozessor(en)", "name");
        Check("shelves", "Gehäuse", "name");
        Check("hardware", "Hardware-Komponente(n)", "name");
        Check("disks", "Laufwerk(e)", "location");
        Check("pools", "Pool(s)", "name");
        Check("volumes", "LUN(s)", "name");
        Check("svms", "NAS-Server", "name");
        Check("filesystems", "Dateisystem(e)", "name");
        Check("replication", "Replikation(en)", "name");
        var events = data["events"]!.AsArray();
        if (events.Count > 0)
            problems.Add($"{events.Count} aktive Alarme der Stufe Fehler oder schlimmer (siehe Abschnitt Alarme)");
        return new JsonArray(problems.Select(p => (JsonNode)JsonValue.Create(p)).ToArray());
    }
}
