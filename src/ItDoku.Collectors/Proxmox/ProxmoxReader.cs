using System.Globalization;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using ItDoku.Collectors.Engine;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Transports.Http;

namespace ItDoku.Collectors.Proxmox;

/// <summary>
/// Liest einen Proxmox-VE-Knoten und, wenn er zu einem Cluster gehört, den ganzen Cluster (die API jedes Knotens
/// liefert alle). Ergebnis unter „proxmox“: Cluster, Knoten mit Netzwerk und Subscription, Storage, Gäste (VMs und
/// Container) mit Platten, Netzwerkkarten und Snapshots, Sicherungs- und Replikationsjobs.
/// Aus Konfigurationen werden nur fest benannte Felder übernommen: nie cipassword, sshkeys, args, hookscript, env.
/// </summary>
internal static partial class ProxmoxReader
{
    /// <summary>Schlüssel, unter dem der Auftrag, der einen Cluster gelesen hat, sich für die übrigen Knoten nennt.</summary>
    internal const string ReadByKey = "proxmox.readBy";

    /// <summary>Gäste mit Konfiguration und Snapshots (je zwei Anfragen); darüber nur die Übersicht aus der Ressourcenliste.</summary>
    internal const int MaxGuestDetails = 2000;
    internal const int MaxNodes = 64;
    // Obergrenzen gegen ein Gerät, das endlose Listen schickt; echte Umgebungen liegen weit darunter.
    internal const int MaxGuests = 10_000;
    internal const int MaxStorages = 4096;
    internal const int MaxSnapshotsPerGuest = 500;
    internal const int MaxInterfacesPerNode = 256;
    internal const int MaxJobs = 1000;
    /// <summary>Namen aus der API in Hinweistexten (Proxmox erlaubt für Cluster höchstens 15 Zeichen).</summary>
    private const int MaxNameInText = 64;

    /// <summary>IPv6 in Klammern, eine Zonen-ID („fe80::1%12“) mit „%25“ wie in RFC 6874.</summary>
    internal static Uri BaseUri(string address, int port = ProxmoxFingerprints.Port) =>
        new($"https://{(address.Contains(':') ? $"[{address.Replace("%", "%25", StringComparison.Ordinal)}]" : address)}:{port}/api2/json/");

    public static async Task<JsonObject> ReadAsync(CollectContext ctx, CredentialProfile token, Uri baseUri, CancellationToken ct)
    {
        // Geräte-Konten: Ein Token gilt nur in seinem Cluster; abgelehnt an einem anderen sperrt es nicht für den Lauf.
        using var http = new SafeHttp(ctx.Transport, HttpWritePolicy.ReadOnly, token, ctx.Target.Address, deviceAccounts: true);
        var api = new Api(http, baseUri, ct);

        ctx.Step("Anmelden (API-Token)");
        var version = await api.GetAsync("version").ConfigureAwait(false);
        // Wie bei vSphere kein MarkAuthenticated: Das Zertifikat ist beim ersten Kontakt ungeprüft.
        ctx.MarkLoginAccepted();

        ctx.Step("Cluster-Zustand lesen");
        var status = Items(await api.GetAsync("cluster/status").ConfigureAwait(false)).ToList();
        var clusterEntry = status.FirstOrDefault(e => Str(e, "type") == "cluster");
        // Sortiert vor dem Kürzen: Jeder Knoten desselben Clusters soll dieselben Einträge und damit denselben Schlüssel bilden.
        var allNodes = status.Where(e => Str(e, "type") == "node" && NodeName(Str(e, "name")) is not null)
            .OrderBy(e => Str(e, "name"), StringComparer.OrdinalIgnoreCase).ToList();
        var nodeEntries = allNodes.Take(MaxNodes).ToList();
        var localNode = Str(nodeEntries.FirstOrDefault(e => Bool(e, "local") == true), "name");
        var clusterName = Str(clusterEntry, "name");
        // Schlüssel für „schon gelesen“: Ein Cluster mit Name, Knotennamen und -adressen (gleich benannte Cluster beim selben
        // Kunden sind selten, aber möglich); ein einzelner Server mit der Adresse, unter der er gefunden wurde, nicht mit
        // seinem Namen: Zwei Einzelserver heißen ab Werk gern beide „pve“.
        var key = clusterName is not null
            ? "proxmox:cluster:" + clusterName + ":" + string.Join(",", nodeEntries.Select(e => Str(e, "name") + "=" + Str(e, "ip")))
            : "proxmox:node:" + ctx.Target.Address;

        var raw = new JsonObject();
        var read = await ctx.OnceAsync(key, async () =>
        {
            ctx.Output.Data["proxmox"] = raw;
            raw["identity"] = key;
            raw["about"] = new JsonObject
            {
                ["version"] = Str(version, "version"),
                ["release"] = Str(version, "release"),
                ["readVia"] = localNode,
            };
            raw["cluster"] = clusterEntry is null ? null : new JsonObject
            {
                ["name"] = clusterName,
                ["nodes"] = Num(clusterEntry, "nodes"),
                ["quorate"] = Bool(clusterEntry, "quorate"),
                ["configVersion"] = Num(clusterEntry, "version"),
            };
            // Hier, nicht davor: Ein „anderweitig dokumentierter“ Auftrag soll den Hinweis nicht tragen.
            if (allNodes.Count > MaxNodes) Warn(ctx, $"Mehr als {MaxNodes} Knoten: nur die ersten {MaxNodes} übernommen");
            // Nur ein vollständiger Kern zählt als „gelesen“: Fehlt die Ressourcenliste, versucht es der nächste Knoten.
            // Ebenso ohne Quorum: Ein abgetrennter Knoten meldet denselben Cluster, sieht die übrigen aber als offline;
            // dann soll ein anderer Knoten lesen (im Dokument steht der bessere Stand).
            var complete = await ReadAllAsync(ctx, api, raw, nodeEntries).ConfigureAwait(false) && Bool(clusterEntry, "quorate") != false;
            // Ersetzen: Nach einem verworfenen Versuch soll der Hinweis den Knoten nennen, der wirklich gelesen hat.
            if (complete) ctx.Publish(ReadByKey, key, replace: true);
            return complete;
        }).ConfigureAwait(false);

        if (!read)
        {
            // Ein anderer Auftrag hat diesen Cluster schon gelesen.
            var reader = ctx.Published(ReadByKey).GetValueOrDefault(key) ?? "einen anderen Knoten";
            ctx.Output.Data.Clear();
            ctx.Output.Status = CollectStatus.Covered;
            ctx.Output.Warnings.Add(clusterName is not null
                ? $"Wird über Cluster {Cut(clusterName)} ({reader}) dokumentiert (gleicher Proxmox-Cluster)"
                : $"Wird über {reader} dokumentiert (gleicher Proxmox-Server)");
        }
        return raw;
    }

    /// <returns><c>true</c>, wenn die Ressourcenliste gelesen wurde und es mindestens einen Knoten gibt.</returns>
    private static async Task<bool> ReadAllAsync(CollectContext ctx, Api api, JsonObject raw, List<JsonNode> nodeEntries)
    {
        List<JsonNode>? resources = null;
        await ctx.SectionAsync("Ressourcen lesen", async () => resources = Items(await api.GetAsync("cluster/resources").ConfigureAwait(false)).ToList())
            .ConfigureAwait(false);
        var complete = resources is not null && nodeEntries.Count > 0;
        resources ??= [];

        var nodes = new JsonArray();
        raw["nodes"] = nodes;
        var onlineNodes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        // Einzelner Knoten ohne Cluster: Die Statusliste enthält nur ihn.
        foreach (var entry in nodeEntries)
        {
            var name = Str(entry, "name")!;
            var resource = resources.FirstOrDefault(r => Str(r, "type") == "node" && Str(r, "node") == name);
            var online = Bool(entry, "online") ?? Str(resource, "status") == "online";
            var node = new JsonObject
            {
                ["name"] = name,
                ["ip"] = Str(entry, "ip"),
                ["online"] = online,
                ["maxcpu"] = Num(resource, "maxcpu"),
                ["memoryBytes"] = Num(resource, "maxmem"),
                ["uptimeSeconds"] = Num(resource, "uptime"),
            };
            nodes.Add(node);
            // Ein ausgefallener Knoten antwortet nicht (die API leitet weiter und läuft in einen Fehler): nicht fragen,
            // auch nicht nach seinen Gästen (siehe unten).
            if (!online) continue;
            onlineNodes.Add(name);
            await ctx.SectionAsync($"Knoten {name} lesen", async () =>
            {
                var s = await api.GetAsync($"nodes/{name}/status").ConfigureAwait(false);
                node["pveVersion"] = Str(s, "pveversion");
                node["kernel"] = Str(s?["current-kernel"], "release") ?? Str(s, "kversion");
                node["cpuModel"] = Str(s?["cpuinfo"], "model");
                node["cpuSockets"] = Num(s?["cpuinfo"], "sockets");
                // Proxmox nennt Kerne je Sockel; abgelegt wird wie bei vSphere die Summe (das Dokument teilt durch die Sockel).
                node["cpuCores"] = Num(s?["cpuinfo"], "cores") * (Num(s?["cpuinfo"], "sockets") ?? 1);
                node["cpuThreads"] = Num(s?["cpuinfo"], "cpus");
                node["memoryBytes"] = Num(s?["memory"], "total") ?? Num(resource, "maxmem");
                node["bootMode"] = Str(s?["boot-info"], "mode");
            }).ConfigureAwait(false);
            await ctx.SectionAsync($"Subscription von {name} lesen", async () =>
            {
                var s = await api.GetAsync($"nodes/{name}/subscription").ConfigureAwait(false);
                node["subscription"] = new JsonObject
                {
                    // Proxmox schreibt „active“, ältere Versionen auch „Active“.
                    ["status"] = Str(s, "status")?.ToLowerInvariant(),
                    ["level"] = Str(s, "level"),
                    ["product"] = Str(s, "productname"),
                    ["nextDueDate"] = Str(s, "nextduedate"),
                    // Mit Sys.Audit kommt der volle Schlüssel: sofort gekürzt, nie vollständig abgelegt.
                    ["keyEnd"] = Str(s, "key") is { } k ? CollectorText.MaskKey(k) : null,
                };
            }).ConfigureAwait(false);
            await ctx.SectionAsync($"Netzwerk von {name} lesen", async () =>
            {
                var interfaces = AtMost(ctx, Items(await api.GetAsync($"nodes/{name}/network").ConfigureAwait(false)), MaxInterfacesPerNode,
                    $"Netzwerkschnittstellen an {name}");
                node["network"] = new JsonArray(interfaces
                    .OrderBy(i => Str(i, "iface"), StringComparer.OrdinalIgnoreCase)
                    .Select(i => (JsonNode?)new JsonObject
                    {
                        ["iface"] = Str(i, "iface"),
                        ["type"] = Str(i, "type"),
                        ["active"] = Bool(i, "active"),
                        // Ohne Maske nur die Adresse.
                        ["cidr"] = Str(i, "cidr") ?? Join(Str(i, "address"), Str(i, "netmask"), "/"),
                        ["gateway"] = Str(i, "gateway"),
                        ["cidr6"] = Str(i, "cidr6"),
                        ["bridgePorts"] = Str(i, "bridge_ports"),
                        ["vlanAware"] = Bool(i, "bridge_vlan_aware"),
                        ["slaves"] = Str(i, "slaves"),
                        ["bondMode"] = Str(i, "bond_mode"),
                        ["vlanId"] = Num(i, "vlan-id"),
                        ["vlanRawDevice"] = Str(i, "vlan-raw-device"),
                        ["mtu"] = Num(i, "mtu"),
                        ["comment"] = Str(i, "comments")?.Trim(),
                    }).ToArray());
            }).ConfigureAwait(false);
        }

        raw["storages"] = new JsonArray(AtMost(ctx, resources.Where(r => Str(r, "type") == "storage"), MaxStorages, "Speicher-Einträge")
            .OrderBy(r => Str(r, "storage"), StringComparer.OrdinalIgnoreCase).ThenBy(r => Str(r, "node"), StringComparer.OrdinalIgnoreCase)
            .Select(r => (JsonNode?)new JsonObject
            {
                ["name"] = Str(r, "storage"),
                ["node"] = Str(r, "node"),
                ["type"] = Str(r, "plugintype"),
                ["content"] = Str(r, "content"),
                ["shared"] = Bool(r, "shared"),
                ["status"] = Str(r, "status"),
                ["capacityBytes"] = Num(r, "maxdisk"),
                ["usedBytes"] = Num(r, "disk"),
            }).ToArray());

        var guests = AtMost(ctx, resources.Where(r => Str(r, "type") is "qemu" or "lxc" && Num(r, "vmid") is not null && NodeName(Str(r, "node")) is not null)
            .OrderBy(r => Num(r, "vmid")), MaxGuests, "VMs und Container").ToList();
        var list = new JsonArray();
        raw["guests"] = list;
        if (guests.Count > MaxGuestDetails)
        {
            raw["truncated"] = true;
            Warn(ctx, $"Mehr als {MaxGuestDetails} VMs und Container: Konfiguration und Snapshots nur für die ersten {MaxGuestDetails} gelesen");
        }
        var index = 0;
        foreach (var r in guests)
        {
            var guest = MapGuest(r);
            list.Add(guest);
            if (index++ >= MaxGuestDetails) continue;
            // Gäste eines ausgefallenen Knotens: nur die Übersicht (die Anfrage liefe dort in einen Fehler); das Dokument
            // nennt den Knoten als offline.
            if (!onlineNodes.Contains(Str(r, "node")!)) continue;
            var kind = Str(r, "type")!;
            var vmid = Num(r, "vmid");
            var path = $"nodes/{Str(r, "node")}/{kind}/{vmid}";
            await ctx.SectionAsync($"{(kind == "qemu" ? "VM" : "Container")} {vmid} lesen", async () =>
            {
                MapConfig(guest, kind, await api.GetAsync(path + "/config").ConfigureAwait(false));
                // „current“ ist der laufende Stand, kein Snapshot.
                var snapshots = AtMost(ctx, Items(await api.GetAsync(path + "/snapshot").ConfigureAwait(false))
                    .Where(s => Str(s, "name") is { } n && n != "current"), MaxSnapshotsPerGuest, $"Snapshots von {vmid}");
                guest["snapshots"] = new JsonArray(snapshots.Select(s => (JsonNode?)new JsonObject
                {
                    ["name"] = Str(s, "name"),
                    ["description"] = Str(s, "description")?.Trim(),
                    // Obergrenze: Jahr 9999, darüber wirft FromUnixTimeSeconds.
                    ["created"] = Num(s, "snaptime") is { } t and > 0 and < 253402300800
                        ? DateTimeOffset.FromUnixTimeSeconds(t).ToString("o", CultureInfo.InvariantCulture) : null,
                    ["withMemory"] = Bool(s, "vmstate"),
                    ["parent"] = Str(s, "parent"),
                }).ToArray());
            }).ConfigureAwait(false);
        }

        await ctx.SectionAsync("Sicherungsjobs lesen", async () =>
        {
            var jobs = AtMost(ctx, Items(await api.GetAsync("cluster/backup").ConfigureAwait(false)), MaxJobs, "Sicherungsjobs");
            raw["backupJobs"] = new JsonArray(jobs.Select(b => (JsonNode?)new JsonObject
            {
                ["id"] = Str(b, "id"),
                // Fehlt „enabled“, ist der Job aktiv (Standard bei Proxmox).
                ["enabled"] = Bool(b, "enabled") ?? true,
                ["schedule"] = Str(b, "schedule") ?? Join(Str(b, "dow"), Str(b, "starttime"), " "),
                ["storage"] = Str(b, "storage"),
                ["node"] = Str(b, "node"),
                ["all"] = Bool(b, "all"),
                ["vmid"] = Str(b, "vmid"),
                ["exclude"] = Str(b, "exclude"),
                ["pool"] = Str(b, "pool"),
                ["mode"] = Str(b, "mode"),
                ["retention"] = PruneText(b["prune-backups"]),
                ["comment"] = Str(b, "comment")?.Trim(),
            }).ToArray());
        }).ConfigureAwait(false);

        await ctx.SectionAsync("Replikation lesen", async () =>
        {
            var jobs = AtMost(ctx, Items(await api.GetAsync("cluster/replication").ConfigureAwait(false)), MaxJobs, "Replikationsjobs");
            raw["replication"] = new JsonArray(jobs.Select(j => (JsonNode?)new JsonObject
            {
                ["id"] = Str(j, "id"),
                ["guest"] = Num(j, "guest"),
                ["target"] = Str(j, "target"),
                ["schedule"] = Str(j, "schedule"),
                ["disabled"] = Bool(j, "disable") ?? false,
                ["comment"] = Str(j, "comment")?.Trim(),
            }).ToArray());
        }).ConfigureAwait(false);

        // Ceph nur, wenn ein Ceph-Speicher eingerichtet ist. Ohne Hinweis bei Fehler: Ein RBD-Speicher kann auf einen
        // externen Ceph-Cluster zeigen, dann hat Proxmox selbst keinen Ceph-Zustand (die API meldet einen Fehler).
        if (resources.Any(r => Str(r, "type") == "storage" && Str(r, "plugintype") is "rbd" or "cephfs"))
        {
            ctx.Step("Ceph-Zustand lesen");
            try
            {
                var ceph = await api.GetAsync("cluster/ceph/status").ConfigureAwait(false);
                raw["ceph"] = new JsonObject { ["health"] = Str(ceph?["health"], "status") };
            }
            catch (Exception ex) when (!CollectContext.IsFatal(ex))
            {
                raw["ceph"] = null;
            }
        }
        return complete;
    }

    /// <summary>Höchstens <paramref name="max"/> Einträge; darüber ein Hinweis (der Auftrag gilt dann als unvollständig).</summary>
    private static List<JsonNode> AtMost(CollectContext ctx, IEnumerable<JsonNode> items, int max, string what)
    {
        var list = items.Take(max + 1).ToList();
        if (list.Count <= max) return list;
        Warn(ctx, $"Mehr als {max} {what}: nur die ersten {max} übernommen");
        list.RemoveAt(max);
        return list;
    }

    private static string Cut(string text) => text.Length <= MaxNameInText ? text : text[..MaxNameInText] + "…";

    private static JsonObject MapGuest(JsonNode r) => new()
    {
        ["vmid"] = Num(r, "vmid"),
        ["kind"] = Str(r, "type"),
        ["name"] = Str(r, "name"),
        ["node"] = Str(r, "node"),
        ["status"] = Str(r, "status"),
        ["template"] = Bool(r, "template") ?? false,
        ["vcpu"] = Num(r, "maxcpu"),
        ["memoryBytes"] = Num(r, "maxmem"),
        ["diskBytes"] = Num(r, "maxdisk"),
        ["haState"] = Str(r, "hastate"),
        ["tags"] = Str(r, "tags"),
        ["lock"] = Str(r, "lock"),
        ["snapshots"] = new JsonArray(),
    };

    // Platten: QEMU scsi/virtio/sata/ide/efidisk/tpmstate, LXC rootfs/mp; Netzwerk: net0 …; Cloud-Init-IP: ipconfig0 ….
    [GeneratedRegex(@"^(scsi|virtio|sata|ide|efidisk|tpmstate|mp)\d{1,3}$|^rootfs$")]
    private static partial Regex DiskKey();

    [GeneratedRegex(@"^net\d{1,3}$")]
    private static partial Regex NicKey();

    [GeneratedRegex(@"^ipconfig\d{1,3}$")]
    private static partial Regex IpConfigKey();

    [GeneratedRegex(@"^(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")]
    private static partial Regex Mac();

    private static readonly HashSet<string> NicModels = new(StringComparer.OrdinalIgnoreCase)
    {
        "virtio", "e1000", "e1000e", "rtl8139", "vmxnet3", "i82551", "i82557b", "i82559er", "ne2k_isa", "ne2k_pci", "pcnet",
        "e1000-82540em", "e1000-82544gc", "e1000-82545em",
    };

    /// <summary>Nur benannte Felder; Schlüssel mit Geheimnissen oder Rohparametern (cipassword, sshkeys, args, hookscript, env, lxc) nie.</summary>
    internal static void MapConfig(JsonObject guest, string kind, JsonNode? config)
    {
        if (config is not JsonObject c) return;
        guest["name"] ??= Str(c, kind == "lxc" ? "hostname" : "name");
        guest["cores"] = Num(c, "cores");
        guest["sockets"] = Num(c, "sockets");
        // Ab PVE 8 auch als Eigenschaftsliste „current=4096“.
        guest["memoryMb"] = Num(c, "memory") ?? (Str(c, "memory") is { } mem && long.TryParse(Props(mem).GetValueOrDefault("current"), NumberStyles.None, CultureInfo.InvariantCulture, out var mb) ? mb : null);
        guest["osType"] = Str(c, "ostype");
        guest["onBoot"] = Bool(c, "onboot");
        guest["description"] = Str(c, "description")?.Trim();
        if (kind == "qemu")
            // „agent“ ist „1“, „0“ oder eine Eigenschaftsliste „enabled=1,fstrim_cloned_disks=1“.
            guest["agent"] = Str(c, "agent") is { } a && Props(a) is var ap ? IsTrue(ap.TryGetValue("enabled", out var en) ? en : ap.GetValueOrDefault("")) : null;
        if (kind == "lxc") guest["unprivileged"] = Bool(c, "unprivileged");

        var disks = new JsonArray();
        var nics = new JsonArray();
        var ips = new JsonArray();
        foreach (var (k, v) in c.OrderBy(p => p.Key, StringComparer.Ordinal))
        {
            var text = Str(c, k);
            if (text is null) continue;
            if (DiskKey().IsMatch(k))
            {
                var p = Props(text);
                var volume = p.GetValueOrDefault("") ?? p.GetValueOrDefault("file") ?? p.GetValueOrDefault("volume");
                disks.Add(new JsonObject
                {
                    ["key"] = k,
                    ["storage"] = volume is null ? null : volume.Contains(':') ? volume[..volume.IndexOf(':')] : volume,
                    ["size"] = p.GetValueOrDefault("size"),
                    ["media"] = p.GetValueOrDefault("media"),
                    ["mountPoint"] = p.GetValueOrDefault("mp"),
                });
            }
            else if (NicKey().IsMatch(k))
            {
                var p = Props(text);
                // QEMU: „virtio=AA:BB:…“ (Modell als Schlüssel, MAC als Wert) oder lang „model=virtio,macaddr=…“;
                // LXC: name=eth0,hwaddr=…,ip=….
                var model = p.Keys.FirstOrDefault(NicModels.Contains);
                var modelName = model ?? p.GetValueOrDefault("model") ?? p.GetValueOrDefault("type");
                var ip = p.GetValueOrDefault("ip");
                nics.Add(new JsonObject
                {
                    ["key"] = k,
                    ["model"] = modelName,
                    ["name"] = p.GetValueOrDefault("name"),
                    ["mac"] = (model is not null ? p[model] : p.GetValueOrDefault("hwaddr") ?? p.GetValueOrDefault("macaddr")) is { } m && Mac().IsMatch(m) ? m : null,
                    ["bridge"] = p.GetValueOrDefault("bridge"),
                    ["vlan"] = p.GetValueOrDefault("tag"),
                    ["trunks"] = p.GetValueOrDefault("trunks"),
                    ["firewall"] = p.GetValueOrDefault("firewall") is { } f ? IsTrue(f) : null,
                    ["linkDown"] = IsTrue(p.GetValueOrDefault("link_down")) == true ? true : null,
                    ["ip"] = ip,
                });
                AddIp(ips, ip);
            }
            else if (kind == "qemu" && IpConfigKey().IsMatch(k))
            {
                AddIp(ips, Props(text).GetValueOrDefault("ip"));
            }
        }
        guest["disks"] = disks;
        guest["nics"] = nics;
        guest["ips"] = ips;
    }

    private static void AddIp(JsonArray ips, string? value)
    {
        // Nur feste Adressen („10.0.0.5/24“), nicht „dhcp“ oder „manual“.
        if (value is null) return;
        var address = value.Split('/')[0];
        if (System.Net.IPAddress.TryParse(address, out _) && !ips.Any(i => i?.GetValue<string>() == address)) ips.Add(address);
    }

    /// <summary>Proxmox-Eigenschaftsliste „a=1,b=2“; der erste Eintrag ohne Namen steht unter "".</summary>
    internal static Dictionary<string, string?> Props(string text)
    {
        var result = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        foreach (var part in text.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).Take(64))
        {
            var i = part.IndexOf('=', StringComparison.Ordinal);
            if (i < 0) result.TryAdd("", part);
            else result.TryAdd(part[..i], part[(i + 1)..]);
        }
        return result;
    }

    private static string? PruneText(JsonNode? prune)
    {
        var p = prune is JsonObject o ? o.ToDictionary(x => x.Key, x => Str(o, x.Key)) : Str(prune) is { } s ? Props(s) : null;
        if (p is null) return null;
        var labels = new (string Key, string Label)[]
        {
            ("keep-all", "alle"), ("keep-last", "letzte"), ("keep-hourly", "stündlich"), ("keep-daily", "täglich"),
            ("keep-weekly", "wöchentlich"), ("keep-monthly", "monatlich"), ("keep-yearly", "jährlich"),
        };
        var parts = labels.Where(l => p.TryGetValue(l.Key, out var v) && v is not null and not "0")
            .Select(l => l.Key == "keep-all" ? "alle behalten" : $"{l.Label} {p[l.Key]}").ToList();
        return parts.Count == 0 ? null : string.Join(", ", parts);
    }

    /// <summary>Knotennamen gehen in Pfade: nur, was Proxmox als Knotennamen zulässt (kein „/“, kein „..“).</summary>
    internal static string? NodeName(string? name) => name is not null && NodeNamePattern().IsMatch(name) ? name : null;

    // \A … \z statt ^ … $: $ ließe ein \n am Ende zu, und das ginge in den Pfad.
    [GeneratedRegex(@"\A[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\z")]
    private static partial Regex NodeNamePattern();

    private static void Warn(CollectContext ctx, string message)
    {
        lock (ctx.Output)
        {
            if (!ctx.Output.Warnings.Contains(message)) ctx.Output.Warnings.Add(message);
            ctx.Output.Status = CollectStatus.Partial;
        }
    }

    // ---------- JSON-Hilfen (Proxmox liefert Wahrheitswerte als 0/1, aus Konfigurationen auch als Text) ----------

    private static IEnumerable<JsonNode> Items(JsonNode? data) => data is JsonArray a ? a.OfType<JsonNode>() : [];

    /// <summary>Text eines Werts, gekürzt (<see cref="CollectorText.Shorten"/>): So kann kein Feld das Dokument sprengen.</summary>
    private static string? Str(JsonNode? node) => node is JsonValue v
        ? v.TryGetValue<string>(out var s) ? CollectorText.Shorten(s) : v.TryGetValue<long>(out var n) ? n.ToString(CultureInfo.InvariantCulture) : v.TryGetValue<double>(out var d) ? d.ToString(CultureInfo.InvariantCulture) : null
        : null;

    private static string? Str(JsonNode? node, string name) => node is JsonObject o && o.TryGetPropertyValue(name, out var v) ? Str(v) : null;

    private static long? Num(JsonNode? node, string name) =>
        Str(node, name) is { } s && double.TryParse(s, NumberStyles.Float, CultureInfo.InvariantCulture, out var d) && d is >= long.MinValue and <= long.MaxValue
            ? (long)d : null;

    private static bool? Bool(JsonNode? node, string name) =>
        node is JsonObject o && o.TryGetPropertyValue(name, out var v) && v is JsonValue jv && jv.TryGetValue<bool>(out var b) ? b
        : IsTrue(Str(node, name));

    /// <summary>Proxmox-Wahrheitswerte in Konfigurationen: 1/0, auch yes/no, on/off, true/false.</summary>
    private static bool? IsTrue(string? text) => text?.Trim().ToLowerInvariant() switch
    {
        "1" or "yes" or "on" or "true" => true,
        "0" or "no" or "off" or "false" => false,
        _ => null,
    };

    private static string? Join(string? a, string? b, string sep) => a is null ? null : b is null ? a : a + sep + b;

    /// <summary>GET relativ zur API-Basis; liefert „data“ der Antwort.</summary>
    private sealed class Api(SafeHttp http, Uri baseUri, CancellationToken ct)
    {
        public async Task<JsonNode?> GetAsync(string path)
        {
            System.Text.Json.JsonDocument doc;
            try
            {
                doc = await http.GetJsonAsync(new Uri(baseUri, path), ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (SafeHttp.StatusOf(ex) == 403)
            {
                throw new IOException("HTTP 403, keine Berechtigung (Rolle PVEAuditor auf „/“, bei Rechtetrennung auch am Token)", ex);
            }
            using var _ = doc;
            return doc.RootElement.ValueKind == System.Text.Json.JsonValueKind.Object && doc.RootElement.TryGetProperty("data", out var data)
                ? JsonNode.Parse(data.GetRawText())
                : null;
        }
    }
}
