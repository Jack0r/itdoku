using System.Text.Json.Nodes;

namespace ItDoku.Tests.Support;

/// <summary>
/// Erfundene Proxmox-VE-API (kein Mitschnitt) für <see cref="TestHttpServer"/>: Zwei-Knoten-Cluster „zzzqa-cluster“
/// mit Storage, Netzwerk, VMs, Container, Vorlage, Snapshots, Sicherungs- und Replikationsjob. Antworten wie bei
/// Proxmox: alles unter „data“, Wahrheitswerte als 0/1, Größen in Bytes, Snapshot-Zeiten in Unix-Sekunden.
/// Konfigurationen enthalten absichtlich Geheimnisse (Marker unten), die nie im Ergebnis landen dürfen.
/// </summary>
internal sealed class ProxmoxFake
{
    public const string TokenId = "itdoku@pve!zzzqa";
    public const string Secret = "5f0c1a2b-3c4d-4e5f-8a9b-0c1d2e3f4a5b";
    public const string SubscriptionKey = "pve2c-zzzqa12345";
    public const string ArgsSecret = "-ZZZQA-SECRET";
    public const string SshKeyMarker = "AAAAZZZQAsshkeymarker";
    public const string EnvSecret = "ZZZQAENVSECRET";
    public const string HookScriptMarker = "zzzqa-hook";
    public const string MailMarker = "zzzqa-backup";

    /// <summary>2026-03-01 00:00 UTC.</summary>
    public const long SnapTime = 1772323200;

    public const long GiB = 1024L * 1024 * 1024;

    public string? ClusterName { get; set; } = "zzzqa-cluster";

    public List<(string Name, string Ip, bool Online)> Nodes { get; } =
    [
        ("zzzqa-pve1", "10.0.0.11", true),
        ("zzzqa-pve2", "10.0.0.12", true),
    ];

    public string SubscriptionStatus { get; set; } = "active";

    /// <summary>Belegung von local-lvm auf zzzqa-pve1 (Kapazität 500 GiB).</summary>
    public long LocalLvmUsedBytes { get; set; } = 100 * GiB;

    /// <summary>Zusätzliche Einträge für cluster/status bzw. cluster/resources (z. B. unzulässige Namen).</summary>
    public List<JsonObject> ExtraStatus { get; } = [];
    public List<JsonObject> ExtraResources { get; } = [];

    /// <summary>Hat der befragte Knoten Quorum (ein abgetrennter Knoten meldet 0)?</summary>
    public bool Quorate { get; set; } = true;

    /// <summary>Ersetzt einzelne Pfade relativ zu /api2/json/ (Status und Rumpf).</summary>
    public Dictionary<string, (int Status, string Body)> Overrides { get; } = new(StringComparer.Ordinal);

    public Func<string, string> Respond => line =>
    {
        var target = line.Split(' ')[1];
        const string prefix = "/api2/json/";
        if (!target.StartsWith(prefix, StringComparison.Ordinal)) return TestHttpServer.Response(404, "{}");
        var path = target[prefix.Length..].Split('?')[0];
        if (Overrides.TryGetValue(path, out var o)) return TestHttpServer.Response(o.Status, o.Body);
        return Body(path) is { } body ? TestHttpServer.Response(200, body) : TestHttpServer.Response(404, """{"data":null}""");
    };

    /// <summary>Antwortrumpf für einen Pfad; null bedeutet 404.</summary>
    public string? Body(string path)
    {
        var data = Data(path);
        return data is null ? null : new JsonObject { ["data"] = data }.ToJsonString();
    }

    private JsonNode? Data(string path)
    {
        switch (path)
        {
            case "version":
                return Parse("""{"version":"8.2.4","release":"8.2","repoid":"faa83925"}""");
            case "cluster/status":
                return Status();
            case "cluster/resources":
                return Resources();
            case "cluster/backup":
                return Parse("""
                    [{"id":"backup-zzzqa1","type":"vzdump","enabled":1,"schedule":"sat 02:00","storage":"zzzqa-nfs","all":1,"exclude":"9000",
                      "mode":"snapshot","prune-backups":{"keep-daily":"7","keep-weekly":"4"},"mailto":"zzzqa-backup@example.invalid",
                      "mailnotification":"always","comment":"ZZZ QA Wochensicherung"}]
                    """);
            case "cluster/replication":
                return Parse("""[{"id":"100-0","type":"local","guest":100,"jobnum":0,"target":"zzzqa-pve2","schedule":"*/15","comment":"ZZZ QA Replikation"}]""");
        }

        var parts = path.Split('/');
        if (parts.Length < 3 || parts[0] != "nodes") return null;
        var node = Nodes.FirstOrDefault(n => n.Name == parts[1]);
        if (node.Name is null) return null;
        // Wie ein echter Cluster: Ein ausgefallener Knoten liefert nichts.
        if (!node.Online) return null;

        if (parts.Length == 3)
            return parts[2] switch
            {
                "status" => Parse("""
                    {"pveversion":"pve-manager/8.2.4/faa83925c9641325","kversion":"Linux 6.8.12-1-pve","current-kernel":{"release":"6.8.12-1-pve"},
                     "cpuinfo":{"model":"ZZZ QA CPU 4210","sockets":2,"cores":8,"cpus":32},"memory":{"total":68719476736,"used":1},
                     "boot-info":{"mode":"efi"}}
                    """),
                "subscription" => new JsonObject
                {
                    ["status"] = SubscriptionStatus,
                    ["level"] = "c",
                    ["productname"] = "Proxmox VE Community Subscription 2 CPUs/year",
                    ["nextduedate"] = "2027-01-31",
                    ["key"] = SubscriptionKey,
                    ["serverid"] = "ZZZQA0000000000000000000000000",
                },
                "network" => Parse($$"""
                    [{"iface":"vmbr0","type":"bridge","active":1,"cidr":"{{node.Ip}}/24","gateway":"10.0.0.1","bridge_ports":"eno1",
                      "bridge_vlan_aware":1,"comments":"ZZZ QA LAN\n"},
                     {"iface":"eno1","type":"eth","active":1},
                     {"iface":"bond0","type":"bond","active":1,"slaves":"eno2 eno3","bond_mode":"802.3ad","mtu":9000},
                     {"iface":"vmbr0.20","type":"vlan","active":1,"vlan-id":20,"vlan-raw-device":"vmbr0","address":"10.0.20.{{node.Ip.Split('.')[3]}}","netmask":"24"}]
                    """),
                _ => null,
            };

        // nodes/{n}/{qemu|lxc}/{id}/{config|snapshot}
        if (parts.Length != 5) return null;
        var guest = Guests().FirstOrDefault(g => g.Node == node.Name && g.Kind == parts[2] && g.Id.ToString(System.Globalization.CultureInfo.InvariantCulture) == parts[3]);
        if (guest.Node is null) return null;
        return parts[4] switch
        {
            "config" => Parse(guest.Config),
            "snapshot" => Parse(guest.Snapshots),
            _ => null,
        };
    }

    private const string CurrentOnly = """[{"name":"current","description":"You are here!","running":1}]""";

    /// <summary>Gäste: Knoten, Art, ID, Name, Zustand, Vorlage, Konfiguration, Snapshots.</summary>
    internal IEnumerable<(string Node, string Kind, int Id, string Name, string Status, bool Template, string Config, string Snapshots)> Guests()
    {
        yield return ("zzzqa-pve1", "qemu", 100, "zzzqa-app01", "running", false, $$"""
            {"name":"zzzqa-app01","cores":4,"sockets":1,"memory":"8192","ostype":"win11","onboot":1,"agent":"enabled=1",
             "description":"ZZZ QA Notiz App-Server","cipassword":"**********",
             "sshkeys":"ssh-ed25519%20{{SshKeyMarker}}%20zzzqa","args":"{{ArgsSecret}}","hookscript":"local:snippets/{{HookScriptMarker}}.pl",
             "net0":"virtio=BC:24:11:00:00:01,bridge=vmbr0,tag=10,firewall=1","scsi0":"local-lvm:vm-100-disk-0,size=32G",
             "ide2":"local:iso/zzzqa.iso,media=cdrom","ipconfig0":"ip=10.0.0.51/24,gw=10.0.0.1","digest":"0123456789abcdef"}
            """, $$"""
            [{"name":"zzzqa-vor-update","description":"ZZZ QA vor Update","snaptime":{{SnapTime}},"vmstate":1},
             {"name":"current","description":"You are here!","parent":"zzzqa-vor-update","running":1}]
            """);
        yield return ("zzzqa-pve1", "lxc", 101, "zzzqa-ct01", "running", false, $$"""
            {"hostname":"zzzqa-ct01","cores":2,"memory":2048,"ostype":"debian","unprivileged":1,
             "rootfs":"local-lvm:vm-101-disk-0,size=8G","mp0":"zzzqa-nfs:101/vm-101-disk-1.raw,mp=/srv/daten,size=100G",
             "net0":"name=eth0,bridge=vmbr0,hwaddr=BC:24:11:00:00:02,ip=10.0.0.52/24,gw=10.0.0.1,type=veth",
             "env":"ZZZQA_TOKEN={{EnvSecret}}"}
            """, CurrentOnly);
        yield return ("zzzqa-pve2", "qemu", 102, "zzzqa-vm02", "running", false, """
            {"name":"zzzqa-vm02","cores":2,"memory":"4096","ostype":"win2k22","net0":"e1000=BC:24:11:00:00:03,bridge=vmbr0",
             "scsi0":"zzzqa-nfs:102/vm-102-disk-0.qcow2,size=64G","ipconfig0":"ip=10.0.0.53/24"}
            """, CurrentOnly);
        yield return ("zzzqa-pve2", "qemu", 9000, "zzzqa-tpl", "stopped", true, """
            {"name":"zzzqa-tpl","template":1,"cores":2,"memory":"2048","scsi0":"local-lvm:base-9000-disk-0,size=20G",
             "net0":"virtio=BC:24:11:00:00:09,bridge=vmbr0"}
            """, CurrentOnly);
    }

    private JsonArray Status()
    {
        var list = new JsonArray();
        if (ClusterName is not null)
            list.Add(new JsonObject { ["type"] = "cluster", ["id"] = "cluster", ["name"] = ClusterName, ["nodes"] = Nodes.Count, ["quorate"] = Quorate ? 1 : 0, ["version"] = 5 });
        var first = true;
        var id = 1;
        foreach (var (name, ip, online) in Nodes)
        {
            list.Add(new JsonObject
            {
                ["type"] = "node", ["id"] = "node/" + name, ["name"] = name, ["ip"] = ip, ["online"] = online ? 1 : 0,
                ["local"] = first ? 1 : 0, ["nodeid"] = id++, ["level"] = "",
            });
            first = false;
        }
        foreach (var e in ExtraStatus) list.Add(e.DeepClone());
        return list;
    }

    private JsonArray Resources()
    {
        var list = new JsonArray();
        foreach (var (name, _, online) in Nodes)
        {
            list.Add(new JsonObject
            {
                ["id"] = "node/" + name, ["type"] = "node", ["node"] = name, ["status"] = online ? "online" : "offline",
                ["maxcpu"] = 32, ["maxmem"] = 68719476736L, ["uptime"] = online ? 864000 : 0,
            });
            list.Add(new JsonObject
            {
                ["id"] = $"storage/{name}/local-lvm", ["type"] = "storage", ["storage"] = "local-lvm", ["node"] = name, ["plugintype"] = "lvmthin",
                ["content"] = "images,rootdir", ["shared"] = 0, ["status"] = online ? "available" : "unknown",
                ["maxdisk"] = 500 * GiB, ["disk"] = name == "zzzqa-pve1" ? LocalLvmUsedBytes : 100 * GiB,
            });
            list.Add(new JsonObject
            {
                ["id"] = $"storage/{name}/zzzqa-nfs", ["type"] = "storage", ["storage"] = "zzzqa-nfs", ["node"] = name, ["plugintype"] = "nfs",
                ["content"] = "backup,images,iso", ["shared"] = 1, ["status"] = online ? "available" : "unknown",
                ["maxdisk"] = 2048 * GiB, ["disk"] = 1024 * GiB,
            });
        }
        foreach (var g in Guests())
        {
            // Varianten mit anderen oder weniger Knoten: Gäste gibt es nur auf vorhandenen Knoten.
            if (!Nodes.Any(n => n.Name == g.Node)) continue;
            var online = Nodes.Any(n => n.Name == g.Node && n.Online);
            list.Add(new JsonObject
            {
                ["id"] = $"{g.Kind}/{g.Id}", ["type"] = g.Kind, ["vmid"] = g.Id, ["name"] = g.Name, ["node"] = g.Node,
                ["status"] = online ? g.Status : "unknown", ["template"] = g.Template ? 1 : 0,
                ["maxcpu"] = g.Kind == "lxc" ? 2 : 4, ["maxmem"] = 8 * GiB, ["maxdisk"] = 32 * GiB,
                ["hastate"] = g.Id == 100 ? "started" : null,
            });
        }
        foreach (var e in ExtraResources) list.Add(e.DeepClone());
        return list;
    }

    private static JsonNode Parse(string json) => JsonNode.Parse(json)!;
}
