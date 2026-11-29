using System.Globalization;
using System.Text.Json.Nodes;
using System.Xml.Linq;
using ItDoku.Collectors.Engine;
using ItDoku.Core;
using ItDoku.Transports.Vim;

namespace ItDoku.Collectors.Vsphere;

/// <summary>
/// Liest vCenter oder einen einzelnen ESXi über den vSphere-Webdienst (nur lesende Methoden, siehe <see cref="SafeVim"/>).
/// Ergebnis unter „vsphere“: Dienst, Rechenzentren, Cluster, Hosts mit Netzwerk, Datastores, Netzwerke, VMs, Lizenzen.
/// </summary>
internal static class VsphereReader
{
    /// <summary>Schlüssel, unter dem ein vCenter die Namen und Adressen seiner Hosts für die ESXi-Aufträge hinterlegt.</summary>
    internal const string ManagedHostsKey = "vsphere.managedHosts";

    /// <summary>Längere Freitexte (Notizen) werden gekürzt, damit ein einzelnes Feld das Dokument nicht sprengt.</summary>
    internal const int MaxTextLength = 4000;
    private const int MaxSnapshotDepth = 32;

    private static readonly XNamespace V = "urn:vim25";

    private static readonly Dictionary<string, string[]> Inventory = new()
    {
        ["Datacenter"] = ["name"],
        ["ComputeResource"] = ["name", "host"],
        ["HostSystem"] =
        [
            "name", "parent", "overallStatus", "runtime.connectionState", "runtime.powerState", "runtime.inMaintenanceMode", "runtime.bootTime",
            "summary.hardware", "summary.config.product", "hardware.systemInfo",
            "config.network.vswitch", "config.network.portgroup", "config.network.pnic", "config.network.vnic",
        ],
        ["Datastore"] =
        [
            "name", "overallStatus", "summary.type", "summary.capacity", "summary.freeSpace", "summary.uncommitted", "summary.accessible",
            "summary.multipleHostAccess", "host",
        ],
        ["Network"] = ["name"],
        ["VirtualMachine"] =
        [
            "name", "runtime.powerState", "runtime.connectionState", "runtime.host", "config.template", "config.guestFullName", "config.version",
            "config.hardware.numCPU", "config.hardware.memoryMB", "config.hardware.device", "config.annotation", "config.uuid", "config.instanceUuid",
            "guest.toolsStatus", "guest.toolsVersionStatus2", "guest.toolsRunningStatus", "guest.toolsVersion", "guest.hostName", "guest.ipAddress",
            "guest.guestFullName", "guest.net", "summary.storage.committed", "summary.storage.uncommitted", "snapshot",
        ],
    };

    // Getrennt vom Inventar: Eine Eigenschaftsliste gilt auch für Untertypen (Cluster sind ComputeResources,
    // verteilte Portgruppen sind Networks); in einer Abfrage überschnitten sich die Listen.
    private static readonly Dictionary<string, string[]> Details = new()
    {
        ["ClusterComputeResource"] =
        [
            "overallStatus", "summary.numHosts", "summary.numEffectiveHosts",
            "configuration.dasConfig.enabled", "configuration.drsConfig.enabled", "configuration.drsConfig.defaultVmBehavior",
        ],
        ["DistributedVirtualPortgroup"] = ["config.defaultPortConfig", "config.distributedVirtualSwitch"],
    };

    /// <summary>Liest das Ziel und hängt das Ergebnis gleich unter „vsphere“ an (bleibt bei Zeitlimit erhalten).</summary>
    /// <param name="expectedApiType">VirtualCenter oder HostAgent: Meldet die Adresse etwas anderes, keine Anmeldung.</param>
    /// <param name="deviceAccounts">ESXi direkt: Ablehnung nur für dieses Gerät (siehe <see cref="SafeVim"/>).</param>
    /// <param name="port">Nur für Tests (Testserver); vSphere antwortet immer auf 443.</param>
    public static async Task<JsonObject> ReadAsync(CollectContext ctx, CredentialProfile credential, string expectedApiType, bool deviceAccounts,
        CancellationToken ct, int port = 443)
    {
        // Die Adresse aus der Erkennung, nicht der Rückwärtsname (wie bei Redfish: ein veralteter DNS-Eintrag
        // schickte das Kennwort sonst an einen anderen Rechner).
        using var vim = new SafeVim(ctx.Transport, ctx.Target.Address, credential, deviceAccounts, port);
        ctx.Step("vSphere-Dienst abfragen");
        var about = await vim.ConnectAsync(ct).ConfigureAwait(false);
        var apiType = Text(about, "apiType");
        if (!string.Equals(apiType, expectedApiType, StringComparison.Ordinal))
            throw new IOException($"{ctx.Target.DisplayName}: meldet sich als {apiType ?? "?"} statt {expectedApiType}; keine Anmeldung");

        ctx.Step("Anmelden");
        try
        {
            await vim.LoginAsync(ctx.CredentialVerified, ct).ConfigureAwait(false);
        }
        catch (IOException) when (!ct.IsCancellationRequested)
        {
            // Angenommen, aber ohne Sitzungs-Cookie: Die Sitzung trotzdem abmelden (wirkungslos ohne Cookie, schadet nicht).
            await vim.LogoutAsync(CancellationToken.None).ConfigureAwait(false);
            throw;
        }
        // Bewusst kein MarkAuthenticated: Das Zertifikat ist ungeprüft, ein fremder Dienst könnte jedes Kennwort „annehmen“.
        // Die Profilsperre wird aber freigegeben, damit nicht alle Hosts mit demselben Profil nacheinander warten.
        ctx.MarkLoginAccepted();
        var raw = new JsonObject { ["about"] = About(about) };
        ctx.Output.Data["vsphere"] = raw;
        try
        {
            await ReadInventoryAsync(ctx, vim, raw, ct).ConfigureAwait(false);
            if (vim.LicenseManager is { } lm)
                await ctx.SectionAsync("Lizenzen lesen", async () =>
                {
                    var obj = await vim.RetrieveObjectAsync(lm, ["licenses"], ct).ConfigureAwait(false);
                    raw["licenses"] = new JsonArray(Items(Prop(obj, "licenses")).Select(l => (JsonNode?)MapLicense(l)).ToArray());
                }).ConfigureAwait(false);
            if (vim.Truncated)
            {
                raw["truncated"] = true;
                Warn(ctx, $"Umgebung zu groß (mehr als {SafeVim.MaxObjects} Objekte, {SafeVim.MaxPages} Seiten oder {SafeVim.MaxBytesPerQuery / 1024 / 1024} MB): nur ein Teil gelesen");
            }
        }
        finally
        {
            ctx.Step("Abmelden");
            await vim.LogoutAsync(CancellationToken.None).ConfigureAwait(false);
        }
        return raw;
    }

    private static async Task ReadInventoryAsync(CollectContext ctx, SafeVim vim, JsonObject raw, CancellationToken ct)
    {
        ctx.Step("Inventar lesen");
        // Ein fehlerhafter Dienst kann Objekte doppelt liefern: jedes nur einmal.
        var objects = (await vim.RetrieveInventoryAsync(Inventory, ct).ConfigureAwait(false)).DistinctBy(o => o.Ref).ToList();
        // Doppelte oder unlesbare Verweise eines fehlerhaften Dienstes dürfen das Lesen nicht abbrechen: erster gewinnt.
        var byRef = new Dictionary<string, VimObject>(StringComparer.Ordinal);
        foreach (var o in objects) byRef.TryAdd(o.Ref.Value, o);
        string? NameOf(VimRef? r) => r is not null && byRef.TryGetValue(r.Value, out var o) ? Text(Prop(o, "name")) : null;

        Dictionary<string, VimObject> details = new(StringComparer.Ordinal);
        await ctx.SectionAsync("Cluster und verteilte Portgruppen lesen", async () =>
        {
            foreach (var d in await vim.RetrieveInventoryAsync(Details, ct).ConfigureAwait(false)) details[d.Ref.Value] = d;
        }).ConfigureAwait(false);

        raw["datacenters"] = Array(objects.Where(o => o.Ref.Type == "Datacenter").Select(o => new JsonObject
        {
            ["id"] = o.Ref.Value,
            ["name"] = Text(Prop(o, "name")),
        }));

        raw["clusters"] = Array(objects.Where(o => o.Ref.Type == "ClusterComputeResource").Select(o =>
        {
            details.TryGetValue(o.Ref.Value, out var d);
            return new JsonObject
            {
                ["id"] = o.Ref.Value,
                ["name"] = Text(Prop(o, "name")),
                ["hosts"] = Array(Refs(Prop(o, "host")).Select(h => (JsonNode?)NameOf(h))),
                ["ha"] = Bool(Prop(d, "configuration.dasConfig.enabled")),
                ["drs"] = Bool(Prop(d, "configuration.drsConfig.enabled")),
                ["drsBehavior"] = Text(Prop(d, "configuration.drsConfig.defaultVmBehavior")),
                ["numHosts"] = Num(Prop(d, "summary.numHosts")),
                ["numEffectiveHosts"] = Num(Prop(d, "summary.numEffectiveHosts")),
                ["overallStatus"] = Text(Prop(d, "overallStatus")),
            };
        }));

        var hosts = objects.Where(o => o.Ref.Type == "HostSystem").ToList();
        raw["hosts"] = Array(hosts.Select(h => MapHost(h, byRef)));
        // Für die ESXi-Aufträge: Diese Hosts sind schon dokumentiert und brauchen keine eigene Anmeldung.
        // Nur ein vCenter meldet das; ein direkt gelesener ESXi verwaltet keine anderen Hosts. Getrennte oder nicht
        // reagierende Hosts hat das vCenter nicht aktuell: Die werden direkt gelesen.
        var isVcenter = raw["about"]?["apiType"]?.GetValue<string>() == "VirtualCenter";
        foreach (var h in isVcenter ? hosts.Where(h => Text(Prop(h, "runtime.connectionState")) == "connected") : [])
        {
            if (Text(Prop(h, "name")) is { Length: > 0 } name) ctx.Publish(ManagedHostsKey, name);
            foreach (var ip in Items(Prop(h, "config.network.vnic")).Select(v => Text(v, "spec", "ip", "ipAddress")).OfType<string>())
                ctx.Publish(ManagedHostsKey, ip);
        }

        raw["datastores"] = Array(objects.Where(o => o.Ref.Type == "Datastore").Select(o => new JsonObject
        {
            ["id"] = o.Ref.Value,
            ["name"] = Text(Prop(o, "name")),
            ["type"] = Text(Prop(o, "summary.type")),
            ["capacityBytes"] = Num(Prop(o, "summary.capacity")),
            ["freeBytes"] = Num(Prop(o, "summary.freeSpace")),
            ["uncommittedBytes"] = Num(Prop(o, "summary.uncommitted")),
            ["accessible"] = Bool(Prop(o, "summary.accessible")),
            ["multipleHostAccess"] = Bool(Prop(o, "summary.multipleHostAccess")),
            ["overallStatus"] = Text(Prop(o, "overallStatus")),
            ["hosts"] = Array(Items(Prop(o, "host")).Select(m => (JsonNode?)NameOf(VimRefOf(m.Element(V + "key"))))),
        }));

        raw["networks"] = Array(objects.Where(o => o.Ref.Type is "Network" or "DistributedVirtualPortgroup" or "OpaqueNetwork").Select(o =>
        {
            details.TryGetValue(o.Ref.Value, out var d);
            var vlan = Prop(d, "config.defaultPortConfig")?.Element(V + "vlan");
            return new JsonObject
            {
                ["id"] = o.Ref.Value,
                ["name"] = Text(Prop(o, "name")),
                ["type"] = o.Ref.Type switch { "DistributedVirtualPortgroup" => "verteilt", "OpaqueNetwork" => "NSX", _ => "Standard" },
                ["vlan"] = VlanText(vlan),
            };
        }));

        // Einmal je Abfrage, nicht je VM (bei einigen Tausend VMs sonst quadratisch).
        var networkNames = objects.Where(v => v.Ref.Type is "Network" or "DistributedVirtualPortgroup" or "OpaqueNetwork")
            .DistinctBy(v => v.Ref.Value).ToDictionary(v => v.Ref.Value, v => Text(Prop(v, "name")), StringComparer.Ordinal);
        raw["vms"] = Array(objects.Where(o => o.Ref.Type == "VirtualMachine").Select(o => MapVm(o, byRef, networkNames)));
    }

    private static JsonObject MapHost(VimObject h, Dictionary<string, VimObject> byRef)
    {
        var hw = Prop(h, "summary.hardware");
        var product = Prop(h, "summary.config.product");
        var system = Prop(h, "hardware.systemInfo");
        var parent = RefOf(Prop(h, "parent"));
        var cluster = parent is { Type: "ClusterComputeResource" } && byRef.TryGetValue(parent.Value, out var c) ? Text(Prop(c, "name")) : null;
        var identifiers = Items(hw?.Element(V + "otherIdentifyingInfo")).Concat(Items(system?.Element(V + "otherIdentifyingInfo")))
            .Select(i => (Type: Text(i, "identifierType", "key"), Value: Text(i, "identifierValue"))).ToList();
        string? Identifier(string type) => identifiers.FirstOrDefault(i => i.Type == type && !string.IsNullOrWhiteSpace(i.Value)).Value?.Trim();

        var portgroups = Items(Prop(h, "config.network.portgroup")).ToList();
        return new JsonObject
        {
            ["id"] = h.Ref.Value,
            ["name"] = Text(Prop(h, "name")),
            ["cluster"] = cluster,
            ["vendor"] = Text(hw, "vendor"),
            ["model"] = Text(hw, "model"),
            // Ab 6.7 steht die Seriennummer direkt da; ältere Hosts nennen sie (und den Service-Tag) nur in den Kennungen.
            ["serialNumber"] = Text(system, "serialNumber") is { Length: > 0 } sn ? sn.Trim() : Identifier("SerialNumberTag"),
            ["serviceTag"] = Identifier("ServiceTag"),
            ["cpuModel"] = Text(hw, "cpuModel"),
            ["cpuSockets"] = Num(hw, "numCpuPkgs"),
            ["cpuCores"] = Num(hw, "numCpuCores"),
            ["cpuThreads"] = Num(hw, "numCpuThreads"),
            ["cpuMhz"] = Num(hw, "cpuMhz"),
            ["memoryBytes"] = Num(hw, "memorySize"),
            ["product"] = Text(product, "fullName"),
            ["version"] = Text(product, "version"),
            ["build"] = Text(product, "build"),
            ["connectionState"] = Text(Prop(h, "runtime.connectionState")),
            ["powerState"] = Text(Prop(h, "runtime.powerState")),
            ["maintenance"] = Bool(Prop(h, "runtime.inMaintenanceMode")),
            ["bootTime"] = Text(Prop(h, "runtime.bootTime")),
            ["overallStatus"] = Text(Prop(h, "overallStatus")),
            ["vswitches"] = Array(Items(Prop(h, "config.network.vswitch")).Select(s => new JsonObject
            {
                ["name"] = Text(s, "name"),
                ["mtu"] = Num(s, "mtu"),
                ["uplinks"] = Array(s.Elements(V + "pnic").Select(p => (JsonNode?)PnicName(p.Value))),
                ["portgroups"] = Array(portgroups.Where(pg => Text(pg, "spec", "vswitchName") == Text(s, "name")).Select(pg => (JsonNode?)Text(pg, "spec", "name"))),
            })),
            ["portgroups"] = Array(portgroups.Select(pg => new JsonObject
            {
                ["name"] = Text(pg, "spec", "name"),
                ["vlan"] = Num(pg, "spec", "vlanId"),
                ["vswitch"] = Text(pg, "spec", "vswitchName"),
            })),
            ["pnics"] = Array(Items(Prop(h, "config.network.pnic")).Select(p => new JsonObject
            {
                ["device"] = Text(p, "device"),
                ["mac"] = Text(p, "mac"),
                ["driver"] = Text(p, "driver"),
                ["speedMb"] = Num(p, "linkSpeed", "speedMb"),
            })),
            ["vmkernel"] = Array(Items(Prop(h, "config.network.vnic")).Select(v => new JsonObject
            {
                ["device"] = Text(v, "device"),
                ["portgroup"] = Text(v, "portgroup"),
                ["ip"] = Text(v, "spec", "ip", "ipAddress"),
                ["mask"] = Text(v, "spec", "ip", "subnetMask"),
                ["dhcp"] = Bool(v.Element(V + "spec")?.Element(V + "ip")?.Element(V + "dhcp")),
                ["mac"] = Text(v, "spec", "mac"),
                ["mtu"] = Num(v, "spec", "mtu"),
            })),
        };
    }

    private static JsonObject MapVm(VimObject o, Dictionary<string, VimObject> byRef, Dictionary<string, string?> networkNames)
    {
        var host = RefOf(Prop(o, "runtime.host"));
        var devices = Items(Prop(o, "config.hardware.device")).ToList();
        var snapshots = new JsonArray();
        foreach (var tree in Prop(o, "snapshot")?.Elements(V + "rootSnapshotList") ?? []) AddSnapshots(snapshots, tree, 0);
        var guestNet = Items(Prop(o, "guest.net")).ToList();
        return new JsonObject
        {
            ["id"] = o.Ref.Value,
            ["name"] = Text(Prop(o, "name")),
            ["powerState"] = Text(Prop(o, "runtime.powerState")),
            ["connectionState"] = Text(Prop(o, "runtime.connectionState")),
            ["template"] = Bool(Prop(o, "config.template")),
            ["host"] = host is not null && byRef.TryGetValue(host.Value, out var h) ? Text(Prop(h, "name")) : null,
            ["guestOs"] = Text(Prop(o, "config.guestFullName")),
            ["guestOsRunning"] = Text(Prop(o, "guest.guestFullName")),
            ["hwVersion"] = Text(Prop(o, "config.version")),
            ["vcpu"] = Num(Prop(o, "config.hardware.numCPU")),
            ["memoryMb"] = Num(Prop(o, "config.hardware.memoryMB")),
            ["committedBytes"] = Num(Prop(o, "summary.storage.committed")),
            ["uncommittedBytes"] = Num(Prop(o, "summary.storage.uncommitted")),
            ["guestHostName"] = Text(Prop(o, "guest.hostName")),
            ["ip"] = Text(Prop(o, "guest.ipAddress")),
            ["ips"] = Array(guestNet.SelectMany(n => n.Elements(V + "ipAddress")).Select(i => (JsonNode?)i.Value).Distinct()),
            ["toolsStatus"] = Text(Prop(o, "guest.toolsStatus")),
            ["toolsVersionStatus"] = Text(Prop(o, "guest.toolsVersionStatus2")),
            ["toolsRunning"] = Text(Prop(o, "guest.toolsRunningStatus")),
            ["toolsVersion"] = Text(Prop(o, "guest.toolsVersion")),
            ["uuid"] = Text(Prop(o, "config.uuid")),
            ["instanceUuid"] = Text(Prop(o, "config.instanceUuid")),
            // Freitext (wie Hyper-V-Notizen): kann Kennwörter oder Namen enthalten, siehe Datenblatt.
            ["annotation"] = Shorten(Text(Prop(o, "config.annotation"))),
            ["disks"] = Array(devices.Where(d => d.Element(V + "capacityInKB") is not null && d.Element(V + "backing")?.Element(V + "fileName") is not null)
                .Select(d => new JsonObject
                {
                    ["label"] = Text(d, "deviceInfo", "label"),
                    ["capacityBytes"] = Num(d, "capacityInBytes") ?? Num(d, "capacityInKB") * 1024,
                    ["file"] = Text(d, "backing", "fileName"),
                    ["thin"] = Bool(d.Element(V + "backing")?.Element(V + "thinProvisioned")),
                })),
            ["nics"] = Array(devices.Where(d => d.Element(V + "macAddress") is not null).Select(d => new JsonObject
            {
                ["label"] = Text(d, "deviceInfo", "label"),
                ["mac"] = Text(d, "macAddress"),
                ["type"] = TypeOf(d),
                ["network"] = Text(d, "backing", "deviceName")
                              ?? (Text(d, "backing", "port", "portgroupKey") is { } pg && networkNames.TryGetValue(pg, out var n) ? n : null),
                ["connected"] = Bool(d.Element(V + "connectable")?.Element(V + "connected")),
            })),
            ["snapshots"] = snapshots,
        };
    }

    private static void AddSnapshots(JsonArray list, XElement tree, int depth)
    {
        if (depth >= MaxSnapshotDepth) return;
        list.Add(new JsonObject
        {
            ["name"] = Shorten(Text(tree, "name")),
            ["description"] = Shorten(Text(tree, "description")),
            ["created"] = Text(tree, "createTime"),
            ["state"] = Text(tree, "state"),
            ["quiesced"] = Bool(tree.Element(V + "quiesced")),
        });
        foreach (var child in tree.Elements(V + "childSnapshotList")) AddSnapshots(list, child, depth + 1);
    }

    /// <summary>
    /// Der Lizenzschlüssel ist ein Geheimnis (damit ließe sich die Lizenz anderswo nutzen): nur die letzten 5 Zeichen,
    /// wie in den vSphere-Oberflächen üblich, zum Abgleich mit dem Lizenzportal.
    /// </summary>
    internal static JsonObject MapLicense(XElement l)
    {
        var key = Text(l, "licenseKey") ?? "";
        var expiration = l.Elements(V + "properties").FirstOrDefault(p => Text(p, "key") == "expirationDate");
        return new JsonObject
        {
            ["name"] = Text(l, "name"),
            ["edition"] = Text(l, "editionKey"),
            ["total"] = Num(l, "total"),
            ["used"] = Num(l, "used"),
            ["costUnit"] = Text(l, "costUnit"),
            ["keyEnd"] = MaskKey(key),
            ["expiration"] = Text(expiration, "value"),
        };
    }

    internal static string? MaskKey(string key)
    {
        var clean = key.Trim();
        if (clean.Length == 0) return null;
        // Testlizenzen haben den Schlüssel „00000-…“; ein kurzer Wert wird nie ganz gezeigt.
        return clean.Length > 10 ? "…" + clean[^5..] : "…";
    }

    private static JsonObject About(XElement about) => new()
    {
        ["name"] = Text(about, "name"),
        ["fullName"] = Text(about, "fullName"),
        ["version"] = Text(about, "version"),
        ["build"] = Text(about, "build"),
        ["apiType"] = Text(about, "apiType"),
        ["apiVersion"] = Text(about, "apiVersion"),
        ["instanceUuid"] = Text(about, "instanceUuid"),
    };

    private static string? VlanText(XElement? vlan)
    {
        if (vlan is null) return null;
        if (Num(vlan, "vlanId") is { } id) return id == 0 ? "keines" : id.ToString(CultureInfo.InvariantCulture);
        var ranges = vlan.Elements(V + "vlanId").Select(r => $"{Text(r, "start")}-{Text(r, "end")}").ToList();
        return ranges.Count > 0 ? "Trunk " + string.Join(", ", ranges) : null;
    }

    // „key-vim.host.PhysicalNic-vmnic0“ → „vmnic0“
    private static string PnicName(string key) => key.Contains('-') ? key[(key.LastIndexOf('-') + 1)..] : key;

    private static void Warn(CollectContext ctx, string message)
    {
        lock (ctx.Output)
        {
            if (!ctx.Output.Warnings.Contains(message)) ctx.Output.Warnings.Add(message);
            ctx.Output.Status = Core.Model.CollectStatus.Partial;
        }
    }

    // ---------- XML-Hilfen ----------

    private static XElement? Prop(VimObject? o, string path) => o is not null && o.Properties.TryGetValue(path, out var v) ? v : null;

    private static IEnumerable<XElement> Items(XElement? val) => val?.Elements() ?? [];

    private static XElement? Child(XElement? e, params string[] path)
    {
        foreach (var p in path) e = e?.Element(V + p);
        return e;
    }

    private static string? Text(XElement? e, params string[] path) =>
        Child(e, path) is { } c && !c.HasElements ? c.Value : null;

    private static long? Num(XElement? e, params string[] path) =>
        long.TryParse(Text(e, path), NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) ? n : null;

    private static bool? Bool(XElement? e) => e?.Value.Trim() switch { "true" => true, "false" => false, _ => null };

    private static VimRef? RefOf(XElement? e) => SafeVimRefs.Read(e);
    private static VimRef? VimRefOf(XElement? e) => SafeVimRefs.Read(e);

    private static IEnumerable<VimRef> Refs(XElement? val) => Items(val).Select(SafeVimRefs.Read).OfType<VimRef>();

    private static string? TypeOf(XElement e) =>
        e.Attribute(XName.Get("type", "http://www.w3.org/2001/XMLSchema-instance"))?.Value.Split(':')[^1];

    private static string? Shorten(string? text) =>
        text is { Length: > MaxTextLength } ? text[..MaxTextLength] + "…" : text;

    private static JsonArray Array(IEnumerable<JsonNode?> items) => new(items.ToArray());
    private static JsonArray Array(IEnumerable<JsonObject> items) => new(items.Select(i => (JsonNode?)i).ToArray());
}

/// <summary>Liest einen Objektverweis (Element mit type-Attribut) aus einer Antwort.</summary>
internal static class SafeVimRefs
{
    public static VimRef? Read(XElement? e) =>
        e?.Attribute("type")?.Value is { } type && e.Value.Length > 0 ? new VimRef(type, e.Value) : null;
}
