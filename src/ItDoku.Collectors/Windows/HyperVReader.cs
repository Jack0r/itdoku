using System.Globalization;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using ItDoku.Collectors.Engine;
using ItDoku.Transports.Windows;

namespace ItDoku.Collectors.Windows;

/// <summary>
/// Hyper-V über CIM (root\virtualization\v2), nur Abfragen, keine Methoden.
/// VMs werden über ihre „Realized“-Einstellungen erkannt, nicht über die Beschriftung
/// von Msvm_ComputerSystem („Virtual Machine“ ist auf deutschen Systemen übersetzt).
/// </summary>
internal static partial class HyperVReader
{
    private const string Ns = @"root\virtualization\v2";
    private const string RealizedVm = "Microsoft:Hyper-V:System:Realized";
    private const string StandardCheckpoint = "Microsoft:Hyper-V:Snapshot:Realized";
    // Von Sicherungsprogrammen angelegt; bleiben sie nach einer fehlgeschlagenen Sicherung liegen, wachsen sie unbemerkt.
    private const string RecoveryCheckpoint = "Microsoft:Hyper-V:Snapshot:Recovery";

    /// <summary>Ist Hyper-V installiert? Ohne Namespace gibt es nichts zu lesen (kein Hinweis nötig).</summary>
    public static bool IsInstalled(ICimReader cim) => CimNamespaces.Exists(cim, Ns);

    public static JsonObject Read(ICimReader cim)
    {
        var settings = cim.Query(Ns, "SELECT InstanceID, VirtualSystemIdentifier, VirtualSystemType, ElementName, VirtualSystemSubType, Version, CreationTime, Notes FROM Msvm_VirtualSystemSettingData");
        var systems = Unique(cim.Query(Ns, "SELECT Name, ElementName, EnabledState, HealthState FROM Msvm_ComputerSystem"), "Name");
        var processors = ByOwner(cim.Query(Ns, "SELECT InstanceID, VirtualQuantity FROM Msvm_ProcessorSettingData"));
        var memory = ByOwner(cim.Query(Ns, "SELECT InstanceID, VirtualQuantity, DynamicMemoryEnabled, Reservation, Limit FROM Msvm_MemorySettingData"));
        // ResourceType 31 = eingebundene Datei: virtuelle Festplatten, aber auch ISO- und Diskettenabbilder (ResourceSubType).
        var media = cim.Query(Ns, "SELECT InstanceID, HostResource, ResourceSubType FROM Msvm_StorageAllocationSettingData WHERE ResourceType = 31");
        var disks = ByOwner(media.Where(m => !IsRemovableMedia(m)));
        var removable = ByOwner(media.Where(IsRemovableMedia));
        var ports = ByOwner(cim.Query(Ns, "SELECT InstanceID, HostResource FROM Msvm_EthernetPortAllocationSettingData"));
        var vlans = ByOwner(cim.Query(Ns, "SELECT InstanceID, OperationMode, AccessVlanId, NativeVlanId, TrunkVlanIdArray FROM Msvm_EthernetSwitchPortVlanSettingData"));
        var heartbeats = Unique(cim.Query(Ns, "SELECT SystemName, EnabledState, OperationalStatus FROM Msvm_HeartbeatComponent"), "SystemName");
        var switches = Unique(cim.Query(Ns, "SELECT Name, ElementName FROM Msvm_VirtualEthernetSwitch"), "Name")
            .ToDictionary(s => s.Key, s => Text(s.Value, "ElementName"), StringComparer.OrdinalIgnoreCase);
        var host = cim.Query(Ns, "SELECT DefaultVirtualHardDiskPath, DefaultExternalDataRoot FROM Msvm_VirtualSystemManagementServiceSettingData");

        var checkpoints = settings
            .Where(s => Text(s, "VirtualSystemType") is StandardCheckpoint or RecoveryCheckpoint)
            .GroupBy(s => Text(s, "VirtualSystemIdentifier"), StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.ToList(), StringComparer.OrdinalIgnoreCase);

        var vms = new JsonArray();
        foreach (var vm in settings.Where(s => Text(s, "VirtualSystemType") == RealizedVm).OrderBy(s => Text(s, "ElementName"), StringComparer.OrdinalIgnoreCase))
        {
            var id = Text(vm, "VirtualSystemIdentifier");
            systems.TryGetValue(id, out var system);
            heartbeats.TryGetValue(id, out var heartbeat);
            var memoryRow = First(memory, id);
            vms.Add(new JsonObject
            {
                ["id"] = id,
                ["name"] = Text(vm, "ElementName"),
                ["state"] = JsonConvert.ToNode(system?.GetValueOrDefault("EnabledState")),
                ["health"] = JsonConvert.ToNode(system?.GetValueOrDefault("HealthState")),
                ["generation"] = Text(vm, "VirtualSystemSubType").EndsWith(":2", StringComparison.Ordinal) ? 2 : 1,
                ["configurationVersion"] = Text(vm, "Version"),
                ["notes"] = JsonConvert.ToNode(vm.GetValueOrDefault("Notes")),
                ["vcpu"] = JsonConvert.ToNode(First(processors, id)?.GetValueOrDefault("VirtualQuantity")),
                ["memoryMB"] = JsonConvert.ToNode(memoryRow?.GetValueOrDefault("VirtualQuantity")),
                ["dynamicMemory"] = JsonConvert.ToNode(memoryRow?.GetValueOrDefault("DynamicMemoryEnabled")),
                ["memoryMinimumMB"] = JsonConvert.ToNode(memoryRow?.GetValueOrDefault("Reservation")),
                ["memoryMaximumMB"] = JsonConvert.ToNode(memoryRow?.GetValueOrDefault("Limit")),
                ["disks"] = Paths(All(disks, id)),
                ["mountedMedia"] = Paths(All(removable, id)),
                ["switches"] = new JsonArray(All(ports, id)
                    .SelectMany(p => Strings(p.GetValueOrDefault("HostResource")))
                    .Select(path => SwitchName(path, switches))
                    .Where(n => n is not null)
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .Select(n => (JsonNode?)n).ToArray()),
                ["vlans"] = new JsonArray(All(vlans, id).Select(v => (JsonNode?)JsonConvert.ToObject(v, ["OperationMode", "AccessVlanId", "NativeVlanId", "TrunkVlanIdArray"])).ToArray()),
                ["heartbeat"] = heartbeat is null ? null : JsonConvert.ToObject(heartbeat, ["EnabledState", "OperationalStatus"]),
                ["checkpoints"] = new JsonArray((checkpoints.GetValueOrDefault(id) ?? [])
                    .OrderBy(c => JsonConvert.ToTime(c.GetValueOrDefault("CreationTime")) ?? DateTimeOffset.MinValue)
                    .Select(c => (JsonNode?)new JsonObject
                    {
                        ["name"] = Text(c, "ElementName"),
                        ["created"] = JsonConvert.ToNode(c.GetValueOrDefault("CreationTime")),
                        ["type"] = Text(c, "VirtualSystemType") == RecoveryCheckpoint ? "recovery" : "standard",
                    }).ToArray()),
            });
        }

        return new JsonObject
        {
            ["host"] = host.Count > 0 ? JsonConvert.ToObject(host[0]) : null,
            ["switches"] = new JsonArray(switches.Values.Order(StringComparer.OrdinalIgnoreCase).Select(n => (JsonNode?)n).ToArray()),
            ["vms"] = vms,
        };
    }

    private static string Text(IReadOnlyDictionary<string, object?> row, string key) =>
        Convert.ToString(row.GetValueOrDefault(key), CultureInfo.InvariantCulture) ?? "";

    /// <summary>Nach einem Schlüssel eindeutig; doppelte Einträge (sollte es nicht geben) werfen nicht, der erste gilt.</summary>
    private static Dictionary<string, IReadOnlyDictionary<string, object?>> Unique(IEnumerable<IReadOnlyDictionary<string, object?>> rows, string key) =>
        rows.GroupBy(r => Text(r, key), StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

    private static bool IsRemovableMedia(IReadOnlyDictionary<string, object?> row)
    {
        var subType = Text(row, "ResourceSubType");
        return subType.Contains("CD/DVD", StringComparison.OrdinalIgnoreCase) || subType.Contains("Floppy", StringComparison.OrdinalIgnoreCase);
    }

    private static JsonArray Paths(IEnumerable<IReadOnlyDictionary<string, object?>> rows) =>
        new(rows.SelectMany(d => Strings(d.GetValueOrDefault("HostResource"))).Where(p => p.Length > 0).Select(p => (JsonNode?)p).ToArray());

    private static IEnumerable<string> Strings(object? value) => value switch
    {
        string s => [s],
        object?[] items => items.OfType<string>(),
        _ => [],
    };

    /// <summary>
    /// Geräte-Einstellungen gehören über ihre InstanceID „Microsoft:&lt;GUID&gt;\…“ zu einer VM (bzw. bei
    /// Checkpoints zum Checkpoint). Gruppiert nach dieser GUID; Checkpoint-Geräte fallen so heraus.
    /// </summary>
    private static Dictionary<string, List<IReadOnlyDictionary<string, object?>>> ByOwner(IEnumerable<IReadOnlyDictionary<string, object?>> rows) =>
        rows.GroupBy(r => Owner(Text(r, "InstanceID")), StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.ToList(), StringComparer.OrdinalIgnoreCase);

    internal static string Owner(string instanceId)
    {
        var m = OwnerPattern().Match(instanceId);
        return m.Success ? m.Groups[1].Value : "";
    }

    [GeneratedRegex(@"^Microsoft:([0-9A-Fa-f-]{36})", RegexOptions.CultureInvariant)]
    private static partial Regex OwnerPattern();

    private static IReadOnlyDictionary<string, object?>? First(Dictionary<string, List<IReadOnlyDictionary<string, object?>>> map, string id) =>
        map.TryGetValue(id, out var list) ? list.FirstOrDefault() : null;

    private static IEnumerable<IReadOnlyDictionary<string, object?>> All(Dictionary<string, List<IReadOnlyDictionary<string, object?>>> map, string id) =>
        map.TryGetValue(id, out var list) ? list : [];

    /// <summary>HostResource eines Netzwerkports ist der CIM-Pfad des Switches (…Name="&lt;GUID&gt;").</summary>
    internal static string? SwitchName(string path, IReadOnlyDictionary<string, string> switches)
    {
        var m = SwitchPattern().Match(path);
        if (!m.Success) return null;
        return switches.TryGetValue(m.Groups[1].Value, out var name) ? name : m.Groups[1].Value;
    }

    [GeneratedRegex(@"Msvm_VirtualEthernetSwitch\b.*\bName=""([^""]+)""", RegexOptions.CultureInvariant)]
    private static partial Regex SwitchPattern();
}
