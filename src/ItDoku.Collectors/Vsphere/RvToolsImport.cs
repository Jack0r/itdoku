using System.Globalization;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using ItDoku.Core.Model;

namespace ItDoku.Collectors.Vsphere;

/// <summary>
/// Takes an RVTools export (xlsx) into the same form as the live query (<see cref="VsphereReader"/>, "vsphere"), so that the
/// document presents both alike. Read-only, no network access. Columns are found via their heading (they are named slightly
/// differently depending on the RVTools version); missing sheets or columns stay empty. An export can contain several vCenters
/// (merged files): one result per vCenter.
/// </summary>
public static partial class RvToolsImport
{
    public const string CollectorName = "rvtools";

    /// <summary>More vCenters in one file are not a real export (a section and a folder are created per vCenter).</summary>
    internal const int MaxServers = 50;

    private const string ServerColumn = "VI SDK Server";
    // Before RVTools 3.9 the column was called "vCenter UUID".
    private static readonly string[] UuidColumn = ["VI SDK UUID", "vCenter UUID"];

    /// <summary>
    /// Sheets and columns that are read (allow list; case-insensitive, older names too). All other sheets and columns (e.g.
    /// vHealth, custom attributes) are not kept. A column missing here is reported by <see cref="XlsxTable.Get"/>.
    /// </summary>
    private static readonly Dictionary<string, string[]> Columns = new(StringComparer.OrdinalIgnoreCase)
    {
        ["vSource"] = ["Name", "Fullname", "Full name", "Version", "Build", "API type", "API version"],
        ["vMetaData"] = ["RVTools version", "RVTools major version", "xlsx creation datetime", "Creation datetime"],
        ["vInfo"] =
        [
            "VM", "Powerstate", "Power state", "Connection state", "Template", "Host", "OS according to the configuration file", "OS",
            "OS according to the VMware Tools", "HW version", "VM Version", "Version", "CPUs", "Memory", "In Use MiB", "In Use MB", "DNS Name",
            "Primary IP Address", "SMBIOS UUID", "VM UUID", "Annotation", "Datacenter", "VI SDK Server type", "VI SDK API Version",
        ],
        ["vTools"] = ["VM", "VM UUID", "Tools", "Tools Version"],
        ["vNetwork"] = ["VM", "VM UUID", "IPv4 Address", "IP Address", "NIC label", "Label", "Mac Address", "Adapter", "Network", "Portgroup", "Connected"],
        ["vSnapshot"] = ["VM", "VM UUID", "Name", "Description", "Date / time", "Date/time", "Date", "State", "Quiesced"],
        // No connection state: RVTools does not record it for hosts.
        ["vHost"] =
        [
            "Host", "Datacenter", "Cluster", "Vendor", "Model", "Serial number", "Service tag", "CPU Model", "# CPU", "# Cores", "Speed", "# Memory",
            "ESX Version", "in Maintenance Mode", "Maintenance Mode", "Boot time", "Config status",
        ],
        ["vCluster"] =
        [
            "Name", "Cluster", "HA enabled", "DRS enabled", "DRS default VM behavior", "NumHosts", "Num Hosts", "# Hosts", "numEffectiveHosts",
            "# Effective Hosts", "OverallStatus", "Overall Status",
        ],
        ["vDatastore"] = ["Name", "Type", "Capacity MiB", "Capacity MB", "Free MiB", "Free MB", "Accessible", "Config status", "Hosts"],
        ["vSwitch"] = ["Host", "Switch", "MTU"],
        ["vPort"] = ["Host", "Port Group", "Switch", "VLAN"],
        ["dvPort"] = ["Port", "VLAN"],
        ["vNIC"] = ["Host", "Network Device", "Device", "MAC", "Mac Address", "Driver", "Speed", "Switch"],
        ["vSC_VMK"] = ["Host", "Device", "Port Group", "IP Address", "Subnet mask", "DHCP", "Mac Address", "MAC", "MTU"],
        // Key only for shortening (last 5 characters); it is never stored in full.
        ["vLicense"] = ["Name", "Total", "Used", "Cost Unit", "Key", "Expiration Date"],
    };

    /// <summary>Reads the export. Throws <see cref="InvalidDataException"/> for unreadable or foreign files.</summary>
    public static IReadOnlyList<CollectorOutput> Read(string path, CancellationToken ct) =>
        Read(path, XlsxSheets.DefaultMaxCharactersInPart, XlsxSheets.DefaultMaxRows, ct);

    internal static IReadOnlyList<CollectorOutput> Read(string path, long maxCharactersInPart, int maxRows, CancellationToken ct)
    {
        using var xlsx = XlsxSheets.Open(path, maxCharactersInPart, maxRows);
        var tables = new Dictionary<string, XlsxTable>(StringComparer.OrdinalIgnoreCase);
        foreach (var (name, columns) in Columns)
            if (xlsx.Read(name, [.. columns, ServerColumn, .. UuidColumn], ct) is { } t) tables[name] = t;
        if (!tables.TryGetValue("vInfo", out var vInfo) || !vInfo.Has("VM"))
            throw new InvalidDataException(Tr($"{xlsx.FileName}: not an RVTools export (sheet vInfo with column VM is missing)"));

        var exported = ExportTime(tables, xlsx) ?? File.GetLastWriteTime(path);
        var version = tables.TryGetValue("vMetaData", out var meta)
            ? meta.Rows.Select(r => meta.Get(r, "RVTools version", "RVTools major version")).FirstOrDefault(v => v is not null)
            : null;

        // Rows per vCenter (column "VI SDK Server"). Only one vCenter (or older exports without the column): all rows,
        // including those without a value. Several: rows without a value cannot be assigned to any and are reported. vMetaData
        // describes the file, not a vCenter.
        var data = tables.Where(kv => !kv.Key.Equals("vMetaData", StringComparison.OrdinalIgnoreCase)).ToList();
        var servers = data.SelectMany(kv => kv.Value.Rows.Select(r => kv.Value.Get(r, ServerColumn))).OfType<string>()
            .Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (servers.Count > MaxServers)
            throw new InvalidDataException(Tr($"{xlsx.FileName}: more than {MaxServers} vCenter servers in one file"));
        var single = servers.Count <= 1;
        var unassigned = single ? [] : data
            .Select(kv => (Sheet: kv.Key, Count: kv.Value.Rows.Count(r => kv.Value.Get(r, ServerColumn) is null)))
            .Where(x => x.Count > 0).ToList();

        var results = new List<CollectorOutput>();
        foreach (var server in single ? [servers.FirstOrDefault()] : servers.Cast<string?>())
        {
            ct.ThrowIfCancellationRequested();
            var sheets = tables.ToDictionary(kv => kv.Key,
                kv => (kv.Value, single ? kv.Value.Rows : kv.Value.Rows.Where(r => string.Equals(kv.Value.Get(r, ServerColumn), server, StringComparison.OrdinalIgnoreCase)).ToList()),
                StringComparer.OrdinalIgnoreCase);
            var vs = Map(sheets, ct);
            vs["source"] = new JsonObject
            {
                ["kind"] = CollectorName,
                ["file"] = xlsx.FileName,
                ["exportedAt"] = exported.ToString("o", CultureInfo.InvariantCulture),
                ["rvtoolsVersion"] = version,
            };
            // The name comes from the file: no control characters (it is in the log and is the folder name of the raw data).
            var name = Clean(server ?? vs["about"]?["name"]?.GetValue<string>() ?? Path.GetFileNameWithoutExtension(xlsx.FileName));
            var output = new CollectorOutput
            {
                Collector = CollectorName,
                Target = name,
                Category = CollectorCategory.Virtualization,
                CollectedAt = exported,
                Data = { ["vsphere"] = vs },
            };
            if (xlsx.Truncated.Count > 0)
            {
                // As with the live query: the document then shows the note "Very large environment".
                vs["truncated"] = true;
                foreach (var sheet in xlsx.Truncated.Distinct())
                    output.Warnings.Add(Tr($"Sheet {sheet}: more than {maxRows} rows, only some were used"));
            }
            foreach (var (sheet, count) in unassigned)
                output.Warnings.Add(Tr($"Sheet {sheet}: {count} rows without a vCenter (column {ServerColumn}) not assigned to any "
                                       + $"vCenter"));
            if (output.Warnings.Count > 0) output.Status = CollectStatus.Partial;
            results.Add(output);
        }
        return results;
    }

    private static JsonObject Map(Dictionary<string, (XlsxTable Table, List<string?[]> Rows)> s, CancellationToken ct)
    {
        var vs = new JsonObject { ["about"] = About(s) };

        // Data centers from hosts and VMs (there is no separate sheet for them).
        vs["datacenters"] = Array(Rows(s, "vHost").Concat(Rows(s, "vInfo")).Select(x => x.Get("Datacenter")).OfType<string>()
            .Distinct(StringComparer.OrdinalIgnoreCase).Select(n => new JsonObject { ["name"] = n }));

        var hostRows = Rows(s, "vHost").ToList();
        // Links via lookup tables instead of nested searches (thousands of hosts times thousands of rows).
        var hostsByCluster = hostRows.ToLookup(h => h.Get("Cluster") ?? "", StringComparer.OrdinalIgnoreCase);
        var byHost = new[] { "vPort", "vSwitch", "vNIC", "vSC_VMK" }
            .ToDictionary(n => n, n => Rows(s, n).ToLookup(r => r.Get("Host") ?? "", StringComparer.OrdinalIgnoreCase));

        vs["clusters"] = Array(Rows(s, "vCluster").Select(c =>
        {
            var name = c.Get("Name", "Cluster");
            return new JsonObject
            {
                ["name"] = name,
                ["hosts"] = Strings(name is null ? [] : hostsByCluster[name].Select(h => h.Get("Host"))),
                ["ha"] = Bool(c.Get("HA enabled")),
                ["drs"] = Bool(c.Get("DRS enabled")),
                ["drsBehavior"] = c.Get("DRS default VM behavior"),
                ["numHosts"] = Long(c.Get("NumHosts", "Num Hosts", "# Hosts")),
                ["numEffectiveHosts"] = Long(c.Get("numEffectiveHosts", "# Effective Hosts")),
                ["overallStatus"] = c.Get("OverallStatus", "Overall Status"),
            };
        }));

        vs["hosts"] = Array(hostRows.Select(h =>
        {
            ct.ThrowIfCancellationRequested();
            return MapHost(h, byHost);
        }));

        vs["datastores"] = Array(Rows(s, "vDatastore").Select(d => new JsonObject
        {
            ["name"] = d.Get("Name"),
            ["type"] = d.Get("Type"),
            ["capacityBytes"] = MiB(d.Get("Capacity MiB", "Capacity MB")),
            ["freeBytes"] = MiB(d.Get("Free MiB", "Free MB")),
            ["accessible"] = Bool(d.Get("Accessible")),
            ["overallStatus"] = d.Get("Config status"),
            ["hosts"] = Strings(List(d.Get("Hosts"))),
        }));

        // Networks for VMs: port groups of the standard vSwitches (each name once) and distributed port groups.
        vs["networks"] = Array(Rows(s, "vPort").Where(p => p.Get("Port Group") is not null)
            .DistinctBy(p => p.Get("Port Group"), StringComparer.OrdinalIgnoreCase)
            .Select(p => new JsonObject { ["name"] = p.Get("Port Group"), ["type"] = "Standard", ["vlan"] = VlanText(p.Get("VLAN")) })
            .Concat(Rows(s, "dvPort").Where(p => p.Get("Port") is not null)
                .Select(p => new JsonObject { ["name"] = p.Get("Port"), ["type"] = Tr("distributed"), ["vlan"] = VlanText(p.Get("VLAN")) })));

        vs["vms"] = Array(MapVms(s, ct));

        // The key is shortened immediately and never stored in full (see VsphereReader.MaskKey).
        vs["licenses"] = Array(Rows(s, "vLicense").Select(l => new JsonObject
        {
            ["name"] = l.Get("Name"),
            ["total"] = Long(l.Get("Total")),
            ["used"] = Long(l.Get("Used")),
            ["costUnit"] = l.Get("Cost Unit"),
            ["keyEnd"] = VsphereReader.MaskKey(l.Get("Key") ?? ""),
            ["expiration"] = DateText(l.Get("Expiration Date")),
        }));
        return vs;
    }

    private static JsonObject About(Dictionary<string, (XlsxTable Table, List<string?[]> Rows)> s)
    {
        var src = Rows(s, "vSource").FirstOrDefault();
        // The vCenter's UUID is in every row of every sheet; this lets the document recognize an environment that was also
        // read live.
        var uuid = src?.Get(UuidColumn) ?? s.Values.SelectMany(t => t.Rows.Select(r => t.Table.Get(r, UuidColumn))).FirstOrDefault(u => u is not null);
        return new JsonObject
        {
            ["name"] = src?.Get("Name") ?? s.Values.SelectMany(t => t.Rows.Select(r => t.Table.Get(r, ServerColumn))).FirstOrDefault(n => n is not null),
            ["fullName"] = src?.Get("Fullname", "Full name"),
            ["version"] = src?.Get("Version"),
            ["build"] = src?.Get("Build"),
            ["apiType"] = src?.Get("API type") ?? Rows(s, "vInfo").Select(v => v.Get("VI SDK Server type")).FirstOrDefault(t => t is not null),
            ["apiVersion"] = src?.Get("API version") ?? Rows(s, "vInfo").Select(v => v.Get("VI SDK API Version")).FirstOrDefault(t => t is not null),
            ["instanceUuid"] = uuid,
        };
    }

    private static JsonObject MapHost(Cells h, Dictionary<string, ILookup<string, Cells>> byHost)
    {
        var name = h.Get("Host");
        var esx = h.Get("ESX Version");
        IEnumerable<Cells> Of(string sheet) => name is null ? [] : byHost[sheet][name];
        var portgroups = Of("vPort").ToList();
        var pnics = Of("vNIC").ToList();
        return new JsonObject
        {
            ["name"] = name,
            ["cluster"] = h.Get("Cluster"),
            ["vendor"] = h.Get("Vendor"),
            ["model"] = h.Get("Model"),
            ["serialNumber"] = h.Get("Serial number"),
            ["serviceTag"] = h.Get("Service tag"),
            ["cpuModel"] = h.Get("CPU Model"),
            ["cpuSockets"] = Long(h.Get("# CPU")),
            ["cpuCores"] = Long(h.Get("# Cores")),
            ["cpuMhz"] = Long(h.Get("Speed")),
            ["memoryBytes"] = MiB(h.Get("# Memory")),
            // "VMware ESXi 7.0.3 build-21930508"
            ["product"] = esx,
            ["version"] = esx is not null && VersionPattern().Match(esx) is { Success: true } v ? v.Value : null,
            ["build"] = esx is not null && BuildPattern().Match(esx) is { Success: true } b ? b.Groups[1].Value : null,
            ["maintenance"] = Bool(h.Get("in Maintenance Mode", "Maintenance Mode")),
            ["bootTime"] = DateText(h.Get("Boot time")),
            ["overallStatus"] = h.Get("Config status"),
            ["vswitches"] = Array(Of("vSwitch").Select(v => new JsonObject
            {
                ["name"] = v.Get("Switch"),
                ["mtu"] = Long(v.Get("MTU")),
                // Uplinks: the physical network cards that vNIC assigns to this vSwitch.
                ["uplinks"] = Strings(pnics.Where(n => Same(n.Get("Switch"), v.Get("Switch"))).Select(n => n.Get("Network Device", "Device"))),
                ["portgroups"] = Strings(portgroups.Where(p => Same(p.Get("Switch"), v.Get("Switch"))).Select(p => p.Get("Port Group"))),
            })),
            ["portgroups"] = Array(portgroups.Select(p => new JsonObject
            {
                ["name"] = p.Get("Port Group"),
                ["vlan"] = Long(p.Get("VLAN")),
                ["vswitch"] = p.Get("Switch"),
            })),
            ["pnics"] = Array(pnics.Select(n => new JsonObject
            {
                ["device"] = n.Get("Network Device", "Device"),
                ["mac"] = n.Get("MAC", "Mac Address"),
                ["driver"] = n.Get("Driver"),
                ["speedMb"] = Long(n.Get("Speed")),
            })),
            ["vmkernel"] = Array(Of("vSC_VMK").Select(k => new JsonObject
            {
                ["device"] = k.Get("Device"),
                ["portgroup"] = k.Get("Port Group"),
                ["ip"] = k.Get("IP Address"),
                ["mask"] = k.Get("Subnet mask"),
                ["dhcp"] = Bool(k.Get("DHCP")),
                ["mac"] = k.Get("Mac Address", "MAC"),
                ["mtu"] = Long(k.Get("MTU")),
            })),
        };
    }

    /// <summary>
    /// Rows of the sheets vTools, vNetwork and vSnapshot for a VM: via the VM's UUID; rows without a UUID via the name, but
    /// only if it is unique in vInfo (VMs with the same name in different data centers).
    /// </summary>
    private sealed class VmRows(IEnumerable<Cells> rows, IReadOnlySet<string> uniqueNames)
    {
        private readonly ILookup<string, Cells> _byUuid = rows.Where(r => r.Get("VM UUID") is not null)
            .ToLookup(r => r.Get("VM UUID")!, StringComparer.OrdinalIgnoreCase);
        private readonly ILookup<string, Cells> _byName = rows.Where(r => r.Get("VM UUID") is null && r.Get("VM") is not null)
            .ToLookup(r => r.Get("VM")!, StringComparer.OrdinalIgnoreCase);

        public IEnumerable<Cells> For(Cells vm)
        {
            var uuid = vm.Get("VM UUID");
            var name = vm.Get("VM");
            var byUuid = uuid is null ? [] : _byUuid[uuid];
            return name is not null && uniqueNames.Contains(name) ? byUuid.Concat(_byName[name]) : byUuid;
        }
    }

    private static IEnumerable<JsonObject> MapVms(Dictionary<string, (XlsxTable Table, List<string?[]> Rows)> s, CancellationToken ct)
    {
        var vmRows = Rows(s, "vInfo").ToList();
        var uniqueNames = vmRows.Select(v => v.Get("VM")).OfType<string>().GroupBy(n => n, StringComparer.OrdinalIgnoreCase)
            .Where(g => g.Count() == 1).Select(g => g.Key).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var tools = new VmRows(Rows(s, "vTools"), uniqueNames);
        var nics = new VmRows(Rows(s, "vNetwork"), uniqueNames);
        var snapshots = new VmRows(Rows(s, "vSnapshot"), uniqueNames);

        foreach (var v in vmRows)
        {
            ct.ThrowIfCancellationRequested();
            var t = tools.For(v).FirstOrDefault();
            var vmNics = nics.For(v).ToList();
            yield return new JsonObject
            {
                ["name"] = v.Get("VM"),
                ["powerState"] = v.Get("Powerstate", "Power state"),
                ["connectionState"] = v.Get("Connection state"),
                ["template"] = Bool(v.Get("Template")),
                ["host"] = v.Get("Host"),
                ["guestOs"] = v.Get("OS according to the configuration file", "OS"),
                ["guestOsRunning"] = v.Get("OS according to the VMware Tools"),
                ["hwVersion"] = v.Get("HW version", "VM Version", "Version"),
                ["vcpu"] = Long(v.Get("CPUs")),
                ["memoryMb"] = Long(v.Get("Memory")),
                ["committedBytes"] = MiB(v.Get("In Use MiB", "In Use MB")),
                ["guestHostName"] = v.Get("DNS Name"),
                ["ip"] = v.Get("Primary IP Address"),
                ["ips"] = Strings(vmNics.SelectMany(n => List(n.Get("IPv4 Address", "IP Address"))).Distinct(StringComparer.OrdinalIgnoreCase)),
                ["toolsStatus"] = t?.Get("Tools"),
                ["toolsVersion"] = t?.Get("Tools Version"),
                ["uuid"] = v.Get("SMBIOS UUID"),
                ["instanceUuid"] = v.Get("VM UUID"),
                // Free text as with the live query (see data sheet); cells are already truncated.
                ["annotation"] = v.Get("Annotation"),
                ["nics"] = Array(vmNics.Select(n => new JsonObject
                {
                    ["label"] = n.Get("NIC label", "Label"),
                    ["mac"] = n.Get("Mac Address"),
                    ["type"] = n.Get("Adapter"),
                    ["network"] = n.Get("Network", "Portgroup"),
                    ["connected"] = Bool(n.Get("Connected")),
                })),
                ["snapshots"] = Array(snapshots.For(v).Select(sn => new JsonObject
                {
                    ["name"] = sn.Get("Name"),
                    ["description"] = sn.Get("Description"),
                    ["created"] = DateText(sn.Get("Date / time", "Date/time", "Date")),
                    ["state"] = sn.Get("State"),
                    ["quiesced"] = Bool(sn.Get("Quiesced")),
                })),
            };
        }
    }

    // ---------- Time of the export ----------

    private static DateTimeOffset? ExportTime(Dictionary<string, XlsxTable> tables, XlsxSheets xlsx)
    {
        if (tables.TryGetValue("vMetaData", out var meta)
            && meta.Rows.Select(r => meta.Get(r, "xlsx creation datetime", "Creation datetime")).FirstOrDefault(v => v is not null) is { } text
            && ParseDate(text) is { } d)
            return d;
        // Document properties are in UTC; treat them the same way if the kind is not specified.
        return xlsx.Created is { } created
            ? new DateTimeOffset(created.Kind == DateTimeKind.Unspecified ? DateTime.SpecifyKind(created, DateTimeKind.Utc) : created.ToUniversalTime())
            : null;
    }

    // ---------- Values ----------

    // Unambiguous formats only: "05.06.2026" is 5 June (dot = German), "06/05/2026" is 5 June (slash with year at the end =
    // English, as RVTools); a freely guessed date would be silently wrong.
    private static readonly string[] IsoFormats =
        ["yyyy-MM-dd", "yyyy-MM-dd HH:mm", "yyyy-MM-dd HH:mm:ss", "yyyy-MM-ddTHH:mm:ss", "yyyy-MM-ddTHH:mm:ss.FFFFFFF",
         "yyyy/MM/dd", "yyyy/MM/dd HH:mm", "yyyy/MM/dd HH:mm:ss"];
    private static readonly string[] GermanFormats = ["dd.MM.yyyy", "dd.MM.yyyy HH:mm", "dd.MM.yyyy HH:mm:ss", "d.M.yyyy", "d.M.yyyy H:mm", "d.M.yyyy H:mm:ss"];
    private static readonly string[] UsFormats = ["M/d/yyyy", "M/d/yyyy H:mm", "M/d/yyyy H:mm:ss", "M/d/yyyy h:mm tt", "M/d/yyyy h:mm:ss tt"];

    /// <summary>
    /// Date as an Excel number or text; without a time zone, the time of the computer on which the export ran applies
    /// (unknown): local. Texts that cannot be read unambiguously (e.g. "Never") yield null.
    /// </summary>
    internal static DateTimeOffset? ParseDate(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        text = text.Trim();
        try
        {
            // Up to the end of 9998: with the local time offset, 9999-12-31 would otherwise be outside the representable range.
            if (double.TryParse(text, NumberStyles.Float, CultureInfo.InvariantCulture, out var oa))
                return oa is > 1 and < 2958101 ? new DateTimeOffset(DateTime.SpecifyKind(DateTime.FromOADate(oa), DateTimeKind.Local)) : null;
            if (DateTimeOffset.TryParseExact(text, ["o", "yyyy-MM-ddTHH:mm:sszzz"], CultureInfo.InvariantCulture, DateTimeStyles.None, out var withZone))
                return withZone;
            foreach (var (formats, culture) in new[]
                     {
                         (IsoFormats, CultureInfo.InvariantCulture),
                         (GermanFormats, CultureInfo.GetCultureInfo("de-DE")),
                         (UsFormats, CultureInfo.GetCultureInfo("en-US")),
                     })
                if (DateTime.TryParseExact(text, formats, culture, DateTimeStyles.AssumeLocal, out var d))
                    return new DateTimeOffset(d);
        }
        catch (ArgumentOutOfRangeException)
        {
            // Date at the edge of the range: like an unreadable date.
        }
        return null;
    }

    private static string? DateText(string? text) => ParseDate(text)?.ToString("o", CultureInfo.InvariantCulture);

    internal static bool? Bool(string? text) => text?.Trim().ToLowerInvariant() switch
    {
        "true" or "1" or "yes" or "ja" or "wahr" => true,
        "false" or "0" or "no" or "nein" or "falsch" => false,
        _ => null,
    };

    internal static long? Long(string? text) =>
        double.TryParse(text, NumberStyles.Float, CultureInfo.InvariantCulture, out var d) && double.IsFinite(d) && Math.Abs(d) < 9e18
            ? (long)Math.Round(d) : null;

    // RVTools calculates in MiB (older versions write "MB" but mean the same).
    private static long? MiB(string? text) => Long(text) is { } mb && Math.Abs(mb) < long.MaxValue / (1024 * 1024) ? mb * 1024 * 1024 : null;

    private static string? VlanText(string? text) => Long(text) switch
    {
        0 => Tr("no VLAN"),
        { } id => id.ToString(CultureInfo.InvariantCulture),
        null => text,
    };

    private static IEnumerable<string> List(string? text) =>
        (text ?? "").Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    private static bool Same(string? a, string? b) => a is not null && string.Equals(a, b, StringComparison.OrdinalIgnoreCase);

    private static string Clean(string text) => new(text.Select(c => char.IsControl(c) ? ' ' : c).ToArray());

    [GeneratedRegex(@"\d+\.\d+(\.\d+)?")]
    private static partial Regex VersionPattern();

    [GeneratedRegex(@"build-(\d+)", RegexOptions.IgnoreCase)]
    private static partial Regex BuildPattern();

    // ---------- Sheet access ----------

    /// <summary>A row with access via the column names of its sheet.</summary>
    private sealed class Cells(XlsxTable table, string?[] row)
    {
        public string? Get(params string[] names) => table.Get(row, names);
    }

    private static IEnumerable<Cells> Rows(Dictionary<string, (XlsxTable Table, List<string?[]> Rows)> s, string sheet) =>
        s.TryGetValue(sheet, out var t) ? t.Rows.Select(r => new Cells(t.Table, r)) : [];

    private static JsonArray Strings(IEnumerable<string?> items) => new(items.OfType<string>().Select(i => (JsonNode?)i).ToArray());
    private static JsonArray Array(IEnumerable<JsonObject> items) => new(items.Select(i => (JsonNode?)i).ToArray());
}
