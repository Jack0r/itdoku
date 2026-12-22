using System.Globalization;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using ItDoku.Transports.Ssh;

namespace ItDoku.Collectors.NetCli;

/// <summary>
/// Evaluates the CLI output of a platform. Pure (without connection), so that sample outputs suffice in tests.
/// Tolerant: whatever is not recognized stays empty; ITDoku does not store the raw output (except the configuration).
/// </summary>
internal static partial class NetCliParser
{
    internal const int MaxRows = 5000;
    internal const int MaxText = 300;

    /// <param name="outputs">Output per <see cref="NetRead.Key"/>.</param>
    /// <param name="config">Already redacted configuration (or null).</param>
    /// <param name="prompt">Prompt of the session (fallback for the host name).</param>
    public static JsonObject Parse(NetPlatform platform, IReadOnlyDictionary<string, string> outputs, string? config, string? prompt)
    {
        string Out(string key) => outputs.GetValueOrDefault(key) ?? "";
        var system = new JsonObject();
        var interfaces = new JsonArray();
        var addresses = new JsonArray();
        var vlans = new JsonArray();
        var neighbors = new JsonArray();
        switch (platform.Id)
        {
            case NetPlatforms.CiscoIos:
            case NetPlatforms.Cisco9800Cli: // without "show interfaces status": no ports table
                CiscoSystem(Out("version"), Out("inventory"), system);
                Table(Out("interfaces"), "Port", interfaces, r => Row(("name", r["Port"]), ("description", r["Name"]), ("status", r["Status"]), ("vlan", r["Vlan"]),
                    ("duplex", r["Duplex"]), ("speed", r["Speed"]), ("type", r["Type"])));
                foreach (Match m in CiscoIpBrief().Matches(Out("addresses")))
                    Add(addresses, Row(("interface", m.Groups[1].Value), ("address", m.Groups[2].Value)));
                Table(Out("vlans"), "VLAN", vlans, r => VlanRow(r["VLAN"], r["Name"], r["Status"]));
                CiscoLldp(Out("lldp"), neighbors);
                CiscoCdp(Out("cdp"), neighbors);
                break;
            case NetPlatforms.ArubaCx:
                Set(system, "version", Field(Out("version"), "Version"));
                Set(system, "hostname", Field(Out("system"), "Hostname"));
                Set(system, "model", Field(Out("system"), "Product Name"));
                Set(system, "serial", Field(Out("system"), "Chassis Serial Nbr"));
                Set(system, "baseMac", Field(Out("system"), "Base MAC Address"));
                Set(system, "uptime", Field(Out("system"), "Up Time"));
                Table(Out("interfaces"), "Port", interfaces, r => Row(("name", r["Port"]), ("vlan", r["Native"]), ("mode", r["Mode"]), ("type", r["Type"]),
                    ("enabled", r["Enabled"]), ("status", r["Status"]), ("speed", r["Speed"]), ("description", r["Description"])));
                Table(Out("vlans"), "VLAN", vlans, r => VlanRow(r["VLAN"], r["Name"], r["Status"]));
                foreach (var block in Blocks(Out("lldp"), PortBlock()))
                    AddNeighbor(neighbors, "LLDP", Field(block, "Port"), Field(block, "Neighbor Chassis-Name"), Field(block, "Neighbor Port-ID"),
                        Field(block, "Neighbor Management-Address"), Field(block, "Neighbor Chassis-ID"), Field(block, "Neighbor Chassis-Description"));
                break;
            case NetPlatforms.ProCurve:
                Set(system, "hostname", Field(Out("system"), "System Name"));
                Set(system, "version", Field(Out("system"), "Software revision"));
                Set(system, "serial", Field(Out("system"), "Serial Number"));
                Set(system, "baseMac", Field(Out("system"), "Base MAC Addr"));
                Set(system, "uptime", Field(Out("system"), "Up Time"));
                if (ProCurveChassis().Match(Out("modules")) is { Success: true } chassis) Set(system, "model", chassis.Groups[1].Value.Trim());
                foreach (var line in Lines(Out("interfaces")))
                {
                    // "  1        100/1000T  | No        Yes     Up     1000FDx    MDIX off   0"
                    var parts = line.Split('|');
                    if (parts.Length < 2) continue;
                    var left = Words(parts[0]);
                    var right = Words(parts[1]);
                    if (left.Length < 1 || right.Length < 3 || left[0] is "Port" || left[0].StartsWith('-')) continue;
                    Add(interfaces, Row(("name", left[0]), ("type", left.Length > 1 ? string.Join(' ', left[1..]) : null), ("enabled", right[1]),
                        ("status", right[2]), ("speed", right.Length > 3 ? right[3] : null)));
                }
                foreach (var line in Lines(Out("vlans")))
                    if (ProCurveVlan().Match(line) is { Success: true } v) Add(vlans, VlanRow(v.Groups[1].Value, v.Groups[2].Value, v.Groups[3].Value));
                foreach (var block in Blocks(Out("lldp"), LocalPortBlock()))
                    AddNeighbor(neighbors, "LLDP", Field(block, "Local Port"), Field(block, "SysName"), Field(block, "PortId"),
                        Field(block, "Address"), Field(block, "ChassisId"), Field(block, "System Descr"));
                break;
            case NetPlatforms.Comware:
                if (ComwareVersion().Match(Out("version")) is { Success: true } cv) Set(system, "version", cv.Groups[1].Value);
                // Device name from manuinfo (with part number) takes precedence over the line from "display version".
                Set(system, "model", Field(Out("manuinfo"), "DEVICE_NAME"));
                Set(system, "serial", Field(Out("manuinfo"), "DEVICE_SERIAL_NUMBER"));
                Set(system, "baseMac", Field(Out("manuinfo"), "MAC_ADDRESS"));
                if (UptimeLine().Match(Out("version")) is { Success: true } cu)
                {
                    Set(system, "model", cu.Groups[1].Value);
                    Set(system, "uptime", cu.Groups[2].Value);
                }
                Table(Out("interfaces"), "Interface", interfaces, r =>
                    Row(("name", r["Interface"]), ("status", r["Link"]), ("speed", r["Speed"]), ("duplex", r["Duplex"]), ("vlan", r["PVID"]), ("description", r["Description"])),
                    mustContain: "PVID");
                Table(Out("vlans"), "VLAN", vlans, r => VlanRow(r["VLAN"], r["Name"], null));
                foreach (var block in Blocks(Out("lldp"), ComwareLldpBlock()))
                    AddNeighbor(neighbors, "LLDP", ComwareLldpBlock().Match(block) is { Success: true } p ? p.Groups[1].Value : null, Field(block, "System name"),
                        Field(block, "Port ID"), Field(block, "Management address"), Field(block, "Chassis ID"), Field(block, "System description"));
                break;
            case NetPlatforms.DellOs10:
                Set(system, "version", Field(Out("version"), "OS Version"));
                Set(system, "model", Field(Out("version"), "System Type"));
                Set(system, "uptime", Field(Out("version"), "Up Time"));
                Set(system, "serial", Field(Out("inventory"), "Product Serial Number") ?? DellServiceTag(Out("inventory")));
                Table(Out("interfaces"), "Port", interfaces, r => Row(("name", r["Port"]), ("description", r["Description"]), ("status", r["Status"]),
                    ("speed", r["Speed"]), ("duplex", r["Duplex"]), ("mode", r["Mode"]), ("vlan", r["Vlan"])));
                foreach (var line in Lines(Out("vlans")))
                    if (DellVlan().Match(line) is { Success: true } v) Add(vlans, VlanRow(v.Groups[1].Value, v.Groups[3].Value, v.Groups[2].Value));
                foreach (var block in Blocks(Out("lldp"), DashLine()))
                    AddNeighbor(neighbors, "LLDP", Field(block, "Local Port ID"), Field(block, "Remote System Name"), Field(block, "Remote Port ID"),
                        Field(block, @"Remote Management Address \(IPv4\)"), Field(block, "Remote Chassis ID"), Field(block, "Remote System Desc"));
                break;
        }
        // Host name: from the configuration (unambiguous), otherwise from the prompt.
        if (system["hostname"] is null)
            Set(system, "hostname", config is not null && HostnameLine().Match(config) is { Success: true } h ? h.Groups[1].Value.Trim('"') : PromptName(prompt));
        return new JsonObject
        {
            ["system"] = system,
            ["interfaces"] = interfaces,
            ["addresses"] = addresses,
            ["vlans"] = vlans,
            ["neighbors"] = neighbors,
            ["summary"] = config is null ? null : Summary(config, platform.Id),
        };
    }

    // ---------- Cisco ----------

    private static void CiscoSystem(string version, string inventory, JsonObject system)
    {
        if (CiscoVersion().Match(version) is { Success: true } v) Set(system, "version", v.Groups[1].Value);
        if (UptimeLine().Match(version) is { Success: true } u)
        {
            Set(system, "hostname", u.Groups[1].Value);
            Set(system, "uptime", u.Groups[2].Value);
        }
        // The first inventory item is the chassis (or stack member 1).
        if (CiscoInventory().Match(inventory) is { Success: true } inv)
        {
            Set(system, "model", inv.Groups[1].Value.Trim());
            Set(system, "serial", inv.Groups[2].Value.Trim());
        }
        Set(system, "model", Field(version, "Model [Nn]umber"));
        Set(system, "serial", Field(version, "System [Ss]erial [Nn]umber") ?? (ProcessorBoard().Match(version) is { Success: true } pb ? pb.Groups[1].Value : null));
        Set(system, "baseMac", Field(version, "Base [Ee]thernet MAC Address"));
    }

    private static void CiscoLldp(string text, JsonArray neighbors)
    {
        foreach (var block in Blocks(text, DashLine()))
        {
            var mgmt = CiscoLldpIp().Match(block) is { Success: true } ip ? ip.Groups[1].Value : null;
            var descr = CiscoLldpDescription().Match(block) is { Success: true } d ? d.Groups[1].Value : null;
            AddNeighbor(neighbors, "LLDP", Field(block, "Local Intf"), Field(block, "System Name"), Field(block, "Port id"), mgmt, Field(block, "Chassis id"), descr);
        }
    }

    private static void CiscoCdp(string text, JsonArray neighbors)
    {
        foreach (var block in Blocks(text, DashLine()))
        {
            var iface = CdpInterface().Match(block);
            var address = CdpAddress().Match(block) is { Success: true } a ? a.Groups[1].Value : null;
            var platform = CdpPlatform().Match(block) is { Success: true } p ? p.Groups[1].Value.Trim() : null;
            AddNeighbor(neighbors, "CDP", iface.Success ? iface.Groups[1].Value : null, Field(block, "Device ID"),
                iface.Success ? iface.Groups[2].Value : null, address, null, platform);
        }
    }

    // ---------- Configuration summary ----------

    /// <summary>
    /// Key data from the (redacted) configuration: servers for time, logging, name resolution (IPv4, IPv6 or name) and
    /// authentication (IPv4), number of local users (without names) and SNMP versions. Hints on Telnet, web and SNMPv2c.
    /// </summary>
    /// <param name="platformId">ProCurve has Telnet and web enabled by default: there what counts is whether "no telnet-server"
    /// is missing.</param>
    internal static JsonObject Summary(string config, string? platformId = null)
    {
        var ntp = new SortedSet<string>(StringComparer.Ordinal);
        var syslog = new SortedSet<string>(StringComparer.Ordinal);
        var dns = new SortedSet<string>(StringComparer.Ordinal);
        var aaa = new SortedSet<string>(StringComparer.Ordinal);
        var snmp = new SortedSet<string>(StringComparer.Ordinal);
        var users = 0;
        var telnet = false;
        var http = false;
        // Header line of the current block: indented lines (" address ipv4 …") belong to it.
        var block = "";
        foreach (var raw in Lines(config))
        {
            var line = raw.Trim();
            var lower = line.ToLowerInvariant();
            var indented = raw.Length > 0 && char.IsWhiteSpace(raw[0]);
            if (!indented) block = lower;
            if (lower.StartsWith("no ", StringComparison.Ordinal) || lower.StartsWith('!') || lower.StartsWith('#')) continue;
            IEnumerable<string> Ips() => Ipv4().Matches(line).Select(m => m.Value);
            if (ServerLine(lower, ["ntp server", "sntp server", "ntp-service unicast-server"], explicitServer: true) is { } ntpServers)
                ntp.UnionWith(ntpServers);
            else if (ServerLine(lower, ["logging host", "logging server", "info-center loghost"], explicitServer: true) is { } logServers)
                syslog.UnionWith(logServers);
            // Older Cisco/ProCurve/Aruba "logging 10.0.0.1" or "logging syslog.example.com": only with a recognizable address.
            else if (ServerLine(lower, ["logging"], explicitServer: false) is { } bareLog)
                syslog.UnionWith(bareLog);
            else if (ServerLine(lower, ["ip name-server", "ip dns server-address", "dns server"], explicitServer: false) is { } dnsServers)
                dns.UnionWith(dnsServers);
            var aaaContext = indented ? block + " " + lower : lower;
            // Only lines that specify a server ("radius-server host …", " address ipv4 …", Comware " primary authentication
            // …"); not, for example, entries of an ACL named RADIUS or Comware "nas-ip".
            if (Regex.IsMatch(aaaContext, @"\b(tacacs|hwtacacs|radius)\b", RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1))
                && AaaServerLine().IsMatch(lower))
            {
                var kind = aaaContext.Contains("radius", StringComparison.Ordinal) ? "RADIUS" : "TACACS+";
                foreach (var ip in Ips()) aaa.Add($"{ip} ({kind})");
            }
            if (lower.StartsWith("username ", StringComparison.Ordinal) || lower.StartsWith("local-user ", StringComparison.Ordinal)
                || Regex.IsMatch(lower, @"^user \S+ group ", RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1)))
                users++;
            if (lower.StartsWith("snmp-server community", StringComparison.Ordinal) || lower.StartsWith("snmp-agent community", StringComparison.Ordinal))
                snmp.Add("v2c");
            if (Regex.IsMatch(lower, @"^(snmp-server user \S+ \S+ (v3|3)\b|snmpv3 user|snmp-agent usm-user v3)", RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1)))
                snmp.Add("v3");
            if (lower.StartsWith("transport input", StringComparison.Ordinal) && (lower.Contains("telnet", StringComparison.Ordinal) || lower.EndsWith(" all", StringComparison.Ordinal))
                || lower is "telnet server enable" or "telnet-server" or "ip telnet server enable")
                telnet = true;
            if (lower is "ip http server" or "ip http secure-server" or "web-management" or "ip http server enable" or "ip http enable" or "ip https enable"
                || lower.StartsWith("https-server vrf ", StringComparison.Ordinal))
                http = true;
        }
        if (platformId == NetPlatforms.ProCurve)
        {
            // ProCurve: enabled by default; the configuration only records disabling.
            var all = Lines(config).Select(l => l.Trim().ToLowerInvariant()).ToHashSet(StringComparer.Ordinal);
            telnet = !all.Contains("no telnet-server");
            http = !all.Contains("no web-management");
        }
        static JsonArray Arr(IEnumerable<string> v) => new(v.Select(x => (JsonNode)JsonValue.Create(x)).ToArray());
        return new JsonObject
        {
            ["ntp"] = Arr(ntp),
            ["syslog"] = Arr(syslog),
            ["dns"] = Arr(dns),
            ["aaa"] = Arr(aaa),
            ["snmp"] = Arr(snmp),
            ["localUsers"] = users,
            ["telnet"] = telnet,
            ["web"] = http,
        };
    }

    // ---------- Helpers ----------

    [GeneratedRegex(@"^(?:(?:radius|tacacs|hwtacacs)[-\w+]*\s+)?(?:host|address|server|primary|secondary)\s", RegexOptions.CultureInvariant)]
    private static partial Regex AaaServerLine();

    /// <summary>Words followed by a value that is not a server address ("vrf mgmt", "source-interface Vlan10.5", "key
    /// 1").</summary>
    private static readonly HashSet<string> OptionWords = new(StringComparer.Ordinal)
    {
        "vrf", "use-vrf", "source", "source-interface", "source-ip", "vpn-instance", "key", "priority", "version", "port", "udp-port",
        "tcp-port", "severity", "level", "facility", "transport", "minpoll", "maxpoll", "channel", "authentication-keyid",
    };

    [GeneratedRegex(@"^(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}$", RegexOptions.CultureInvariant)]
    private static partial Regex Ipv6();

    [GeneratedRegex(@"^(?=[a-z0-9.-]*[a-z])[a-z0-9-]+(?:\.[a-z0-9-]+)+\.?$", RegexOptions.CultureInvariant)]
    private static partial Regex HostName();

    /// <summary>
    /// Servers of a configuration line that begins with one of the keywords: IPv4, IPv6 or name with a dot, without the values
    /// of options. For explicit server lines ("ntp server ntp1") without a recognizable address, "(not recognized)", so that
    /// the document does not claim "no server".
    /// </summary>
    /// <returns>null if the line does not match.</returns>
    internal static IReadOnlyList<string>? ServerLine(string lower, string[] keywords, bool explicitServer)
    {
        var keyword = keywords.FirstOrDefault(k => lower == k || lower.StartsWith(k + " ", StringComparison.Ordinal));
        if (keyword is null) return null;
        var words = lower[keyword.Length..].Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        var servers = new List<string>();
        for (var i = 0; i < words.Length; i++)
        {
            if (OptionWords.Contains(words[i])) { i++; continue; }
            var w = words[i].TrimEnd(',');
            if (Ipv4().IsMatch(w) && Ipv4().Match(w).Value == w || Ipv6().IsMatch(w) || HostName().IsMatch(w)) servers.Add(w);
        }
        if (servers.Count == 0 && explicitServer && words.Length > 0) servers.Add(Tr("(not detected)"));
        return servers.Count == 0 && !explicitServer ? null : servers;
    }

    /// <summary>
    /// Table with a fixed-width header line: a word belongs to the last column that starts at most one character after the
    /// word's start; several words of one column are joined ("Eth 1/1/1", descriptions with spaces).
    /// </summary>
    /// <param name="mustContain">Column that the header line must contain (Comware has two tables with "Interface"
    /// first).</param>
    internal static void Table(string text, string firstHeader, JsonArray target, Func<IReadOnlyDictionary<string, string?>, JsonObject?> map, string? mustContain = null)
    {
        var lines = Lines(text).ToList();
        var headerAt = lines.FindIndex(l => l.TrimStart().StartsWith(firstHeader + " ", StringComparison.Ordinal) && Words(l).Length >= 3
                                            && (mustContain is null || Words(l).Contains(mustContain, StringComparer.Ordinal)));
        if (headerAt < 0) return;
        var header = lines[headerAt];
        var columns = Tokens(header).ToList();
        foreach (var line in lines.Skip(headerAt + 1))
        {
            if (string.IsNullOrWhiteSpace(line) || line.TrimStart().StartsWith('-') || line.TrimStart().StartsWith('=')) continue;
            // Continuation lines (indented, e.g. further ports of a VLAN) belong to no new row.
            if (char.IsWhiteSpace(line[0]) && columns[0].Start == 0) continue;
            var values = new Dictionary<string, string?>(StringComparer.Ordinal);
            foreach (var c in columns) values[c.Text] = null;
            foreach (var t in Tokens(line))
            {
                var at = columns.FindLastIndex(c => c.Start <= t.Start + 1);
                var col = columns[Math.Max(0, at)];
                values[col.Text] = values[col.Text] is { } existing ? existing + " " + t.Text : t.Text;
            }
            if (values[columns[0].Text] is null) continue;
            if (map(values) is { } row) Add(target, row);
        }
    }

    private static IEnumerable<(int Start, string Text)> Tokens(string line)
    {
        foreach (Match m in WordToken().Matches(line)) yield return (m.Index, m.Value);
    }

    internal static IEnumerable<string> Lines(string text) => text.Replace("\r", "", StringComparison.Ordinal).Split('\n');

    private static string[] Words(string text) => text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);

    /// <summary>Splits an output into blocks; each block starts with a line that matches the pattern (separator lines are
    /// dropped).</summary>
    internal static IEnumerable<string> Blocks(string text, Regex start)
    {
        var current = new List<string>();
        foreach (var line in Lines(text))
        {
            if (start.IsMatch(line) && current.Count > 0)
            {
                yield return string.Join('\n', current);
                current.Clear();
            }
            if (!DashLine().IsMatch(line)) current.Add(line);
        }
        if (current.Count > 0) yield return string.Join('\n', current);
    }

    /// <summary>"Key : value" at the start of a line or as the second field after at least two spaces (ProCurve); first
    /// match.</summary>
    internal static string? Field(string text, string key)
    {
        var m = Regex.Match(text, @"(?:^[ \t]*|[ \t]{2})(?:" + key + @")[ \t]*:[ \t]*(.*?)(?:[ \t]{2,}\S.*)?$", RegexOptions.Multiline | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));
        return m.Success ? Text(m.Groups[1].Value) : null;
    }

    private static void AddNeighbor(JsonArray neighbors, string protocol, string? localPort, string? name, string? port, string? address, string? chassisId, string? description)
    {
        if (name is null && chassisId is null) return;
        Add(neighbors, Row(("protocol", protocol), ("localPort", localPort), ("name", name), ("port", port),
            ("address", address is not null && Ipv4().Match(address) is { Success: true } ip ? ip.Value : null), ("chassisId", chassisId), ("description", description)));
    }

    private static JsonObject? VlanRow(string? id, string? name, string? status) =>
        int.TryParse(id, NumberStyles.None, CultureInfo.InvariantCulture, out var n) && n is >= 1 and <= 4094
            ? Row(("id", n.ToString(CultureInfo.InvariantCulture)), ("name", name), ("status", status))
            : null;

    internal static JsonObject Row(params (string Key, string? Value)[] fields)
    {
        var o = new JsonObject();
        foreach (var (k, v) in fields)
        {
            if (Text(v) is not { } t) continue;
            o[k] = k == "id" && int.TryParse(t, NumberStyles.None, CultureInfo.InvariantCulture, out var n) ? n : t;
        }
        return o;
    }

    private static void Add(JsonArray target, JsonObject? row)
    {
        if (row is not null && row.Count > 0 && target.Count < MaxRows) target.Add(row);
    }

    internal static void Set(JsonObject o, string key, string? value)
    {
        if (o[key] is null && Text(value) is { } t) o[key] = t;
    }

    /// <summary>Cleaned: without control and format characters, truncated; empty becomes null.</summary>
    internal static string? Text(string? value)
    {
        if (value is null) return null;
        var clean = new string(value.Where(c => !char.IsControl(c) && CharUnicodeInfo.GetUnicodeCategory(c) != UnicodeCategory.Format).ToArray()).Trim();
        if (clean.Length == 0 || clean == "-" || clean == "--") return null;
        return clean.Length > MaxText ? clean[..MaxText] : clean;
    }

    private static string? PromptName(string? prompt) => prompt is null ? null : Text(DeviceShell.PromptName(prompt));

    /// <summary>Service tag from the inventory table: the word after the Piece Part ID (CN-XXXXXX-…), seven
    /// characters.</summary>
    private static string? DellServiceTag(string inventory) =>
        DellPpidTag().Match(inventory) is { Success: true } m ? m.Groups[1].Value : null;

    [GeneratedRegex(@"\b[A-Z]{2}-[0-9A-Z]{6}-[0-9A-Z-]+\s+([0-9A-Z]{7})\b", RegexOptions.CultureInvariant)]
    private static partial Regex DellPpidTag();

    [GeneratedRegex(@"\S+", RegexOptions.CultureInvariant)]
    private static partial Regex WordToken();

    [GeneratedRegex(@"^\s*-{4,}\s*$", RegexOptions.CultureInvariant)]
    private static partial Regex DashLine();

    [GeneratedRegex(@"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b", RegexOptions.CultureInvariant)]
    private static partial Regex Ipv4();

    [GeneratedRegex(@"Version\s+([^\s,]+)", RegexOptions.CultureInvariant)]
    private static partial Regex CiscoVersion();

    [GeneratedRegex(@"^(\S.*?) uptime is (.+)$", RegexOptions.Multiline | RegexOptions.CultureInvariant)]
    private static partial Regex UptimeLine();

    [GeneratedRegex(@"PID:\s*([^,]+?)\s*,.*?SN:\s*(\S+)", RegexOptions.CultureInvariant)]
    private static partial Regex CiscoInventory();

    [GeneratedRegex(@"Processor board ID\s+(\S+)", RegexOptions.CultureInvariant)]
    private static partial Regex ProcessorBoard();

    [GeneratedRegex(@"^(\S+)\s+(\d+\.\d+\.\d+\.\d+)\s+\S+\s+\S+", RegexOptions.Multiline | RegexOptions.CultureInvariant)]
    private static partial Regex CiscoIpBrief();

    [GeneratedRegex(@"Management Addresses:\s*\n\s*IP(?:v4)?:\s*(\S+)", RegexOptions.CultureInvariant)]
    private static partial Regex CiscoLldpIp();

    [GeneratedRegex(@"System Description:\s*\n(.+)", RegexOptions.CultureInvariant)]
    private static partial Regex CiscoLldpDescription();

    [GeneratedRegex(@"Interface:\s*([^,\n]+),\s*Port ID \(outgoing port\):\s*(\S+)", RegexOptions.CultureInvariant)]
    private static partial Regex CdpInterface();

    [GeneratedRegex(@"IP(?:v4)? [Aa]ddress:\s*(\d+\.\d+\.\d+\.\d+)", RegexOptions.CultureInvariant)]
    private static partial Regex CdpAddress();

    [GeneratedRegex(@"Platform:\s*([^,\n]+)", RegexOptions.CultureInvariant)]
    private static partial Regex CdpPlatform();

    [GeneratedRegex(@"^\s*Port\s*:\s*\S", RegexOptions.CultureInvariant)]
    private static partial Regex PortBlock();

    [GeneratedRegex(@"^\s*Local Port\s*:", RegexOptions.CultureInvariant)]
    private static partial Regex LocalPortBlock();

    [GeneratedRegex(@"Chassis\s*:\s*(.+?)\s{2,}", RegexOptions.CultureInvariant)]
    private static partial Regex ProCurveChassis();

    [GeneratedRegex(@"^\s*(\d{1,4})\s+(\S(?:.*?\S)?)\s+\|\s+(\S+)", RegexOptions.CultureInvariant)]
    private static partial Regex ProCurveVlan();

    [GeneratedRegex(@"Comware Software, Version\s+([^\s,]+(?:, Release\s+\S+)?)", RegexOptions.CultureInvariant)]
    private static partial Regex ComwareVersion();

    [GeneratedRegex(@"^LLDP neighbor-information of port \d+\[([^\]]+)\]", RegexOptions.Multiline | RegexOptions.CultureInvariant)]
    private static partial Regex ComwareLldpBlock();

    [GeneratedRegex(@"^\*?\s+(\d{1,4})\s+(Active|Inactive)\s+(\S(?:.*?\S)?)?(?:\s{2,}|\s+[AT]\s|$)", RegexOptions.CultureInvariant)]
    private static partial Regex DellVlan();

    [GeneratedRegex(@"^\s*(?:hostname|sysname)\s+(""[^""\r\n]+""|\S+)", RegexOptions.Multiline | RegexOptions.CultureInvariant)]
    private static partial Regex HostnameLine();
}
