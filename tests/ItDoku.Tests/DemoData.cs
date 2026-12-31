using System.Text.Json;
using System.Text.Json.Nodes;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Report;

namespace ItDoku.Tests;

/// <summary>
/// Raw data of an invented company, for the pictures in the README (build/readme-shots.ps1) and as a test of a complete document.
/// Nothing in it comes from a real environment: addresses from the documentation ranges (RFC 5737), locally administered MAC
/// addresses, names under example.com and example.net, telephone numbers from the range reserved for drama use.
/// </summary>
internal static class DemoData
{
    public const string Customer = "Example Manufacturing Ltd";
    private const string Domain = "corp.example.com";

    /// <summary>Fixed, so that every run yields the same documents (ages and remaining times are relative to it).</summary>
    public static readonly DateTimeOffset At = new(2026, 11, 17, 9, 30, 0, TimeSpan.FromHours(1));

    /// <summary>Four numbers like an address; the test of the addresses leaves it out.</summary>
    public const string BmcFirmware = "7.20.30.50";

    private static readonly Guid RunId = new("5d0c2f1e-7a34-4b1c-9f58-0e6a2b7c4d10");

    private const string CoreMac = "02:00:5E:01:00:01";
    private const string FirewallMac = "02:00:5E:01:00:10";
    private const string UpsMac = "02:00:5E:02:00:01";
    private const string NasMac = "02:00:5E:02:00:02";
    private const string BackupMac = "02:00:5E:03:00:01";
    private const string BackupSerial = "DEMO-SRV-0003";

    private static string AccessMac(int n) => $"02:00:5E:01:01:{n:X2}";
    private static string EsxMac(int host, int nic) => $"02:00:5E:04:{host:X2}:{nic:X2}";
    private static string VmMac(int n) => $"02:00:5E:05:00:{n:X2}";

    private static string Iso(int days, int hours = 0) => At.AddDays(days).AddHours(hours).ToString("O");

    private static decimal Gb(decimal n) => n * 1024 * 1024 * 1024;
    private static decimal Tb(decimal n) => Gb(n * 1024);

    private static CollectorOutput Output(string collector, string target, string? host, CollectorCategory category, object data, int ms) => new()
    {
        Collector = collector, Target = target, HostName = host, Category = category, CollectedAt = At, DurationMs = ms,
        Data = (JsonObject)JsonSerializer.SerializeToNode(data)!,
    };

    // ---------- Network ----------

    /// <summary>Like the SNMP reader: the neighbors are also at their port, and the VLANs count the ports of this switch.</summary>
    private static CollectorOutput Switch(CollectorOutput output)
    {
        var snmp = output.Data["snmp"]!;
        var ports = snmp["ports"]!.AsArray();
        foreach (var neighbor in snmp["neighbors"]!.AsArray())
        {
            // Single: a neighbor at a port that does not exist would be a mistake in the demo data.
            var port = ports.Single(p => (int)p!["ifIndex"]! == (int)neighbor!["ifIndex"]!)!;
            if (port["neighbors"] is not JsonArray list) port["neighbors"] = list = [];
            list.Add($"{neighbor!["name"]} ({neighbor["port"]})");
        }
        foreach (var vlan in snmp["vlans"]!.AsArray())
        {
            int Count(string list) => ports.Count(p => p![list]!.AsArray().Any(v => (int)v! == (int)vlan!["id"]!));
            vlan!["untaggedPorts"] = Count("untaggedVlans");
            vlan["taggedPorts"] = Count("taggedVlans");
        }
        return output;
    }

    private static object Port(int ifIndex, string name, string? alias = null, int speed = 1000, string oper = "up", string? stp = "forwarding", int[]? untagged = null,
        int[]? tagged = null, string? poe = null, int type = 6, string? mac = null, int? macCount = null) => new
    {
        ifIndex, name, alias, type, admin = "up", oper, speedMbps = speed, stp, untaggedVlans = untagged ?? [], taggedVlans = tagged ?? [], poe,
        poeClass = poe == "deliveringPower" ? 4 : (int?)null, mac, macCount,
    };

    private static object Lldp(int ifIndex, string localPort, string chassisId, string name, string port, string? description = null) =>
        new { protocol = "LLDP", ifIndex, localPort, chassisId, name, port, description };

    private static object Fdb(string mac, int ifIndex) => new { mac, fdbId = 1, ifIndex };

    private static object SnmpSystem(string name, string vendor, string description, string location, string? bridgeMac, int days) => new
    {
        name, vendor, description, location, contact = "it@example.com", bridgeMac, uptimeSeconds = days * 86400L,
    };

    private static readonly object[] Vlans =
    [
        new { id = 10, name = "MGMT" }, new { id = 20, name = "SERVER" }, new { id = 30, name = "CLIENTS" }, new { id = 40, name = "VOICE" }, new { id = 50, name = "GUEST" },
        new { id = 60, name = "STORAGE" }, new { id = 99, name = "TRANSIT" },
    ];

    /// <summary>Stack of two switches: STP root and router between the VLANs.</summary>
    private static CollectorOutput Core()
    {
        int[] trunk = [10, 30, 40, 50];
        int[] hosts = [10, 20, 60];
        return Switch(Output("snmp", "192.0.2.1", "sw-core-01", CollectorCategory.Network, new
        {
            snmp = new
            {
                version = "v3",
                system = SnmpSystem("sw-core-01", "Cisco", "Cisco IOS Software [Cupertino], Catalyst L3 Switch Software, Version 17.9.5", "Main building, server room, rack 1", CoreMac, 212),
                ipForwarding = 1,
                entities = new object[]
                {
                    new { @class = "chassis", name = "Switch 1", model = "C9300X-24Y", serial = "DEMO-NET-0001", software = "17.9.5" },
                    new { @class = "chassis", name = "Switch 2", model = "C9300X-24Y", serial = "DEMO-NET-0002", software = "17.9.5" },
                    new { @class = "powerSupply", name = "Switch 1 power supply A", model = "PWR-C1-715WAC-P", serial = "DEMO-PSU-0001" },
                    new { @class = "powerSupply", name = "Switch 2 power supply A", model = "PWR-C1-715WAC-P", serial = "DEMO-PSU-0002" },
                },
                ports = new[]
                {
                    Port(101, "Twe1/0/1", "sw-acc-01 uplink A", 10000, tagged: trunk),
                    Port(201, "Twe2/0/1", "sw-acc-01 uplink B", 10000, tagged: trunk),
                    Port(102, "Twe1/0/2", "sw-acc-02 uplink", 10000, tagged: trunk),
                    Port(202, "Twe2/0/2", "sw-acc-03 uplink", 10000, tagged: trunk),
                    Port(111, "Twe1/0/11", "esx-01 vmnic0", 25000, tagged: hosts, macCount: 4), Port(211, "Twe2/0/11", "esx-01 vmnic1", 25000, tagged: hosts, macCount: 1),
                    Port(112, "Twe1/0/12", "esx-02 vmnic0", 25000, tagged: hosts, macCount: 5), Port(212, "Twe2/0/12", "esx-02 vmnic1", 25000, tagged: hosts, macCount: 1),
                    Port(113, "Twe1/0/13", "nas-01 LAN 5", 10000, untagged: [60], macCount: 1), Port(213, "Twe2/0/13", "srv-bak-01", 10000, untagged: [20], macCount: 1),
                    Port(124, "Twe1/0/24", "fw-01 port1", 10000, untagged: [99], tagged: [50]), Port(224, "Twe2/0/24", oper: "down"),
                    Port(1010, "Vlan10", "Management", type: 53, stp: null), Port(1020, "Vlan20", "Servers", type: 53, stp: null),
                    Port(1030, "Vlan30", "Clients", type: 53, stp: null), Port(1040, "Vlan40", "Voice", type: 53, stp: null),
                    Port(1060, "Vlan60", "Storage", type: 53, stp: null), Port(1099, "Vlan99", "Transit to firewall", type: 53, stp: null),
                },
                vlans = Vlans,
                neighbors = new[]
                {
                    Lldp(101, "Twe1/0/1", AccessMac(1), "sw-acc-01", "Te1/1/1"), Lldp(201, "Twe2/0/1", AccessMac(1), "sw-acc-01", "Te1/1/2"),
                    Lldp(102, "Twe1/0/2", AccessMac(2), "sw-acc-02", "Te1/1/1"), Lldp(202, "Twe2/0/2", AccessMac(3), "sw-acc-03", "Te1/1/1"),
                    Lldp(124, "Twe1/0/24", FirewallMac, "fw-01", "port1"),
                },
                addresses = new object[]
                {
                    new { address = "192.0.2.1", mask = "255.255.255.192", ifIndex = 1010 }, new { address = "192.0.2.65", mask = "255.255.255.192", ifIndex = 1020 },
                    new { address = "198.51.100.1", mask = "255.255.255.128", ifIndex = 1030 }, new { address = "198.51.100.129", mask = "255.255.255.192", ifIndex = 1040 },
                    new { address = "192.0.2.129", mask = "255.255.255.192", ifIndex = 1060 }, new { address = "192.0.2.193", mask = "255.255.255.248", ifIndex = 1099 },
                },
                routes = new object[] { new { destination = "0.0.0.0", mask = "0.0.0.0", nextHop = "192.0.2.194", ifIndex = 1099, protocol = "static" } },
                macTable = new[]
                {
                    Fdb(EsxMac(1, 0), 111), Fdb(EsxMac(1, 1), 211), Fdb(VmMac(1), 111), Fdb(VmMac(3), 111), Fdb(VmMac(5), 111),
                    Fdb(EsxMac(2, 0), 112), Fdb(EsxMac(2, 1), 212), Fdb(VmMac(2), 112), Fdb(VmMac(4), 112), Fdb(VmMac(6), 112), Fdb(VmMac(7), 112),
                    Fdb(NasMac, 113), Fdb(BackupMac, 213),
                },
                stp = new { rootBridge = CoreMac, isRoot = true },
            },
        }, 18400));
    }

    /// <summary>Access switch with uplinks, further neighbors and a number of end devices, one per port.</summary>
    private static CollectorOutput Access(int n, string location, int days, int clients, object[] uplinks, object[] neighbors, string version = "v3", string? upsPort = null)
    {
        var devices = Enumerable.Range(1, clients).ToList();
        var ports = uplinks.Concat(devices.Select(i => Port(i, $"Gi1/0/{i}", $"Outlet {n}.{i:00}", untagged: [30], tagged: [40], poe: i % 3 == 0 ? "deliveringPower" : "searching", macCount: 1)))
            .Append(Port(48, "Gi1/0/48", upsPort, untagged: [10], oper: upsPort is null ? "down" : "up")).ToArray();
        var macs = devices.Select(i => Fdb($"02:00:5E:{0x10 + n:X2}:00:{i:X2}", i));
        if (upsPort is not null) macs = macs.Append(Fdb(UpsMac, 48));
        return Switch(Output("snmp", $"192.0.2.{10 + n}", $"sw-acc-0{n}", CollectorCategory.Network, new
        {
            snmp = new
            {
                version,
                system = SnmpSystem($"sw-acc-0{n}", "Cisco", "Cisco IOS Software [Cupertino], Catalyst L3 Switch Software, Version 17.9.5", location, AccessMac(n), days),
                ipForwarding = 2,
                entities = new object[] { new { @class = "chassis", name = "Switch 1", model = n == 4 ? "C9200L-24P-4X" : "C9200L-48P-4X", serial = $"DEMO-NET-001{n}", software = "17.9.5" } },
                poeBudget = new object[] { new { powerW = n == 4 ? 370 : 740, consumptionW = 60 + 7 * clients } },
                ports,
                vlans = Vlans.Take(5), // up to GUEST
                neighbors,
                addresses = new object[] { new { address = $"192.0.2.{10 + n}", mask = "255.255.255.192", ifIndex = 1010 } },
                macTable = macs.ToArray(),
                stp = new { rootBridge = CoreMac, isRoot = false },
            },
        }, 9200 + 700 * n));
    }

    private static object Uplink(int ifIndex, string name, string alias, string stp = "forwarding") =>
        Port(ifIndex, name, alias, 10000, stp: stp, tagged: [10, 30, 40, 50]);

    private static object AccessPointPort(int number, string name) =>
        Port(40 + number, $"Gi1/0/{40 + number}", name, untagged: [10], tagged: [30, 50], poe: "deliveringPower", macCount: 1);

    private static object AccessPoint(int number, string name) =>
        Lldp(40 + number, $"Gi1/0/{40 + number}", $"02:00:5E:20:00:{number:X2}", name, "eth0", "UniFi U6 Pro");

    private static CollectorOutput[] AccessSwitches() =>
    [
        Access(1, "Office, 1st floor", 212, 26,
            [Uplink(101, "Te1/1/1", "sw-core-01 A"), Uplink(102, "Te1/1/2", "sw-core-01 B"), AccessPointPort(1, "ap-office-1")],
            [
                Lldp(101, "Te1/1/1", CoreMac, "sw-core-01", "Twe1/0/1"), Lldp(102, "Te1/1/2", CoreMac, "sw-core-01", "Twe2/0/1"), AccessPoint(1, "ap-office-1"),
                .. Enumerable.Range(1, 9).Select(i => Lldp(i, $"Gi1/0/{i}", $"02:00:5E:21:00:{i:X2}", $"phone-{100 + i}", "Port 1", "IP phone")),
            ]),
        Access(2, "Office, 2nd floor", 212, 31,
            [Uplink(101, "Te1/1/1", "sw-core-01"), Uplink(103, "Te1/1/3", "sw-acc-03 ring", "blocking"), AccessPointPort(2, "ap-office-2"), AccessPointPort(3, "ap-meeting")],
            [
                Lldp(101, "Te1/1/1", CoreMac, "sw-core-01", "Twe1/0/2"), Lldp(103, "Te1/1/3", AccessMac(3), "sw-acc-03", "Te1/1/3"),
                AccessPoint(2, "ap-office-2"), AccessPoint(3, "ap-meeting"),
            ]),
        Access(3, "Production hall, cabinet A", 96, 18,
            [Uplink(101, "Te1/1/1", "sw-core-01"), Uplink(103, "Te1/1/3", "sw-acc-02 ring"), Uplink(104, "Te1/1/4", "sw-acc-04 uplink"), AccessPointPort(4, "ap-production")],
            [
                Lldp(101, "Te1/1/1", CoreMac, "sw-core-01", "Twe2/0/2"), Lldp(103, "Te1/1/3", AccessMac(2), "sw-acc-02", "Te1/1/3"),
                Lldp(104, "Te1/1/4", AccessMac(4), "sw-acc-04", "Te1/1/1"), AccessPoint(4, "ap-production"),
            ], upsPort: "ups-01"),
        Access(4, "Warehouse", 41, 7,
            [Uplink(101, "Te1/1/1", "sw-acc-03"), AccessPointPort(5, "ap-warehouse"), Port(20, "Gi1/0/20", "sw-crane-01", untagged: [10], macCount: 1)],
            [
                Lldp(101, "Te1/1/1", AccessMac(3), "sw-acc-03", "Te1/1/4"), AccessPoint(5, "ap-warehouse"),
                Lldp(20, "Gi1/0/20", "02:00:5E:22:00:01", "sw-crane-01", "Port 8", "Industrial switch, 8 ports"),
            ], version: "v2c"),
    ];

    private static CollectorOutput FirewallSnmp() => Output("snmp", "192.0.2.194", "fw-01", CollectorCategory.Network, new
    {
        snmp = new
        {
            version = "v3",
            system = SnmpSystem("fw-01", "Fortinet", "FortiGate-100F", "Main building, server room, rack 1", null, 63),
            ipForwarding = 1,
            entities = new object[] { new { @class = "chassis", name = "fw-01", model = "FortiGate-100F", serial = "DEMO-FW-0001", software = "7.4.8" } },
            ports = new[]
            {
                Port(1, "port1", "Transit to core", 10000, stp: null, mac: FirewallMac), Port(2, "wan1", "Internet", 1000, stp: null),
                Port(50, "vlan50", "Guest WLAN", stp: null, type: 135),
            },
            neighbors = new[] { Lldp(1, "port1", CoreMac, "sw-core-01", "Twe1/0/24") },
            addresses = new object[]
            {
                new { address = "192.0.2.194", mask = "255.255.255.248", ifIndex = 1 }, new { address = "203.0.113.2", mask = "255.255.255.248", ifIndex = 2 },
                new { address = "198.51.100.193", mask = "255.255.255.192", ifIndex = 50 },
            },
            routes = new object[] { new { destination = "0.0.0.0", mask = "0.0.0.0", nextHop = "203.0.113.1", ifIndex = 2, protocol = "static" } },
        },
    }, 6100);

    private static object Rule(int position, string name, string action, string from, string to, string source, string destination, string[] service, long hits, bool enabled = true,
        bool log = true, string? comment = null) => new
    {
        position, id = position.ToString(), name, enabled, action, from = new[] { from }, to = new[] { to }, source = new[] { source }, destination = new[] { destination }, service, log, hits, comment,
    };

    private static CollectorOutput Firewall() => Output("firewall", "192.0.2.194", "fw-01", CollectorCategory.Network, new
    {
        firewall = new
        {
            vendor = "Fortinet", family = "FortiGate", platform = "fortigate", port = 443,
            system = new { hostname = "fw-01", model = "FortiGate-100F", serial = "DEMO-FW-0001", version = "7.4.8", ha = "no cluster" },
            settings = new { dns = new[] { "192.0.2.70", "192.0.2.71" }, ntp = new[] { "192.0.2.70" }, syslog = Array.Empty<string>(), snmpV2c = false, remoteAccess = "SSL VPN on wan1, port 10443" },
            findings = new[] { "1 rule is disabled: Old ERP access.", "1 allow rule logs no traffic: Guest to internet.", "No external log server (syslog, FortiAnalyzer, Panorama or Sophos Central) configured." },
            interfaces = new object[]
            {
                new { name = "port1", type = "physical", address = "192.0.2.194/29", role = "lan", status = "up", access = new[] { "ping", "https", "ssh", "snmp" }, description = "Transit to core" },
                new { name = "wan1", type = "physical", address = "203.0.113.2/29", role = "wan", status = "up", access = new[] { "ping" }, description = "Internet" },
                new { name = "vlan50", type = "vlan", address = "198.51.100.193/26", vlan = 50, parent = "port1", role = "lan", status = "up", access = new[] { "ping" }, description = "Guest WLAN" },
            },
            hitCounts = true,
            rules = new[]
            {
                Rule(1, "Clients to internet", "allow", "port1", "wan1", "net-clients", "any", ["HTTP", "HTTPS", "DNS"], 48213377),
                Rule(2, "Server updates", "allow", "port1", "wan1", "net-servers", "any", ["HTTPS"], 1920344),
                Rule(3, "Mail relay", "allow", "port1", "wan1", "srv-app-01", "any", ["SMTPS"], 80122),
                Rule(4, "VPN to files", "allow", "ssl.root", "port1", "vpn-users", "srv-file-01", ["SMB"], 611904),
                Rule(5, "Guest to internet", "allow", "vlan50", "wan1", "net-guest", "any", ["HTTP", "HTTPS", "DNS"], 7300125, log: false),
                Rule(6, "Old ERP access", "allow", "wan1", "port1", "supplier-erp", "srv-app-01", ["TCP-8443"], 0, enabled: false, comment: "Remove after migration"),
                Rule(7, "Deny all", "deny", "any", "any", "any", "any", ["any"], 9120455),
            },
            vpn = new object[] { new { name = "branch-north", type = "IPsec", remote = "203.0.113.130", @interface = "wan1", ike = "IKEv2", auth = "PSK", proposal = "aes256-sha256", networks = new[] { "192.0.2.64/26" }, status = "connected" } },
            routes = new object[] { new { destination = "0.0.0.0/0", gateway = "203.0.113.1", @interface = "wan1", distance = 10, enabled = true } },
            admins = new object[] { new { name = "it-admin", profile = "super_admin", twoFactor = true, restricted = true }, new { name = "itdoku", profile = "read-only", twoFactor = false, restricted = true } },
        },
    }, 7400);

    private static object Ssid(string name, string security, string network, int vlan, bool guest = false, string? radius = null) => new
    {
        name, enabled = true, security, network, vlan, bands = new[] { "2.4 GHz", "5 GHz" }, hidden = false, guest, isolation = guest, radiusProfile = radius,
    };

    private static CollectorOutput Wlan()
    {
        string[] names = ["ap-office-1", "ap-office-2", "ap-meeting", "ap-production", "ap-warehouse"];
        return Output("wlan", "192.0.2.20", "wlan-01", CollectorCategory.Network, new
        {
            wlan = new
            {
                vendor = "Ubiquiti", family = "UniFi", platform = "unifi", port = 443,
                system = new { hostname = "wlan-01", version = "10.0.162", controller = "UniFi Network" },
                findings = new[] { "The controller reports a firmware update for 1 device: ap-warehouse." },
                sites = new object[] { new { name = "Headquarters", reference = "default" } },
                ssids = new[]
                {
                    Ssid("Example-Staff", "WPA3 Enterprise", "Clients", 30, radius: "NPS"), Ssid("Example-Scanner", "WPA2 Personal", "Clients", 30),
                    Ssid("Example-Guest", "WPA2/WPA3 Personal", "Guest", 50, guest: true),
                },
                networks = new object[] { new { name = "Clients", vlan = 30, enabled = true }, new { name = "Guest", vlan = 50, enabled = true } },
                radius = new object[] { new { name = "NPS", servers = new[] { "192.0.2.70:1812" }, accounting = Array.Empty<string>() } },
                devices = names.Select((name, i) => new
                {
                    name, type = "Access point", model = "U6 Pro", ip = $"192.0.2.{31 + i}", mac = $"02:00:5E:20:00:{i + 1:X2}", firmware = i == 4 ? "6.6.55" : "6.7.10", updateAvailable = i == 4, state = "online",
                }),
            },
        }, 3900);
    }

    // ---------- Power and storage ----------

    private static CollectorOutput Ups() => Output("snmp", "192.0.2.40", "ups-01", CollectorCategory.Power, new
    {
        snmp = new
        {
            version = "v3", @class = "ups",
            system = SnmpSystem("ups-01", "APC", "APC Smart-UPS", "Main building, server room, rack 1", null, 380),
            ports = new[] { Port(1, "eth0", stp: null, mac: UpsMac) },
            addresses = new object[] { new { address = "192.0.2.40", mask = "255.255.255.192", ifIndex = 1 } },
            ups = new
            {
                manufacturer = "APC", model = "Smart-UPS SRT 5000", serial = "DEMO-UPS-0001", firmware = "UPS 16.5", ratedVa = 5000, ratedWatts = 4500, outputSource = "normal", outputVoltage = 230,
                loadPercent = 46, outputPowerWatts = 2070, runtimeMinutes = 17, capacityPercent = 100, batteryStatus = "normal", replaceBattery = false, batteryTemperatureC = 27,
                batteryReplacedOn = At.AddDays(-1900).ToString("yyyy-MM-dd"), batteryAge = new { days = 1900, basis = "battery replacement", date = At.AddDays(-1900).ToString("yyyy-MM-dd") },
                sources = new[] { "PowerNet-MIB", "UPS-MIB" }, input = new object[] { new { line = "1", voltage = 231, frequencyHz = 50 } },
            },
        },
    }, 2100);

    private static CollectorOutput Nas() => Output("snmp", "192.0.2.140", "nas-01", CollectorCategory.Storage, new
    {
        snmp = new
        {
            version = "v3", @class = "storage",
            system = SnmpSystem("nas-01", "Synology", "Linux nas-01", "Main building, server room, rack 2", null, 128),
            entities = new object[] { new { @class = "chassis", name = "nas-01", model = "RS3621xs+", serial = "DEMO-NAS-0001", software = "DSM 7.2.2" } },
            ports = new[] { Port(5, "eth4", "LAN 5", 10000, stp: null, mac: NasMac) },
            addresses = new object[] { new { address = "192.0.2.140", mask = "255.255.255.192", ifIndex = 5 } },
            storage = new object[]
            {
                new { description = "/volume1", kind = "Fixed disk", sizeBytes = Tb(42), usedBytes = Tb(27) }, new { description = "/volume2", kind = "Fixed disk", sizeBytes = Tb(14), usedBytes = Tb(6) },
            },
        },
    }, 2600);

    // ---------- Servers ----------

    private static object Volume(string id, string name, decimal size, decimal free) => new { DeviceID = id, VolumeName = name, FileSystem = "NTFS", Size = Gb(size), FreeSpace = Gb(free) };

    private static object Service(string name, string display, string account = "LocalSystem", string state = "Running") =>
        new { Name = name, DisplayName = display, StartMode = "Auto", State = state, StartName = account };

    private sealed record Server(string Name, int Address, string Mac, string Os, string Build)
    {
        public int Role { get; init; } = 3;
        public int Cpu { get; init; } = 4;
        public int Ram { get; init; } = 16;
        public string? Serial { get; init; }
        public int UpdateDays { get; init; } = 12;
        public bool Smb1 { get; init; }
        public object[] Volumes { get; init; } = [];
        public string[] Features { get; init; } = [];
        public object? Roles { get; init; }
        public object[] Services { get; init; } = [];
        public object[] Shares { get; init; } = [];
        public object[] Certificates { get; init; } = [];
        public (string Name, string Version, string Publisher)[] Software { get; init; } = [];
        public string Ip => $"192.0.2.{Address}";
    }

    private const string Os2025 = "Microsoft Windows Server 2025 Standard";
    private const string Os2022 = "Microsoft Windows Server 2022 Standard";
    private const string Os2019 = "Microsoft Windows Server 2019 Standard";

    private static object Certificate(string subject, int days) => new
    {
        store = "Personal", subject = $"CN={subject}", issuer = "CN=Example Issuing CA", dnsNames = new[] { subject }, notAfter = Iso(days), thumbprint = $"DEMO-{subject}",
    };

    private static readonly object[] DnsZones =
        [new { Name = Domain, ZoneType = 1, DsIntegrated = true, Reverse = false, AllowUpdate = 2 }, new { Name = "2.0.192.in-addr.arpa", ZoneType = 1, DsIntegrated = true, Reverse = true, AllowUpdate = 2 }];

    private static readonly Server[] Servers =
    [
        new("SRV-DC-01", 70, VmMac(1), Os2025, "26100")
        {
            Role = 5, Cpu = 2, Ram = 8, Volumes = [Volume("C:", "System", 80, 46)], Features = ["Active Directory Domain Services", "DNS Server", "DHCP Server", "Network Policy and Access Services"],
            Roles = new { dnsZones = DnsZones, dnsForwarders = new[] { "203.0.113.1" } }, Services = [Service("NTDS", "Active Directory Domain Services"), Service("DNS", "DNS Server")],
            Certificates = [Certificate($"srv-dc-01.{Domain}", 288)],
        },
        new("SRV-DC-02", 71, VmMac(2), Os2025, "26100")
        {
            Role = 4, Cpu = 2, Ram = 8, Volumes = [Volume("C:", "System", 80, 48)], Features = ["Active Directory Domain Services", "DNS Server"],
            Roles = new { dnsZones = DnsZones, dnsForwarders = new[] { "203.0.113.1" } }, Services = [Service("NTDS", "Active Directory Domain Services"), Service("DNS", "DNS Server")],
            Certificates = [Certificate($"srv-dc-02.{Domain}", 288)],
        },
        new("SRV-FILE-01", 72, VmMac(3), Os2022, "20348")
        {
            Volumes = [Volume("C:", "System", 100, 41), Volume("D:", "Data", 4096, 1190)], Features = ["File and Storage Services", "Data Deduplication"],
            Services = [Service("LanmanServer", "Server")],
            Shares =
            [
                new { Name = "Departments", Path = @"D:\Departments", Description = "Shared folders of the departments" }, new { Name = "Drawings", Path = @"D:\Drawings", Description = "CAD drawings" },
                new { Name = "Home$", Path = @"D:\Home", Description = "" },
            ],
        },
        new("SRV-SQL-01", 73, VmMac(4), Os2022, "20348")
        {
            Cpu = 8, Ram = 64, Volumes = [Volume("C:", "System", 100, 38), Volume("E:", "SQL data", 500, 31), Volume("L:", "SQL logs", 200, 122)], Features = ["File and Storage Services"],
            Roles = new { sqlInstances = new object[] { new { name = "ERP", edition = "Standard Edition (64-bit)", version = "16.0.4185.3", patchLevel = "CU17" } } },
            Services = [Service("MSSQL$ERP", "SQL Server (ERP)", @"CORP\svc-sql"), Service("SQLAgent$ERP", "SQL Server Agent (ERP)", @"CORP\svc-sql")],
            Software = [("Microsoft SQL Server 2022 (64-bit)", "16.0.1000.6", "Microsoft Corporation")],
        },
        new("SRV-APP-01", 74, VmMac(5), Os2019, "17763")
        {
            Cpu = 6, Ram = 32, UpdateDays = 97, Smb1 = true, Volumes = [Volume("C:", "System", 120, 29), Volume("D:", "Applications", 300, 164)], Features = ["Web Server (IIS)", "SMB 1.0/CIFS File Sharing Support"],
            Services = [Service("W3SVC", "World Wide Web Publishing Service"), Service("ErpService", "ERP application server", @"CORP\svc-erp"), Service("ErpImport", "ERP import", @"CORP\svc-erp", "Stopped")],
            Certificates = [Certificate($"erp.{Domain}", 18)],
        },
        new("SRV-BAK-01", 80, BackupMac, Os2022, "20348")
        {
            Role = 2, Cpu = 32, Ram = 64, Serial = BackupSerial, Volumes = [Volume("C:", "System", 446, 371), Volume("R:", "Backup", 40960, 2660)], Features = ["File and Storage Services"],
            Services = [Service("VeeamBackupSvc", "Veeam Backup Service")], Software = [("Veeam Backup & Replication", "12.3.2.3617", "Veeam Software Group GmbH")],
        },
    ];

    private static CollectorOutput Windows(Server s)
    {
        var physical = s.Serial is not null;
        return Output("windows", s.Ip, $"{s.Name.ToLowerInvariant()}.{Domain}", CollectorCategory.Windows, new
        {
            os = new
            {
                Caption = s.Os, Version = $"10.0.{s.Build}", BuildNumber = s.Build, OSArchitecture = "64-bit", ProductType = s.Role >= 4 ? 2 : 3, LastBootUpTime = Iso(-s.UpdateDays, 3), InstallDate = Iso(-700),
            },
            computerSystem = new
            {
                DNSHostName = s.Name, Domain = s.Role == 2 ? "BACKUP" : Domain, DomainRole = s.Role, Manufacturer = physical ? "Dell Inc." : "VMware, Inc.", Model = physical ? "PowerEdge R760xs" : "VMware20,1",
                NumberOfLogicalProcessors = s.Cpu, TotalPhysicalMemory = Gb(s.Ram),
            },
            bios = new { SerialNumber = s.Serial ?? $"VMware-{s.Name}", Manufacturer = physical ? "Dell Inc." : "VMware, Inc.", SMBIOSBIOSVersion = physical ? "2.7.5" : "VMW201.00V" },
            processors = new object[] { new { Name = physical ? "Intel(R) Xeon(R) Silver 4514Y" : "Intel(R) Xeon(R) Gold 6526Y", NumberOfCores = physical ? 16 : s.Cpu } },
            volumes = s.Volumes,
            networkAdapters = new object[]
            {
                new
                {
                    Description = physical ? "Broadcom Adv. Dual 25Gb Ethernet" : "vmxnet3 Ethernet Adapter", MACAddress = s.Mac, IPAddress = new[] { s.Ip }, IPSubnet = new[] { "255.255.255.192" },
                    DefaultIPGateway = new[] { "192.0.2.65" }, DNSServerSearchOrder = new[] { "192.0.2.70", "192.0.2.71" }, DHCPEnabled = false,
                },
            },
            antivirus = new { defender = new { AntivirusEnabled = true, RealTimeProtectionEnabled = true, IsTamperProtected = true, AntivirusSignatureLastUpdated = Iso(0, -6) } },
            firewallProfiles = new[] { "Domain", "Private", "Public" }.Select(p => new { Name = p, Enabled = 1, DefaultInboundAction = 4, DefaultOutboundAction = 2 }),
            localAdministrators = s.Role == 2 ? new[] { @"SRV-BAK-01\backup-admin" } : [@"CORP\Domain Admins", @"CORP\Server Admins"],
            smbServer = new { EnableSMB1Protocol = s.Smb1, RequireSecuritySignature = !s.Smb1 },
            security = new { rdp = new { denyConnections = 0, networkLevelAuthentication = 1, port = 3389 }, schannel = new { } },
            pendingReboot = new { pending = s.Smb1 },
            serverFeatures = s.Features.Select(f => new { Name = f, ParentID = 0 }),
            roles = s.Roles,
            services = s.Services.Concat([Service("WinDefend", "Microsoft Defender Antivirus Service"), Service("EventLog", "Windows Event Log", @"NT AUTHORITY\LocalService")]),
            shares = s.Shares,
            hotfixes = new object[]
            {
                new { HotFixID = "KB0000003", Description = "Security Update", InstalledOn = Iso(-s.UpdateDays) }, new { HotFixID = "KB0000002", Description = "Update", InstalledOn = Iso(-s.UpdateDays - 28) },
            },
            scheduledTasks = Array.Empty<object>(),
            certificates = s.Certificates,
            events = new { total = 0, groupCount = 0, groups = Array.Empty<object>() },
            software = s.Software.Append(("Microsoft Edge", "142.0.3595.65", "Microsoft Corporation")).Append(("VMware Tools", "12.5.3", "Broadcom Inc.")).Where(x => !physical || x.Item1 != "VMware Tools")
                .Select(x => new { name = x.Item1, version = x.Item2, publisher = x.Item3 }),
        }, 21000 + 900 * s.Cpu);
    }

    private static CollectorOutput Redfish(string host, int address, string model, string serial, string cpu, int gib, bool failing)
    {
        object Drive(int slot) => new
        {
            name = $"Disk {slot}", model = "Enterprise SAS HDD", serialNumber = $"DEMO-HDD-{slot:0000}", capacityBytes = Tb(7.3m), mediaType = "HDD", protocol = "SAS", health = "OK", failurePredicted = failing && slot == 4,
        };
        return Output("redfish", $"192.0.2.{address}", $"{host}-bmc", CollectorCategory.Hardware, new
        {
            redfish = new
            {
                service = new { redfishVersion = "1.20.1" },
                systems = new object[]
                {
                    new
                    {
                        id = "System.Embedded.1", manufacturer = "Dell Inc.", model, serialNumber = serial, hostName = host, biosVersion = "2.7.5", powerState = "On", healthRollup = failing ? "Warning" : "OK",
                        processorCount = 2, processorModel = cpu, memoryGiB = gib,
                        processors = new[] { 1, 2 }.Select(i => new { socket = $"CPU {i}", model = cpu, cores = 16, threads = 32, maxSpeedMHz = 3900, health = "OK" }),
                        memory = Enumerable.Range(1, 4).Select(i => new { slot = $"A{i}", capacityMiB = gib * 1024 / 4, type = "DDR5", moduleType = "RDIMM", speedMHz = 5200, health = "OK" }),
                        storage = new object[]
                        {
                            new
                            {
                                name = "PERC H755", controllers = new object[] { new { name = "PERC H755 Front", firmwareVersion = "52.26.0", cacheMiB = 8192, health = "OK" } },
                                drives = failing ? Enumerable.Range(1, 8).Select(Drive).ToArray() : [], volumes = failing ? new object[] { new { name = "Backup", raidType = "RAID6", capacityBytes = Tb(40), encrypted = false, health = "OK" } } : [],
                            },
                        },
                        ethernet = Array.Empty<object>(),
                    },
                },
                chassis = new object[]
                {
                    new
                    {
                        id = "System.Embedded.1", powerConsumedWatts = 284,
                        powerSupplies = new[] { 1, 2 }.Select(i => new { name = $"PSU {i}", model = "1100 W, hot plug", capacityWatts = 1100, health = "OK" }),
                        fans = new[] { 1, 2, 3, 4 }.Select(i => new { name = $"Fan {i}", reading = 5880 + 120 * i, unit = "RPM", health = "OK" }),
                        temperatures = new object[] { new { name = "Inlet", celsius = 23, upperCritical = 47, health = "OK" } },
                    },
                },
                managers = new object[]
                {
                    new
                    {
                        model = "iDRAC9", firmwareVersion = BmcFirmware, health = "OK",
                        ethernet = new object[] { new { name = "iDRAC", ipv4 = new object[] { new { address = $"192.0.2.{address}", subnetMask = "255.255.255.192", gateway = "192.0.2.1", origin = "Static" } } } },
                    },
                },
                firmware = new object[] { new { name = "BIOS", version = "2.7.5", health = "OK" }, new { name = "PERC H755 Front", version = "52.26.0", health = "OK" } },
                events = new { critical = 0, warning = 0, logs = new[] { "Sel" }, entries = Array.Empty<object>() },
            },
        }, 14800);
    }

    private static object Vm(string name, int host, string os, int cpu, int ramGb, decimal usedGb, int address, int mac, object[]? snapshots = null, string? note = null) => new
    {
        name, powerState = "poweredOn", host = $"esx-0{host}.{Domain}", guestOs = os, vcpu = cpu, memoryMb = ramGb * 1024, committedBytes = Gb(usedGb), ip = $"192.0.2.{address}", ips = new[] { $"192.0.2.{address}" },
        guestHostName = $"{name}.{Domain}", toolsStatus = "toolsOk", nics = new object[] { new { mac = VmMac(mac) } }, snapshots = snapshots ?? [], annotation = note,
    };

    private static CollectorOutput Vcenter() => Output("vcenter", "192.0.2.50", $"vcenter-01.{Domain}", CollectorCategory.Virtualization, new
    {
        vsphere = new
        {
            about = new { fullName = "VMware vCenter Server 8.0.3", version = "8.0.3", build = "24853646" },
            datacenters = new object[] { new { name = "Headquarters" } },
            clusters = new object[] { new { name = "Cluster-01", numHosts = 2, ha = true, drs = true, drsBehavior = "fullyAutomated", overallStatus = "green" } },
            hosts = new[] { 1, 2 }.Select(i => new
            {
                name = $"esx-0{i}.{Domain}", cluster = "Cluster-01", vendor = "Dell Inc.", model = "PowerEdge R660", serialNumber = $"DEMO-SRV-000{i}", cpuModel = "Intel(R) Xeon(R) Gold 6526Y", cpuSockets = 2, cpuCores = 32,
                memoryBytes = Gb(512), version = "8.0.3", build = "24859861", product = "VMware ESXi 8.0.3", connectionState = "connected", maintenance = false,
                pnics = new object[] { new { device = "vmnic0", mac = EsxMac(i, 0) }, new { device = "vmnic1", mac = EsxMac(i, 1) } },
                vswitches = new object[] { new { name = "vSwitch0", uplinks = new[] { "vmnic0", "vmnic1" }, portgroups = new[] { "Management", "Servers", "Storage" }, mtu = 9000 } },
                vmkernel = new object[]
                {
                    new { device = "vmk0", portgroup = "Management", ip = $"192.0.2.{50 + i}", mask = "255.255.255.192", mtu = 1500 }, new { device = "vmk1", portgroup = "Storage", ip = $"192.0.2.{130 + i}", mask = "255.255.255.192", mtu = 9000 },
                },
            }),
            datastores = new object[]
            {
                new { name = "nas-01-vm", type = "NFS41", capacityBytes = Tb(14), freeBytes = Tb(8), accessible = true, hosts = new[] { "esx-01", "esx-02" } },
                new { name = "esx-01-local", type = "VMFS", capacityBytes = Gb(890), freeBytes = Gb(612), accessible = true, hosts = new[] { "esx-01" } },
                new { name = "esx-02-local", type = "VMFS", capacityBytes = Gb(890), freeBytes = Gb(58), accessible = true, hosts = new[] { "esx-02" } },
            },
            networks = new object[] { new { name = "Management", type = "Standard", vlan = "10" }, new { name = "Servers", type = "Standard", vlan = "20" }, new { name = "Storage", type = "Standard", vlan = "60" } },
            vms = new[]
            {
                Vm("srv-dc-01", 1, "Windows Server 2025", 2, 8, 41, 70, 1), Vm("srv-dc-02", 2, "Windows Server 2025", 2, 8, 39, 71, 2), Vm("srv-file-01", 1, "Windows Server 2022", 4, 16, 3010, 72, 3),
                Vm("srv-sql-01", 2, "Windows Server 2022", 8, 64, 640, 73, 4), Vm("srv-app-01", 1, "Windows Server 2019", 6, 32, 260, 74, 5, [new { name = "before ERP update", created = Iso(-74), description = "" }], "ERP, contact: production planning"),
                Vm("vcenter-01", 2, "VMware Photon OS", 4, 21, 210, 50, 6), Vm("wlan-01", 2, "Debian GNU/Linux 12", 2, 4, 28, 20, 7),
            },
            licenses = new object[] { new { name = "VMware vSphere Standard", keyEnd = "0D3M0", used = 64, total = 64, costUnit = "core", expiration = Iso(231) } },
        },
    }, 11600);

    // ---------- Directory and backup ----------

    private const string DefaultPolicy = "{31B2F340-016D-11D2-945F-00C04FB984F9}";

    private static CollectorOutput ActiveDirectory()
    {
        object Member(string name, string display, int lastLogon) => new { name, displayName = display, type = "User", enabled = true, lastLogon = Iso(-lastLogon) };
        object Ou(string path, string description, params string[] gpos) => new { path, description, gpoLinks = gpos.Select(gpo => new { gpo }) };
        object Gpo(string guid, string name, int changed) => new { guid, name, flags = 0, userVersion = 2, computerVersion = 14, hasWmiFilter = false, changed = Iso(-changed) };
        return Output("activedirectory", "192.0.2.70", $"srv-dc-01.{Domain}", CollectorCategory.Directory, new
        {
            dc = new { dnsHostName = $"srv-dc-01.{Domain}", forestDns = Domain, domainDns = Domain },
            forest = new
            {
                functionalLevel = 10, schemaVersion = 91, schemaMaster = $"srv-dc-01.{Domain}", domainNamingMaster = $"srv-dc-01.{Domain}",
                optionalFeatures = new object[] { new { name = "Recycle Bin Feature", enabled = true } }, lapsSchema = new { windows = true, legacy = false },
                domains = new object[] { new { dnsRoot = Domain, netbios = "CORP" } },
                domainControllers = new[] { 1, 2 }.Select(i => new { dnsHostName = $"srv-dc-0{i}.{Domain}", domain = Domain, site = "Headquarters", globalCatalog = true, readOnly = false }),
                sites = new object[] { new { name = "Headquarters", description = "Main building" } },
                subnets = new[] { "192.0.2.64/26", "198.51.100.0/25" }.Select(name => new { name, site = "Headquarters" }),
                siteLinks = Array.Empty<object>(),
            },
            domain = new
            {
                dnsRoot = Domain, dnsName = Domain, netbios = "CORP", functionalLevel = 10, created = Iso(-3650), pdcEmulator = $"srv-dc-01.{Domain}", ridMaster = $"srv-dc-01.{Domain}",
                infrastructureMaster = $"srv-dc-01.{Domain}", krbtgtPasswordLastSet = Iso(-412), machineAccountQuota = 0,
                passwordPolicy = new { minLength = 14, complexity = true, history = 24, maxAgeMinutesUnlimited = true, minAgeMinutes = 1440, reversibleEncryption = false, lockoutThreshold = 10, lockoutDurationMinutes = 15, lockoutWindowMinutes = 15 },
                fineGrainedPolicies = Array.Empty<object>(), trusts = Array.Empty<object>(),
                gpoLinks = new object[] { new { gpo = DefaultPolicy } },
                organizationalUnits = new[] { Ou("Example/Users", "Staff", "{DEMO-0002}"), Ou("Example/Computers", "Workstations", "{DEMO-0002}", "{DEMO-0003}"), Ou("Example/Servers", "Member servers", "{DEMO-0003}") },
                gpos = new[] { Gpo(DefaultPolicy, "Default Domain Policy", 310), Gpo("{DEMO-0002}", "Workstation baseline", 44), Gpo("{DEMO-0003}", "Windows LAPS", 160) },
                privilegedGroups = new object[]
                {
                    new { name = "Domain Admins", members = new[] { Member("adm-taylor", "Sam Taylor (admin)", 1), Member("adm-provider", "Service provider (admin)", 6) } }, new { name = "Enterprise Admins", members = Array.Empty<object>() },
                },
                users = new
                {
                    total = 148, enabled = 131, disabled = 17, neverLoggedOn = 1, passwordNotRequired = 0, inactiveDays = 90,
                    inactive = new object[] { new { name = "intern2", displayName = "Internship 2", lastLogon = Iso(-143), created = Iso(-400) } }, passwordNeverExpires = new object[] { new { name = "svc-erp", displayName = "ERP service", passwordLastSet = Iso(-1210) } },
                },
                computers = new
                {
                    total = 96, enabled = 89, disabled = 7, inactiveDays = 90, lapsEligible = 87, lapsAny = 81, lapsWindows = 81, lapsLegacy = 0, inactive = Array.Empty<object>(),
                    operatingSystems = new object[] { new { name = "Windows 11 Pro", count = 83 }, new { name = "Windows Server 2025 Standard", count = 2 }, new { name = "Windows Server 2022 Standard", count = 2 }, new { name = "Windows Server 2019 Standard", count = 1 } },
                },
                entraConnect = Array.Empty<object>(),
            },
            replication = new object[] { new { sourceServer = "SRV-DC-02", namingContext = "DC=corp,DC=example,DC=com", lastSuccess = Iso(0, -1), consecutiveFailures = 0, lastResult = 0 } },
        }, 8800);
    }

    private static CollectorOutput Veeam()
    {
        object Job(string name, string time, string repository, string result, int quantity, string type = "Backup") => new
        {
            name, type, enabled = true, schedule = new { kind = "daily", time }, retention = new { type = "days", quantity }, repository, lastResult = result, lastRun = Iso(-1, 12), nextRun = Iso(0, 12),
        };
        return Output("veeam", "192.0.2.80", "srv-bak-01", CollectorCategory.Backup, new
        {
            veeam = new
            {
                source = "rest", server = new { name = "SRV-BAK-01", version = "12.3.2.3617", database = "PostgreSQL" },
                license = new { edition = "Enterprise Plus", type = "Subscription", status = "Valid", expires = Iso(43), licensedTo = Customer, instancesUsed = 8, instancesLicensed = 10 },
                jobs = new[]
                {
                    Job("Servers daily", "21:00", "Backup local", "Success", 30), Job("SQL daily", "22:30", "Backup local", "Success", 30), Job("File server daily", "23:00", "Backup local", "Warning", 30),
                    Job("Copy to NAS", "02:00", "nas-01 copy", "Success", 90, "Backup copy"),
                },
                repositories = new object[]
                {
                    new { name = "Backup local", type = "Windows (ReFS)", host = "SRV-BAK-01", path = @"R:\Backup", capacityBytes = Tb(40), freeBytes = Tb(2.6m), immutable = false },
                    new { name = "nas-01 copy", type = "Hardened repository", host = "nas-01", path = "/volume1/copy", capacityBytes = Tb(42), freeBytes = Tb(15), immutable = true, immutableDays = 14 },
                },
                proxies = new object[] { new { name = "SRV-BAK-01", type = "VMware", maxTasks = 8, transportMode = "Network" } },
                managedServers = new object[] { new { name = $"vcenter-01.{Domain}", type = "vCenter", status = "Available" }, new { name = "SRV-BAK-01", type = "Windows", status = "Available" } },
                configBackup = new { enabled = true, repository = "nas-01 copy", restorePoints = 10, lastSuccess = Iso(-1, 2), lastResult = "Success", encrypted = true },
            },
        }, 5200);
    }

    // ---------- Run ----------

    public static List<CollectorOutput> Outputs() =>
    [
        Core(), .. AccessSwitches(), FirewallSnmp(), Firewall(), Wlan(), Ups(), Nas(), .. Servers.Select(Windows),
        Redfish("esx-01", 21, "PowerEdge R660", "DEMO-SRV-0001", "Intel(R) Xeon(R) Gold 6526Y", 512, failing: false),
        Redfish("esx-02", 22, "PowerEdge R660", "DEMO-SRV-0002", "Intel(R) Xeon(R) Gold 6526Y", 512, failing: false),
        Redfish("srv-bak-01", 23, "PowerEdge R760xs", BackupSerial, "Intel(R) Xeon(R) Silver 4514Y", 64, failing: true),
        Vcenter(), ActiveDirectory(), Veeam(),
    ];

    /// <summary>The device list: one entry per address that was read.</summary>
    public static List<Target> Targets() => Outputs().GroupBy(o => o.Target).Select(g =>
    {
        var o = g.First();
        var (kind, ports) = o.Collector switch
        {
            "windows" => (TargetKind.Windows, o.HostName!.Contains("-dc-", StringComparison.Ordinal) ? new[] { 53, 88, 135, 389, 445, 636 } : [135, 445, 3389]),
            "redfish" => (TargetKind.Bmc, [443]),
            "vcenter" => (TargetKind.Hypervisor, [443]),
            "snmp" when o.Category == CollectorCategory.Power => (TargetKind.Ups, [161, 443]),
            "snmp" when o.Category == CollectorCategory.Storage => (TargetKind.Storage, [161, 443, 5001]),
            _ => (TargetKind.NetworkDevice, [22, 161, 443]),
        };
        return new Target { Address = o.Target, HostName = o.HostName, Kind = kind, OpenPorts = [.. ports] };
    }).ToList();

    /// <summary>What a technician adds: introduction, contacts, accepted findings and an own one.</summary>
    public static void Edit(CustomerRedaction edits)
    {
        edits.Introduction = "This document describes the IT environment of Example Manufacturing Ltd at the headquarters: network, servers, virtualization, storage and backup.\n"
                             + "All companies, names, addresses and values in this example are invented.";
        edits.Contacts =
        [
            new RedactionContact { Side = ContactSide.Customer, Name = "Sam Taylor", Role = "Head of IT", Phone = "+44 1632 960123", Email = "sam.taylor@example.com" },
            new RedactionContact { Side = ContactSide.Provider, Name = "Alex Morgan", Role = "Systems engineer", Phone = "+44 1632 960456", Email = "alex.morgan@example.net" },
        ];
        edits.Findings = DocumentBuilder.SuggestFindings(Outputs(), new FindingThresholds(), Targets())
            .Select(f => new FindingChoice { Key = f.Key, Decision = FindingDecision.Accepted }).ToList();
        edits.ManualFindings =
        [
            new ManualFinding { Priority = FindingPriority.Low, Subject = "Network", Text = "The warehouse switch is connected with a single link through the production hall.", Recommendation = "Plan a second link to the core." },
        ];
    }

    /// <summary>
    /// Stores the demo run in an output folder exactly like a real one, with customer profile and document edits. The
    /// documents are then written by the program itself (<c>itdoku-cli report</c>).
    /// </summary>
    /// <returns>The run folder.</returns>
    public static string Write(string outputRoot)
    {
        string runDirectory;
        using (var store = RunStore.Create(outputRoot, Customer, At))
        {
            store.WriteJson("run.json", new RunInfo(Customer, At, RunId, Language.English));
            store.WriteJson("targets.json", Targets());
            foreach (var o in Outputs()) store.WriteRaw(o);
            runDirectory = store.Directory;
        }
        var now = new CustomerProfile { Customer = Customer, Language = Language.English, Ranges = ["192.0.2.0/24"], UseDiscovery = false, KnownTargets = Targets().Select(t => t.Address).ToList() };
        CustomerProfiles.Update(outputRoot, Customer, p => CustomerProfiles.RecordRun(p, now, RunId, At, RunStore.CustomerDirectory(outputRoot, Customer), runDirectory));
        CustomerRedactions.Update(outputRoot, Customer, Edit);
        CompanyTemplates.Update(outputRoot, c =>
        {
            c.Name = "Sample IT Services";
            c.Address = "1 Example Street, Sampletown";
            c.Web = "www.example.net";
            c.Confidentiality = "Sample document with invented data";
        });
        return runDirectory;
    }
}
