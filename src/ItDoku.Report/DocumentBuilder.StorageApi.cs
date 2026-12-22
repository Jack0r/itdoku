using System.Text.Json.Nodes;
using ItDoku.Core.Model;
using static ItDoku.Report.Fmt;

namespace ItDoku.Report;

/// <summary>
/// Section of a storage system read via the API (NetApp ONTAP, Dell PowerStore, Dell Unity, HPE 3PAR/Primera/Alletra,
/// NetApp E-Series and Lenovo DE via SANtricity, Synology DSM) in the
/// storage systems chapter.
/// </summary>
public static partial class DocumentBuilder
{
    private static Section StorageApiSystemSection(CollectorOutput o)
    {
        var d = o.Data["storageapi"]!;
        var sys = d["system"];
        // The platform determines the terms and tables (IDs as in StorageApiPlatforms; the report does not know the
        // collectors).
        var platform = Str(d, "platform");
        var hpe = platform is "hpe-3par" or "hpe-alletra";
        var santricity = platform is "netapp-eseries" or "lenovo-de";
        var synology = platform == "synology-dsm";
        var s = new Section(StorageCliName(o)) { Key = SectionKeys.Output(o) };
        s.KeyValues(
            (Tr("Platform"), $"{Str(d, "vendor")} {Str(d, "family")}".Trim()),
            (Tr("Address"), o.Target),
            (Tr("Access via"), Str(d, "api")),
            (Tr("Model"), Str(sys, "model")),
            (Tr("Serial number"), Str(sys, "serial")),
            ("Version", Str(sys, "firmware")),
            (Tr("Site"), Str(sys, "location")),
            (Tr("Contact"), Str(sys, "contact")),
            (Tr("Management address"), Str(sys, "managementIp")),
            ("DNS", JoinParts(Str(sys, "dnsDomains"), Str(sys, "dnsServers"))),
            ("NTP", Str(sys, "ntpServers")),
            (Tr("Time zone"), Str(sys, "timezone")),
            ("Gateway", Str(sys, "gateway")),
            (Tr("Workgroup"), Str(sys, "workgroup")),
            (Tr("Memory"), Str(sys, "memory")),
            (Tr("Uptime"), Str(sys, "uptime")),
            (Tr("Services"), Str(sys, "services")),
            ("Firewall", Str(sys, "firewall")),
            (Tr("Two-factor authentication required"), Str(sys, "twoFactor")),
            ("Auto Block", Str(sys, "autoBlock")),
            (Tr("Security Advisor"), Str(sys, "securityAdvisor")),
            (Tr("System state"), Str(sys, "state")),
            ("WWN", Str(sys, "wwn")),
            ("AutoSupport", Str(sys, "autoSupport")),
            (Tr("Hot spares"), Str(sys, "hotSpares")),
            (Tr("Syslog target"), Str(sys, "syslog")),
            (Tr("Node"), Str(sys, "nodes")),
            (Tr("Capacity"), Str(sys, "capacity")),
            (platform switch { "dell-powerstore" => "Appliances", "dell-unity" => Tr("Storage processors"), _ when santricity => "Controller", _ => Tr("Node") },
                CountText(d, "controllers")),
            (Tr("Encryption of data at rest"), Str(sys, "encryption")),
            ("All-Flash", Str(sys, "allFlash")),
            (Tr("Drives"), CountText(d, "disks")),
            (platform == "dell-unity" ? "LUNs" : "Volumes", CountText(d, "volumes")),
            (Tr("Shared folders"), synology ? CountText(d, "shares") : null),
            ("Snapshots", Str(sys, "snapshots")),
            ("Remote Copy", Str(sys, "remoteCopy")),
            (Tr("Not licensed"), Str(sys, "unlicensed")),
            (Tr("Detected via"), Str(d, "detectedBy")),
            (Tr("Queried"), DateTimeText(o.CollectedAt)));

        // Only what the system itself reports (states, events); no own thresholds.
        var problems = Rows(d, "problems").Select(p => p.ToString()).ToList();
        if (problems.Count > 0) s.Note(Tr($"Reported by the system: {string.Join("; ", problems)}."));
        // WSAPI v1 has no endpoint for the hardware state: even without problems still no "everything is fine".
        if (hpe) s.Note(Tr("WSAPI v1 does not provide the state of nodes, enclosures, power supplies, fans and batteries, or NTP and "
                           + "DNS; check the management console (SSMC) or the CLI for these."));
        if (santricity) s.Note(Tr("ITDoku does not read the event log (MEL); the failures reported by the system (Recovery Guru) are "
                                  + "listed above, provided they were readable (otherwise there is a note with the warnings)."));
        if (synology) s.Note(Tr("ITDoku reads fans, power supplies and temperatures via SNMP (chapter Storage systems (SNMP), "
                                + "provided SNMP is enabled on the NAS); the API therefore gives no \"OK\", only the problems reported "
                                + "by the system."));
        switch (platform)
        {
            case "dell-powerstore":
                PowerStoreTables(s, d);
                return s;
            case "dell-unity":
                UnityTables(s, d);
                return s;
            case "hpe-3par" or "hpe-alletra":
                HpeTables(s, d);
                return s;
            case not null when santricity:
                SantricityTables(s, d);
                return s;
            case not null when synology:
                SynologyTables(s, d);
                return s;
        }

        AddIfFilled(s, Tr("Node"), sub => sub.Table([Tr("Node"), Tr("Model"), Tr("Serial number"), "Version", Tr("HA partner"), Tr("State"), Tr("Management"), Tr("Service processor")],
            Rows(d, "controllers").Select(n => Cells(n, "name", "model", "serial", "version", "haPartner", "status", "ip")
                .Append(JoinParts(Str(n, "spIp"), Str(n, "spState") is { } st ? $"({st})" : null) ?? "").ToList())));
        AddIfFilled(s, "Aggregates", sub => sub.Table(["Aggregate", Tr("Node"), Tr("Size"), Tr("Used"), Tr("Free"), Tr("Used %"), "RAID", Tr("Drives"), Tr("State")],
            Rows(d, "pools").Select(p => Cells(p, "name", "node", "size", "used", "free", "usedPercent", "raid", "diskCount", "status"))));
        AddIfFilled(s, "SVMs (Storage VMs)", sub => sub.Table(["SVM", Tr("Kind"), Tr("Protocols"), Tr("SMB name"), Tr("AD domain"), Tr("State")],
            Rows(d, "svms").Select(v => Cells(v, "name", "subtype", "protocols", "cifsName", "adDomain", "status"))));
        AddIfFilled(s, "Volumes", sub => sub.Table(["Volume", "SVM", "Aggregate", Tr("Size"), Tr("Used"), Tr("Used %"), Tr("Path"), Tr("Snapshot policy"), Tr("Efficiency"), Tr("State")],
            Rows(d, "volumes").Select(v => Cells(v, "name", "svm", "pool", "size", "used", "usedPercent", "path", "snapshotPolicy", "efficiency", "status"))));
        AddIfFilled(s, "LUNs", sub => sub.Table(["LUN", "SVM", Tr("Size"), Tr("Used"), Tr("Operating system"), Tr("Mapped"), Tr("State")],
            Rows(d, "luns").Select(l => Cells(l, "name", "svm", "size", "used", "osType", "mapped", "status"))));
        AddIfFilled(s, Tr("Initiator groups"), sub => sub.Table([Tr("Group"), "SVM", Tr("Type"), Tr("Initiators")],
            Rows(d, "hosts").Select(h => Cells(h, "name", "svm", "type", "ids"))));
        AddIfFilled(s, Tr("Mappings (LUN mapping)"), sub => sub.Table(["LUN", Tr("Initiator group"), Tr("LUN number"), "SVM"],
            Rows(d, "mappings").Select(m => Cells(m, "volume", "host", "lun", "svm"))));
        AddIfFilled(s, Tr("SMB shares"), sub => sub.Table(["SVM", Tr("Share"), Tr("Path"), Tr("Permissions"), "ABE", Tr("Encryption"), Tr("Comment")],
            Rows(d, "shares").Select(x => Cells(x, "svm", "name", "path", "acls", "abe", "encryption", "comment"))));
        AddIfFilled(s, Tr("NFS export policies"), sub => sub.Table(["SVM", Tr("Policy"), Tr("Rules (clients: access)")],
            Rows(d, "exports").Select(x => Cells(x, "svm", "name", "rules"))));
        AddIfFilled(s, Tr("Snapshot policies"), sub => sub.Table(["SVM", Tr("Policy"), Tr("Active"), Tr("Schedules (count)"), Tr("Comment")],
            Rows(d, "snapshotPolicies").Select(x => Cells(x, "svm", "name", "enabled", "copies", "comment"))));
        AddIfFilled(s, "SnapMirror", sub => sub.Table([Tr("Target"), Tr("Source"), Tr("State"), Tr("Lag"), Tr("Policy"), Tr("Reason")],
            Rows(d, "replication").Select(r => Cells(r, "name", "partner", "status", "lag", "policy", "reason"))));
        AddIfFilled(s, Tr("Network interfaces (LIFs)"), sub => sub.Table([Tr("Interface"), "SVM", Tr("Address"), Tr("Home port"), Tr("Current location"), Tr("Services"), Tr("State")],
            Rows(d, "interfaces").Select(x => Cells(x, "name", "svm", "ip", "home", "current", "services", "status"))));
        AddIfFilled(s, "Ports", sub => sub.Table([Tr("Node"), "Port", Tr("Type"), Tr("Speed"), "MTU", Tr("Broadcast domain"), "VLAN", Tr("LAG members"), Tr("State")],
            Rows(d, "ports").Select(x => Cells(x, "node", "name", "type", "speed", "mtu", "broadcastDomain", "vlan", "lagMembers", "status"))));
        AddIfFilled(s, "Shelves", sub => sub.Table(["Shelf", Tr("Model"), Tr("Serial number"), Tr("Module"), Tr("Drives"), Tr("State")],
            Rows(d, "shelves").Select(x => Cells(x, "name", "model", "serial", "module", "disks", "status"))));
        AddIfFilled(s, Tr("Drives"), sub => sub.Table([Tr("Drive"), Tr("Type"), Tr("Size"), Tr("Usage"), "Aggregate", Tr("Model"), Tr("Serial number"), Tr("State")],
            Rows(d, "disks").Select(x => Cells(x, "location", "type", "size", "usage", "pool", "model", "serial", "status"))));
        AddIfFilled(s, Tr("Licenses"), sub => sub.Table([Tr("Package"), Tr("Scope"), Tr("State"), Tr("Owners"), Tr("Expiry"), Tr("Compliance")],
            Rows(d, "licenses").Select(x => Cells(x, "name", "scope", "state", "owners", "expiry", "compliance"))));
        AddIfFilled(s, Tr("Accounts"), sub => sub.Table([Tr("Account"), Tr("Owner"), Tr("Role"), Tr("Locked"), Tr("Logon methods")],
            Rows(d, "accounts").Select(x => Cells(x, "name", "owner", "role", "locked", "applications"))));
        AddIfFilled(s, Tr("Events (emergencies, alerts, errors)"), sub => sub.Table([Tr("Time"), Tr("Severity"), Tr("Node"), Tr("Message")],
            Rows(d, "events").Select(e => (IReadOnlyList<string>)[Str(e, "time") ?? "", Str(e, "severity") ?? "", Str(e, "node") ?? "", Shorten(Str(e, "text") ?? "")])));
        return s;
    }

    /// <summary>Tables of a Dell PowerStore with its terms (appliances, NAS servers, protection policies).</summary>
    private static void PowerStoreTables(Section s, JsonNode d)
    {
        AddIfFilled(s, "Appliances", sub => sub.Table(["Appliance", Tr("Model"), Tr("Service tag"), Tr("Express service code"), "Version", Tr("Drive failure tolerance")],
            Rows(d, "controllers").Select(n => Cells(n, "name", "model", "serial", "expressCode", "version", "faultTolerance"))));
        AddIfFilled(s, Tr("Enclosure"), sub => sub.Table([Tr("Enclosure"), Tr("Kind"), Tr("Model"), Tr("Serial number"), Tr("Part number"), "Appliance", Tr("State")],
            Rows(d, "shelves").Select(x => Cells(x, "name", "type", "model", "serial", "part", "appliance", "status"))));
        AddIfFilled(s, "Hardware", sub => sub.Table([Tr("Component"), Tr("Kind"), Tr("Model"), Tr("Serial number"), Tr("Part number"), "Appliance", Tr("State")],
            Rows(d, "hardware").Select(x => Cells(x, "name", "type", "model", "serial", "part", "appliance", "status"))));
        AddIfFilled(s, Tr("Drives"), sub => sub.Table([Tr("Drive"), Tr("Type"), Tr("Size"), "Firmware", Tr("Serial number"), "Appliance", Tr("State")],
            Rows(d, "disks").Select(x => Cells(x, "location", "type", "size", "firmware", "serial", "appliance", "status"))));
        AddIfFilled(s, "Volumes", sub => sub.Table(["Volume", "Appliance", Tr("Size"), Tr("Used"), Tr("Used %"), "WWN", Tr("Protection policy"), Tr("Replication target"), Tr("State")],
            Rows(d, "volumes").Select(v => Cells(v, "name", "pool", "size", "used", "usedPercent", "wwn", "snapshotPolicy", "replicationTarget", "status"))));
        AddIfFilled(s, "Hosts", sub => sub.Table(["Host", Tr("Host group"), Tr("Operating system"), Tr("Initiators")],
            Rows(d, "hosts").Select(h => Cells(h, "name", "group", "type", "ids"))));
        AddIfFilled(s, Tr("Mappings (volume mapping)"), sub => sub.Table(["Volume", Tr("Host or host group"), Tr("LUN number")],
            Rows(d, "mappings").Select(m => Cells(m, "volume", "host", "lun"))));
        AddIfFilled(s, Tr("NAS server"), sub => sub.Table([Tr("NAS server"), Tr("State")], Rows(d, "svms").Select(v => Cells(v, "name", "status"))));
        AddIfFilled(s, Tr("File systems"), sub => sub.Table([Tr("File system"), Tr("NAS server"), Tr("Size"), Tr("Used"), Tr("Used %"), Tr("Access policy"), Tr("Protection policy")],
            Rows(d, "filesystems").Select(f => Cells(f, "name", "svm", "size", "used", "usedPercent", "access", "protectionPolicy"))));
        AddIfFilled(s, Tr("SMB shares"), sub => sub.Table([Tr("Share"), Tr("File system"), Tr("Path"), "ABE", Tr("Encryption"), Tr("Description")],
            Rows(d, "shares").Select(x => Cells(x, "name", "filesystem", "path", "abe", "encryption", "comment"))));
        AddIfFilled(s, Tr("NFS exports"), sub => sub.Table(["Export", Tr("File system"), Tr("Path"), Tr("Default access"), Tr("Security"), "Hosts"],
            Rows(d, "exports").Select(x => Cells(x, "name", "filesystem", "path", "defaultAccess", "security", "rules"))));
        AddIfFilled(s, Tr("Protection policies"), sub => sub.Table([Tr("Policy"), Tr("Snapshot rules"), Tr("Replication rules"), Tr("Description")],
            Rows(d, "snapshotPolicies").Select(x => Cells(x, "name", "copies", "replication", "comment"))));
        AddIfFilled(s, Tr("Replication"), sub => sub.Table([Tr("Kind"), Tr("Partner system"), Tr("Role"), Tr("State"), Tr("Last synchronization")],
            Rows(d, "replication").Select(r => Cells(r, "name", "partner", "role", "status", "lastSync"))));
        AddIfFilled(s, Tr("Network addresses"), sub => sub.Table(["Name", Tr("Address"), Tr("Network segment"), "VLAN", "Gateway", "Appliance", Tr("Usage")],
            Rows(d, "interfaces").Select(x => Cells(x, "name", "ip", "network", "vlan", "gateway", "appliance", "services"))));
        AddIfFilled(s, "Ports", sub => sub.Table(["Appliance", "Port", Tr("Kind"), Tr("Speed"), "MTU", "WWN", Tr("Connection")],
            Rows(d, "ports").Select(x => Cells(x, "node", "name", "type", "speed", "mtu", "wwn", "status"))));
        AddIfFilled(s, Tr("Accounts"), sub => sub.Table([Tr("Account"), Tr("Role"), Tr("Locked"), Tr("Built in"), Tr("Default password")],
            Rows(d, "accounts").Select(x => Cells(x, "name", "role", "locked", "builtIn", "defaultPassword"))));
        AddIfFilled(s, Tr("Alarms (active, Major and Critical)"), sub => sub.Table([Tr("Time"), Tr("Severity"), Tr("Affected"), Tr("Message"), Tr("Acknowledged")],
            Rows(d, "events").Select(e => (IReadOnlyList<string>)[Str(e, "time") ?? "", Str(e, "severity") ?? "", Str(e, "node") ?? "",
                Shorten(Str(e, "text") ?? ""), Str(e, "acknowledged") ?? ""])));
    }

    /// <summary>Tables of a Dell Unity with its terms (storage processors, DPE/DAE, LUNs, NAS servers).</summary>
    private static void UnityTables(Section s, JsonNode d)
    {
        AddIfFilled(s, Tr("Storage processors"), sub => sub.Table(["SP", Tr("Model"), Tr("Serial number"), Tr("Memory"), Tr("State")],
            Rows(d, "controllers").Select(n => Cells(n, "name", "model", "serial", "memory", "status"))));
        AddIfFilled(s, Tr("Enclosure"), sub => sub.Table([Tr("Enclosure"), Tr("Kind"), Tr("Model"), Tr("Serial number"), Tr("Part number"), Tr("State")],
            Rows(d, "shelves").Select(x => Cells(x, "name", "type", "model", "serial", "part", "status"))));
        AddIfFilled(s, "Hardware", sub => sub.Table([Tr("Component"), Tr("Kind"), Tr("Model"), Tr("Serial number"), Tr("State")],
            Rows(d, "hardware").Select(x => Cells(x, "name", "type", "model", "serial", "status"))));
        AddIfFilled(s, Tr("Drives"), sub => sub.Table([Tr("Drive"), Tr("Class"), Tr("Size"), Tr("rpm"), "Firmware", "Pool", Tr("Model"), Tr("Serial number"), Tr("State")],
            Rows(d, "disks").Select(x => Cells(x, "location", "type", "size", "rpm", "firmware", "pool", "model", "serial", "status"))));
        AddIfFilled(s, "Pools", sub => sub.Table(["Pool", "RAID", Tr("Size"), Tr("Used"), Tr("Free"), Tr("Used %"), Tr("Provisioned"), Tr("State")],
            Rows(d, "pools").Select(p => Cells(p, "name", "raid", "size", "used", "free", "usedPercent", "subscribed", "status"))));
        AddIfFilled(s, "LUNs", sub => sub.Table(["LUN", "Pool", Tr("Size"), Tr("Used"), Tr("Used %"), "Thin", "WWN", Tr("Snapshot schedule"), Tr("Replication target"), Tr("State")],
            Rows(d, "volumes").Select(v => Cells(v, "name", "pool", "size", "used", "usedPercent", "thin", "wwn", "snapshotPolicy", "replicationTarget", "status"))));
        AddIfFilled(s, "Hosts", sub => sub.Table(["Host", Tr("Operating system"), Tr("Initiators"), Tr("State")],
            Rows(d, "hosts").Select(h => Cells(h, "name", "type", "ids", "status"))));
        AddIfFilled(s, Tr("Mappings (LUN access)"), sub => sub.Table(["LUN", "Host", Tr("LUN number (HLU)")],
            Rows(d, "mappings").Select(m => Cells(m, "volume", "host", "lun"))));
        AddIfFilled(s, Tr("NAS server"), sub => sub.Table([Tr("NAS server"), "SP", "Pool", Tr("Replication target"), Tr("State")],
            Rows(d, "svms").Select(v => Cells(v, "name", "sp", "pool", "replicationTarget", "status"))));
        AddIfFilled(s, Tr("File systems"), sub => sub.Table([Tr("File system"), Tr("NAS server"), "Pool", Tr("Size"), Tr("Used"), Tr("Used %"), Tr("State")],
            Rows(d, "filesystems").Select(f => Cells(f, "name", "svm", "pool", "size", "used", "usedPercent", "status"))));
        AddIfFilled(s, Tr("SMB shares"), sub => sub.Table([Tr("Share"), Tr("File system"), Tr("Path"), "ABE", Tr("Encryption"), Tr("Continuously available"), Tr("Description")],
            Rows(d, "shares").Select(x => Cells(x, "name", "filesystem", "path", "abe", "encryption", "ca", "comment"))));
        AddIfFilled(s, Tr("NFS exports"), sub => sub.Table(["Export", Tr("File system"), Tr("Path"), Tr("Default access"), Tr("Security")],
            Rows(d, "exports").Select(x => Cells(x, "name", "filesystem", "path", "defaultAccess", "security"))));
        AddIfFilled(s, Tr("Replication"), sub => sub.Table([Tr("Session"), Tr("Partner system"), Tr("Role"), Tr("Last synchronization"), Tr("State")],
            Rows(d, "replication").Select(r => Cells(r, "name", "partner", "role", "lastSync", "status"))));
        AddIfFilled(s, Tr("Network addresses"), sub => sub.Table(["Name", Tr("Address"), "Gateway", "VLAN", Tr("Usage"), Tr("Belongs to")],
            Rows(d, "interfaces").Select(x => Cells(x, "name", "ip", "gateway", "vlan", "services", "owner"))));
        AddIfFilled(s, "Ports", sub => sub.Table(["SP", "Port", Tr("Kind"), Tr("Speed"), "MTU", "WWN", Tr("Connection"), Tr("State")],
            Rows(d, "ports").Select(x => Cells(x, "node", "name", "type", "speed", "mtu", "wwn", "link", "status"))));
        AddIfFilled(s, Tr("Accounts"), sub => sub.Table([Tr("Account"), Tr("Role")], Rows(d, "accounts").Select(x => Cells(x, "name", "role"))));
        AddIfFilled(s, Tr("Licenses"), sub => sub.Table([Tr("License"), Tr("Installed"), Tr("Valid"), Tr("Expiry")],
            Rows(d, "licenses").Select(x => Cells(x, "name", "installed", "valid", "expiry"))));
        AddIfFilled(s, Tr("Alarms (active, error and worse)"), sub => sub.Table([Tr("Time"), Tr("Severity"), Tr("Message"), Tr("Acknowledged")],
            Rows(d, "events").Select(e => (IReadOnlyList<string>)[Str(e, "time") ?? "", Str(e, "severity") ?? "", Shorten(Str(e, "text") ?? ""),
                Str(e, "acknowledged") ?? ""])));
    }

    /// <summary>Tables of an HPE 3PAR/Primera/Alletra with its terms (CPGs, VLUNs, Remote Copy).</summary>
    private static void HpeTables(Section s, JsonNode d)
    {
        AddIfFilled(s, "CPGs (Common Provisioning Groups)", sub => sub.Table(["CPG", Tr("Domain"), Tr("Size"), Tr("Used"), Tr("Free"), Tr("Used %"), "Volumes", Tr("State")],
            Rows(d, "pools").Select(p => Cells(p, "name", "domain", "size", "used", "free", "usedPercent", "volumes", "status"))));
        AddIfFilled(s, "Volumes", sub => sub.Table(["Volume", "CPG", Tr("Kind"), Tr("Size"), Tr("Used"), Tr("Used %"), "WWN", Tr("Data reduction"), Tr("Remote Copy group"), Tr("State")],
            Rows(d, "volumes").Select(v => Cells(v, "name", "pool", "type", "size", "used", "usedPercent", "wwn", "efficiency", "replication", "status"))));
        AddIfFilled(s, "Hosts", sub => sub.Table(["Host", Tr("Domain"), "Persona", Tr("Operating system"), Tr("Initiators"), "CHAP"],
            Rows(d, "hosts").Select(h => Cells(h, "name", "domain", "type", "os", "ids", "chap"))));
        AddIfFilled(s, "Host-Sets", sub => sub.Table(["Host-Set", Tr("Domain"), Tr("Members"), Tr("Comment")],
            Rows(d, "hostSets").Select(h => Cells(h, "name", "domain", "members", "comment"))));
        AddIfFilled(s, Tr("Mappings (VLUNs)"), sub => sub.Table(["Volume", Tr("Host or host set"), "LUN", "Port", Tr("Kind")],
            Rows(d, "mappings").Select(m => Cells(m, "volume", "host", "lun", "port", "type"))));
        AddIfFilled(s, "Ports", sub => sub.Table(["Port", Tr("Label"), Tr("Mode"), Tr("Usage"), Tr("Protocol"), "WWN", Tr("Address"), Tr("Connection"), "Failover"],
            Rows(d, "ports").Select(x => Cells(x, "name", "label", "mode", "type", "protocol", "wwn", "ip", "status", "failover"))));
        AddIfFilled(s, Tr("Drives"), sub => sub.Table([Tr("Drive (enclosure:bay:position)"), Tr("Type"), Tr("Size"), Tr("RPM (system value)"), Tr("Model"), Tr("Serial number"), "Firmware", Tr("State")],
            Rows(d, "disks").Select(x => Cells(x, "location", "type", "size", "rpm", "model", "serial", "firmware", "status"))));
        AddIfFilled(s, Tr("Remote Copy targets"), sub => sub.Table([Tr("Target"), Tr("Kind"), Tr("Partner system"), "Quorum", Tr("State")],
            Rows(d, "rcTargets").Select(x => Cells(x, "name", "type", "partner", "quorum", "status"))));
        AddIfFilled(s, Tr("Remote Copy groups"), sub => sub.Table([Tr("Group"), Tr("Role"), Tr("Target"), Tr("Mode"), "Volumes", Tr("Last synchronization"), Tr("State")],
            Rows(d, "replication").Select(r => Cells(r, "name", "role", "partner", "mode", "volumes", "lastSync", "status"))));
        AddIfFilled(s, Tr("Remote Copy links"), sub => sub.Table([Tr("Target"), Tr("Connection"), Tr("Address"), "Port", Tr("State")],
            Rows(d, "rcLinks").Select(x => Cells(x, "target", "name", "address", "port", "status"))));
        AddIfFilled(s, Tr("Licenses"), sub => sub.Table([Tr("License"), Tr("Expiry")], Rows(d, "licenses").Select(x => Cells(x, "name", "expiry"))));
        AddIfFilled(s, Tr("Accounts"), sub => sub.Table([Tr("Account"), Tr("Domain: role")], Rows(d, "accounts").Select(x => Cells(x, "name", "role"))));
        AddIfFilled(s, Tr("Events (last 24 hours, Fatal to Major)"), sub => sub.Table([Tr("Time"), Tr("Severity"), Tr("Affected"), Tr("Message")],
            Rows(d, "events").Select(e => (IReadOnlyList<string>)[Str(e, "time") ?? "", Str(e, "severity") ?? "", Str(e, "node") ?? "",
                Shorten(Str(e, "text") ?? "")])));
    }

    /// <summary>Tables of a NetApp E-Series or Lenovo DE with SANtricity terms (controllers, pools and volume groups, host
    /// groups).</summary>
    private static void SantricityTables(Section s, JsonNode d)
    {
        AddIfFilled(s, "Controller", sub => sub.Table(["Controller", Tr("Model"), Tr("Serial number"), "Version", Tr("Active"), Tr("State")],
            Rows(d, "controllers").Select(n => Cells(n, "name", "model", "serial", "version", "active", "status"))));
        AddIfFilled(s, Tr("Enclosure"), sub => sub.Table([Tr("Enclosure"), Tr("Kind"), Tr("Part number"), Tr("Serial number")],
            Rows(d, "shelves").Select(x => Cells(x, "name", "type", "model", "serial"))));
        AddIfFilled(s, "Hardware", sub => sub.Table([Tr("Component"), Tr("Kind"), Tr("Part number"), Tr("Serial number"), Tr("State")],
            Rows(d, "hardware").Select(x => Cells(x, "name", "type", "model", "serial", "status"))));
        AddIfFilled(s, Tr("Pools and volume groups"), sub => sub.Table(["Name", Tr("Kind"), "RAID", Tr("Media"), Tr("Size"), Tr("Used"), Tr("Free"), Tr("Used %"), Tr("State")],
            Rows(d, "pools").Select(p => Cells(p, "name", "type", "raid", "media", "size", "used", "free", "usedPercent", "status"))));
        AddIfFilled(s, Tr("Drives"), sub => sub.Table([Tr("Drive (enclosure:slot)"), Tr("Type"), Tr("Size"), "Pool", Tr("Usage"), Tr("Model"), Tr("Serial number"), "Firmware", Tr("State")],
            Rows(d, "disks").Select(x => Cells(x, "location", "type", "size", "pool", "usage", "model", "serial", "firmware", "status"))));
        AddIfFilled(s, "Volumes", sub => sub.Table(["Volume", "Pool", Tr("Size"), Tr("Used"), Tr("Used %"), "Thin", "RAID", "WWN", Tr("Mapped"), Tr("State")],
            Rows(d, "volumes").Select(v => Cells(v, "name", "pool", "size", "used", "usedPercent", "thin", "raid", "wwn", "mapped", "status"))));
        AddIfFilled(s, "Hosts", sub => sub.Table(["Host", Tr("Group of hosts"), Tr("Host type"), Tr("Host ports"), "CHAP"],
            Rows(d, "hosts").Select(h => Cells(h, "name", "group", "type", "ids", "chap"))));
        AddIfFilled(s, Tr("Host groups"), sub => sub.Table([Tr("Group of hosts"), "Hosts"], Rows(d, "hostGroups").Select(g => Cells(g, "name", "members"))));
        AddIfFilled(s, Tr("Mappings (LUN mapping)"), sub => sub.Table(["Volume", Tr("Host or group of hosts"), "LUN"],
            Rows(d, "mappings").Select(m => Cells(m, "volume", "host", "lun"))));
        AddIfFilled(s, Tr("Management ports"), sub => sub.Table([Tr("Port"), Tr("Address"), Tr("Assignment"), Tr("Connection")],
            Rows(d, "interfaces").Select(x => Cells(x, "name", "ip", "mode", "status"))));
        AddIfFilled(s, Tr("Mirroring"), sub => sub.Table([Tr("Group or volume"), Tr("Kind"), Tr("Role"), "Partner", Tr("State")],
            Rows(d, "replication").Select(r => Cells(r, "name", "mode", "role", "partner", "status"))));
    }

    /// <summary>Tables of a Synology NAS with DSM terms (storage pools, shared folders, packages, Hyper Backup).</summary>
    private static void SynologyTables(Section s, JsonNode d)
    {
        AddIfFilled(s, Tr("Storage pools"), sub => sub.Table([Tr("Storage pool"), "RAID", Tr("Size"), Tr("Used"), Tr("Used %"), Tr("Drives"), Tr("State")],
            Rows(d, "pools").Select(p => Cells(p, "name", "raid", "size", "used", "usedPercent", "disks", "status"))));
        AddIfFilled(s, "Volumes", sub => sub.Table(["Volume", Tr("Path"), Tr("Storage pool"), Tr("File system"), Tr("Size"), Tr("Used"), Tr("Used %"), Tr("State")],
            Rows(d, "volumes").Select(v => Cells(v, "name", "path", "pool", "type", "size", "used", "usedPercent", "status"))));
        AddIfFilled(s, Tr("Drives"), sub => sub.Table([Tr("Drive"), Tr("Type"), Tr("Size"), Tr("Model"), Tr("Serial number"), "Firmware", Tr("Temperature"), Tr("State")],
            Rows(d, "disks").Select(x => Cells(x, "location", "type", "size", "model", "serial", "firmware", "temperature", "status"))));
        AddIfFilled(s, Tr("Shared folders"), sub => sub.Table([Tr("Folder"), "Volume", Tr("Description"), Tr("Hidden"), Tr("Encrypted"), Tr("Recycle bin"), Tr("Quota"), Tr("Snapshots possible")],
            Rows(d, "shares").Select(x => Cells(x, "name", "path", "comment", "hidden", "encryption", "recycleBin", "quota", "snapshots"))));
        AddIfFilled(s, Tr("Local users"), sub => sub.Table([Tr("User"), Tr("Description"), Tr("State")],
            Rows(d, "accounts").Select(x => Cells(x, "name", "comment", "state"))));
        AddIfFilled(s, Tr("Local groups"), sub => sub.Table([Tr("Group"), Tr("Description")], Rows(d, "groups").Select(x => Cells(x, "name", "comment"))));
        AddIfFilled(s, Tr("Network interfaces"), sub => sub.Table([Tr("Interface"), Tr("Kind"), Tr("Addresses"), "MAC"],
            Rows(d, "interfaces").Select(x => Cells(x, "name", "type", "ip", "mac"))));
        AddIfFilled(s, Tr("Packages"), sub => sub.Table([Tr("Package"), "Version"], Rows(d, "packages").Select(x => Cells(x, "name", "version"))));
        AddIfFilled(s, Tr("Hyper Backup jobs"), sub => sub.Table([Tr("Job"), Tr("Kind"), Tr("Target"), Tr("State")],
            Rows(d, "backups").Select(x => Cells(x, "name", "type", "target", "status"))));
    }

    private static List<string> Cells(JsonNode row, params string[] keys) => [.. keys.Select(k => Str(row, k) ?? "")];

    private static string? JoinParts(params string?[] parts) =>
        string.Join(" ", parts.Where(p => !string.IsNullOrEmpty(p))) is { Length: > 0 } s ? s : null;
}
