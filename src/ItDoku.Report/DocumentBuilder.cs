using System.Text.Json.Nodes;
using ItDoku.Core.Access;
using ItDoku.Core.Model;
using ItDoku.Core.Net;
using static ItDoku.Report.Fmt;

namespace ItDoku.Report;

/// <summary>Builds the document model from the raw data of a run.</summary>
public static partial class DocumentBuilder
{
    /// <summary>Below this much free space the document adds a note on volumes and repositories (cluster and Veeam).</summary>
    /// <remarks>The same value is the default of the "free space" finding rule; the chapter notes do not follow a customer's
    /// own threshold.</remarks>
    internal const decimal LowFreePercent = FindingThresholds.DefaultFreePercent;

    internal static bool IsLow(decimal? free, decimal? size, decimal percent = LowFreePercent)
    {
        if (free is not { } f || size is not > 0) return false;
        try
        {
            return f * 100 / size.Value < percent;
        }
        catch (OverflowException)
        {
            // Absurdly large values from damaged raw data: no note, instead of letting the chapter fail.
            return false;
        }
    }

    /// <param name="targets">Devices of the run (targets.json) for the "Queried devices" chapter; empty: no chapter.</param>
    /// <param name="comparisons">Change reports created for this run (comparisons.json); empty: no note.</param>
    /// <param name="redaction">The customer's document edits; null: document as read.</param>
    public static DocumentModel Build(string customer, IReadOnlyList<CollectorOutput> outputs, DateTimeOffset date, IReadOnlyList<Target>? targets = null,
        IReadOnlyList<Compare.ComparisonEntry>? comparisons = null, RedactionInput? redaction = null)
    {
        var doc = new DocumentModel { Title = Tr($"IT documentation {customer}"), Customer = customer, Date = date };
        var hidden = 0;
        if (redaction is not null)
            (outputs, targets, hidden) = DocumentRedaction.HideDevices(redaction.Redaction, targets ?? [], outputs);

        // Guarded per chapter: unexpected raw data (damaged file, different format of a device) costs only this chapter.
        void Add(string id, Func<Section?> build)
        {
            Section? section;
            try
            {
                section = build();
            }
            catch (Exception ex) when (IsDataProblem(ex))
            {
                section = new Section(FallbackTitles.GetValueOrDefault(id, id))
                    .Note(Tr($"This chapter could not be generated: the raw data has an unexpected format ({ex.GetType().Name}). The "
                             + $"raw data in the run folder remains unchanged."));
            }
            if (section is null) return;
            section.Id = id;
            doc.Sections.Add(section);
        }

        var windows = outputs.Where(o => o.Collector == "windows" && o.Data["os"] is not null)
            .OrderBy(o => Name(o), StringComparer.OrdinalIgnoreCase)
            .ToList();
        if (windows.Count > 0) Add(Chapters.Windows, () => WindowsSection(windows));
        Add(Chapters.Cluster, () => ClusterSection(windows));
        Add(Chapters.ActiveDirectory, () => ActiveDirectorySection(outputs, date));
        Add(Chapters.Hardware, () => HardwareSection(outputs, windows));
        Add(Chapters.Vsphere, () => VsphereSection(outputs, windows, date));
        Add(Chapters.Proxmox, () => ProxmoxSection(outputs, windows));
        Add(Chapters.Linux, () => LinuxSection(outputs));
        Add(Chapters.NetCli, () => NetCliSection(outputs));
        Add(Chapters.StorageCli, () => StorageCliSection(outputs));
        Add(Chapters.Firewall, () => FirewallSection(outputs));
        Add(Chapters.Wlan, () => WlanSection(outputs));
        Add(Chapters.Veeam, () => VeeamSection(outputs));
        Add(Chapters.NetworkMap, () => NetworkMapSection(outputs));
        Add(Chapters.Snmp, () => SnmpSection(outputs));
        Add(Chapters.Ups, () => UpsSection(outputs));
        Add(Chapters.Storage, () => StorageSection(outputs));

        Add(Chapters.Devices, () => DevicesSection(targets ?? []));
        Add(Chapters.Changes, () => ComparisonsSection(comparisons ?? []));
        Add(Chapters.Protocol, () =>
        {
            var protocol = ProtocolSection(outputs);
            if (hidden > 0)
                protocol.Note(Tr($"{hidden} {(hidden == 1 ? Tr("query belongs") : Tr("queries belong"))} to devices that are hidden "
                                 + $"in the document edits; they are not in the document but remain in the run folder."));
            return protocol;
        });

        // Suggestions from the already filtered raw data: hidden devices provide no findings of their own (environment queries
        // such as AD or vCenter may still name them, as in the chapter). Apply drops findings of hidden chapters.
        if (redaction is not null) DocumentRedaction.Apply(doc, redaction, SuggestFindings(outputs, redaction.Redaction.Thresholds, targets));
        return doc;
    }

    /// <summary>Titles for a chapter that could not be generated because of unexpected raw data.</summary>
    private static Dictionary<string, string> FallbackTitles => FallbackTitlesByLanguage.Value;

    private static readonly PerLanguage<Dictionary<string, string>> FallbackTitlesByLanguage = new(() => new()
    {
        [Chapters.Windows] = Tr("Windows systems"), [Chapters.Cluster] = Tr("Failover cluster"), [Chapters.ActiveDirectory] = "Active Directory",
        [Chapters.Hardware] = Tr("Server hardware"), [Chapters.Vsphere] = Tr("Virtualization (VMware vSphere)"), [Chapters.Proxmox] = Tr("Virtualization (Proxmox VE)"),
        [Chapters.Linux] = Tr("Linux systems"), [Chapters.NetCli] = Tr("Network devices (SSH CLI)"), [Chapters.StorageCli] = Tr("Storage systems"),
        [Chapters.Firewall] = "Firewalls", [Chapters.Wlan] = Tr("WLAN controllers"), [Chapters.Veeam] = Tr("Backup (Veeam)"),
        [Chapters.NetworkMap] = Tr("Network map"), [Chapters.Snmp] = Tr("Network devices (SNMP)"), [Chapters.Ups] = Tr("UPS"),
        [Chapters.Storage] = Tr("Storage systems (SNMP)"), [Chapters.Devices] = DevicesTitle, [Chapters.Changes] = Tr("Changes compared with earlier runs"),
        [Chapters.Protocol] = Tr("Query log"),
    });

    /// <summary>
    /// Fixed identifiers of the chapters: the document edits store them, so never rename them (the title may change).
    /// </summary>
    public static class Chapters
    {
        public const string Introduction = "introduction";
        public const string Contacts = "contacts";
        public const string Windows = "windows";
        public const string Cluster = "cluster";
        public const string ActiveDirectory = "active-directory";
        public const string Hardware = "hardware";
        public const string Vsphere = "vsphere";
        public const string Proxmox = "proxmox";
        public const string Linux = "linux";
        public const string NetCli = "network-cli";
        public const string StorageCli = "storage-cli";
        public const string Firewall = "firewall";
        public const string Wlan = "wlan";
        public const string Veeam = "veeam";
        public const string NetworkMap = "network-map";
        public const string Snmp = "network-snmp";
        public const string Ups = "ups";
        public const string Storage = "storage-snmp";
        public const string Findings = "findings";
        public const string Devices = "devices";
        public const string Changes = "changes";
        public const string Protocol = "query-log";
    }

    /// <summary>"2 clusters, 1 standalone server were read."</summary>
    private static string ReadText(IEnumerable<string> parts) => Tr($"Read: {string.Join(", ", parts)}.");

    internal static string Name(CollectorOutput o) =>
        Str(o.Data["computerSystem"], "DNSHostName") ?? Str(o.Data["computerSystem"], "Name") ?? o.HostName ?? o.Target;

    internal static bool IsVirtual(JsonNode? cs) => VirtualHardware.IsVirtual(Str(cs, "Manufacturer"), Str(cs, "Model"));

    private static Section WindowsSection(List<CollectorOutput> servers)
    {
        var section = new Section(Tr("Windows systems"));
        section.Paragraph(Tr($"{servers.Count} Windows systems were read."));
        section.Table(
            ["System", Tr("Operating system"), Tr("Type"), "CPU / RAM", Tr("Last boot"), Tr("Restart pending"), Tr("Antivirus")],
            servers.Select(o =>
            {
                var os = o.Data["os"];
                var cs = o.Data["computerSystem"];
                return (IReadOnlyList<string>)
                [
                    Name(o),
                    $"{Str(os, "Caption")} ({Str(os, "BuildNumber")})",
                    IsVirtual(cs) ? Tr("virtual") : Tr("physical"),
                    $"{Num(cs, "NumberOfLogicalProcessors")} vCPU / {Bytes(Num(cs, "TotalPhysicalMemory"))}",
                    DateText(Date(os, "LastBootUpTime")),
                    YesNo(Bool(o.Data["pendingReboot"], "pending")),
                    AntivirusShort(o.Data["antivirus"]),
                ];
            }));

        foreach (var o in servers) section.Subsections.Add(ServerSection(o));
        return section;
    }

    private static Section ServerSection(CollectorOutput o)
    {
        var d = o.Data;
        var os = d["os"];
        var cs = d["computerSystem"];
        var bios = d["bios"];
        var s = new Section(Name(o)) { Key = SectionKeys.Output(o) };

        s.KeyValues(
            (Tr("Operating system"), $"{Str(os, "Caption")} {Str(os, "OSArchitecture")}".Trim()),
            ("Version / Build", $"{Str(os, "Version")}"),
            (Tr("Role"), DomainRole(Num(cs, "DomainRole"))),
            (Tr("Domain"), Str(cs, "Domain")),
            (Tr("Failover cluster"), Str(d, "clusterName") is { } cluster ? Tr($"Node of {cluster} (see chapter Failover cluster)") : null),
            (Tr("Manufacturer / model"), $"{Str(cs, "Manufacturer")} {Str(cs, "Model")}".Trim()),
            (Tr("Serial number"), Str(bios, "SerialNumber")),
            ("BIOS", $"{Str(bios, "Manufacturer")} {Str(bios, "SMBIOSBIOSVersion")}".Trim()),
            (Tr("Processors"), string.Join("; ", Rows(d, "processors").Select(p => Tr($"{Str(p, "Name")?.Trim()} ({Num(p, "NumberOfCores")} cores)")))),
            (Tr("Memory"), Bytes(Num(cs, "TotalPhysicalMemory"))),
            (Tr("Installed on"), DateText(Date(os, "InstallDate"))),
            (Tr("Last boot"), DateTimeText(Date(os, "LastBootUpTime"))),
            (Tr("Reboot pending"), YesNo(Bool(d["pendingReboot"], "pending"))),
            (Tr("Queried"), DateTimeText(o.CollectedAt)));

        s.Sub(Tr("Disks")).Table([Tr("Drive"), Tr("Label"), Tr("File system"), Tr("Size"), Tr("Free"), Tr("Free %")],
            Rows(d, "volumes").Select(v => (IReadOnlyList<string>)
            [
                Str(v, "DeviceID") ?? "", Str(v, "VolumeName") ?? "", Str(v, "FileSystem") ?? "",
                Bytes(Num(v, "Size")), Bytes(Num(v, "FreeSpace")), Percent(Num(v, "FreeSpace"), Num(v, "Size")),
            ]));

        s.Sub(Tr("Network")).Table(["Adapter", "MAC", Tr("IP addresses"), "Gateway", Tr("DNS server"), "DHCP"],
            Rows(d, "networkAdapters").Select(n => (IReadOnlyList<string>)
            [
                Str(n, "Description") ?? "", Str(n, "MACAddress") ?? "", Join(n, "IPAddress"),
                Join(n, "DefaultIPGateway"), Join(n, "DNSServerSearchOrder"), YesNo(Bool(n, "DHCPEnabled")),
            ]));

        var security = s.Sub(Tr("Security"));
        var av = Field(d["antivirus"], "defender");
        security.KeyValues(
            (Tr("Antivirus"), AntivirusShort(d["antivirus"])),
            (Tr("Defender real-time protection"), YesNo(Bool(av, "RealTimeProtectionEnabled"))),
            (Tr("Defender signatures dated"), DateText(Date(av, "AntivirusSignatureLastUpdated"))),
            (Tr("Tamper protection"), YesNo(Bool(av, "IsTamperProtected"))));
        security.Table([Tr("Firewall profile"), Tr("Active"), Tr("Inbound"), Tr("Outbound")],
            Rows(d, "firewallProfiles").Select(f => (IReadOnlyList<string>)
            [
                Str(f, "Name") ?? "", GpoBool(Num(f, "Enabled")), FwAction(Num(f, "DefaultInboundAction")), FwAction(Num(f, "DefaultOutboundAction")),
            ]));
        var admins = Rows(d, "localAdministrators").Select(a => a.ToString()).ToList();
        if (admins.Count > 0) security.KeyValues((Tr("Local administrators"), string.Join(", ", admins)));
        AddSecurityDetails(security, d);

        var features = Rows(d, "serverFeatures").Where(f => Num(f, "ParentID") is null or 0).Select(f => Str(f, "Name") ?? "").Order().ToList();
        if (features.Count > 0 || d["roles"] is not null)
        {
            var roles = s.Sub(Tr("Roles and features"));
            if (features.Count > 0) roles.Paragraph(string.Join(", ", features));
            AddRoleDetails(roles, d);
        }
        AddHyperV(s, o);

        var services = Rows(d, "services").ToList();
        var stopped = services.Where(sv => Str(sv, "StartMode") == "Auto" && Str(sv, "State") != "Running").ToList();
        var custom = services.Where(sv => IsCustomAccount(Str(sv, "StartName"))).ToList();
        var svcSection = s.Sub(Tr("Services"));
        svcSection.Paragraph(Tr($"{services.Count} services, of which {services.Count(sv => Str(sv, "State") == "Running")} running."));
        svcSection.Table([Tr("Service"), Tr("Display name"), "Status"],
            stopped.Select(sv => (IReadOnlyList<string>)[Str(sv, "Name") ?? "", Str(sv, "DisplayName") ?? "", Str(sv, "State") ?? ""]),
            Tr("Automatically starting services that are not running"));
        svcSection.Table([Tr("Service"), Tr("Display name"), Tr("Account")],
            custom.Select(sv => (IReadOnlyList<string>)[Str(sv, "Name") ?? "", Str(sv, "DisplayName") ?? "", Str(sv, "StartName") ?? ""]),
            Tr("Services with their own service account"));

        var shares = Rows(d, "shares").Where(sh => !(Str(sh, "Name") ?? "").EndsWith('$')).ToList();
        if (shares.Count > 0)
            s.Sub(Tr("Shares")).Table(["Name", Tr("Path"), Tr("Description")],
                shares.Select(sh => (IReadOnlyList<string>)[Str(sh, "Name") ?? "", Str(sh, "Path") ?? "", Str(sh, "Description") ?? ""]));

        var hotfixes = Rows(d, "hotfixes").OrderByDescending(h => Date(h, "InstalledOn") ?? DateTimeOffset.MinValue).ToList();
        var updates = s.Sub("Updates");
        var latest = DateText(hotfixes.Select(h => Date(h, "InstalledOn")).FirstOrDefault());
        updates.Paragraph(hotfixes.Count == 1 ? Tr($"1 update installed, dated {latest}.") : Tr($"{hotfixes.Count} updates installed, the latest dated {latest}."));
        updates.Table(["Update", Tr("Kind"), Tr("Installed on")],
            hotfixes.Take(10).Select(h => (IReadOnlyList<string>)[Str(h, "HotFixID") ?? "", Str(h, "Description") ?? "", DateText(Date(h, "InstalledOn"))]),
            Tr("The ten latest updates"));
        AddUpdateSource(updates, d);

        AddScheduledTasks(s, d);
        AddCertificates(s, o);
        AddEvents(s, o);

        var software = Rows(d, "software").OrderBy(sw => Str(sw, "name"), StringComparer.OrdinalIgnoreCase).ToList();
        s.Sub(Tr("Installed software")).Table(["Name", "Version", Tr("Manufacturer")],
            software.Select(sw => (IReadOnlyList<string>)[Str(sw, "name") ?? "", Str(sw, "version") ?? "", Str(sw, "publisher") ?? ""]));

        if (o.Warnings.Count > 0)
            s.Sub(Tr("Query notes")).Table([Tr("Note")], o.Warnings.Select(w => (IReadOnlyList<string>)[w]));
        return s;
    }

    /// <summary>
    /// The queried devices of the run with MAC and network card vendor, sorted by address. Devices deselected in the wizard are
    /// listed separately below, only with address, name and type: they exist, they were deliberately not read.
    /// </summary>
    internal static Section? DevicesSection(IReadOnlyList<Target> targets)
    {
        var sorted = targets.Where(t => !t.Excluded).OrderBy(t => t.Address, AddressSort.Comparer).ToList();
        var skipped = targets.Where(t => t.Excluded).OrderBy(t => t.Address, AddressSort.Comparer).ToList();
        if (sorted.Count == 0 && skipped.Count == 0) return null;
        var s = new Section(DevicesTitle);
        if (sorted.Count > 0) AddQueried(s, sorted);
        else s.Paragraph(Tr("No device queried."));
        if (skipped.Count > 0)
        {
            s.Sub(SkippedTitle).Table([Tr("Address"), "Name", Tr("Kind")],
                skipped.Select(t => (IReadOnlyList<string>)[t.Address, TargetFacts.NameOf(t) ?? "", TargetFacts.KindLabel(t.Kind)]))
                .Note(Tr($"{skipped.Count} {(skipped.Count == 1 ? Tr("device was") : Tr("devices were"))} found but deliberately not "
                         + $"queried (deselected in the wizard or in the customer profile); this documentation does not describe them "
                         + $"further."));
        }
        return s;
    }

    private static void AddQueried(Section s, List<Target> sorted)
    {
        var withMac = sorted.Count(t => TargetFacts.MacOf(t) is not null);
        s.Paragraph(Tr($"{sorted.Count} {(sorted.Count == 1 ? Tr("device") : Tr("devices"))} in the run, of which {withMac} with a "
                       + $"known MAC address."));
        s.Table([Tr("Address"), "Name", "MAC", Tr("Vendor (network card)"), Tr("Kind"), Tr("Open ports")],
            sorted.Select(t => (IReadOnlyList<string>)
            [
                t.Address, TargetFacts.NameOf(t) ?? "", TargetFacts.MacOf(t) ?? "", TargetFacts.VendorOf(t) ?? "",
                TargetFacts.KindLabel(t.Kind), string.Join(", ", t.OpenPorts),
            ]));
        s.Table([Tr("Address"), Tr("Further characteristics")],
            sorted.Where(t => TargetFacts.Summary(t).Length > 0).Select(t => (IReadOnlyList<string>)[t.Address, TargetFacts.Summary(t)]),
            Tr("Information from the devices themselves (ping, NetBIOS, certificate, web server), unverified"));
        s.Note(Tr($"The MAC address is known only for devices in the same network as the computer running the discovery (neighbor "
                  + $"table) or if the device reports it via NetBIOS. Vendor according to the IEEE list ({(MacVendors.ListDate is { } listDate ? Tr($"as of {listDate}") : Tr("date unknown"))})."));
    }

    internal static string SkippedTitle => Tr("Found but not queried");

    internal static string DevicesTitle => Tr("Queried devices");

    /// <summary>Only a reference: the documentation shows the current state, the changes are in a separate report.</summary>
    internal static Section? ComparisonsSection(IReadOnlyList<Compare.ComparisonEntry> comparisons)
    {
        if (comparisons.Count == 0) return null;
        var s = new Section(Tr("Changes compared with earlier runs"));
        foreach (var c in comparisons.OrderByDescending(c => c.OldStarted))
            s.Paragraph(Tr($"The changes since the run of {DateTimeText(c.OldStarted)} are in the report \"{c.Word}\" (also as \"{c.Html}\") "
                           + $"in the same folder."));
        return s;
    }

    private static Section ProtocolSection(IReadOnlyList<CollectorOutput> outputs)
    {
        var s = new Section(Tr("Query log"));
        s.Paragraph(Tr($"{outputs.Count} queries: {CollectSummary.Text(outputs)}"));
        s.Table(["System", Tr("Area"), "Status", Tr("Duration"), Tr("Message"), Tr("Remedy")],
            outputs.OrderBy(o => o.HostName ?? o.Target, StringComparer.OrdinalIgnoreCase).Select(o => (IReadOnlyList<string>)
            [
                o.HostName ?? o.Target, o.Collector, StatusText(o.Status), $"{o.DurationMs / 1000.0:0.0} s",
                string.Join("; ", o.Errors.Concat(o.Warnings.Take(o.Errors.Count == 0 ? 1 : 0))),
                AccessCatalog.Fix(o) ?? "",
            ]));
        s.Note(Tr("All queries were strictly read-only. The complete log of every single query is in the run folder (audit.jsonl)."));
        return s;
    }

    private static string StatusText(CollectStatus s) => CollectSummary.StatusText(s);

    private static List<string?> ThirdPartyAntivirus(JsonNode? av) =>
        Rows(av, "securityCenter").Select(p => Str(p, "displayName")).Where(n => n is not null && !n.Contains("Defender", StringComparison.OrdinalIgnoreCase)).ToList();

    /// <summary>Defender data if Defender is the enabled virus protection (no other product reported); otherwise null.</summary>
    internal static JsonNode? ActiveDefender(JsonNode? av) =>
        Obj(av, "defender") is { } d && Bool(d, "AntivirusEnabled") == true && ThirdPartyAntivirus(av).Count == 0 ? d : null;

    private static string AntivirusShort(JsonNode? av)
    {
        var defender = Obj(av, "defender");
        var third = ThirdPartyAntivirus(av);
        if (third.Count > 0) return string.Join(", ", third!);
        if (defender is null) return Tr("unknown");
        return Bool(defender, "AntivirusEnabled") == true && Bool(defender, "RealTimeProtectionEnabled") == true
            ? Tr("Microsoft Defender (active)")
            : Tr("Microsoft Defender (not active)");
    }

    private static string DomainRole(decimal? role) => role switch
    {
        0 => Tr("Workstation (standalone)"),
        1 => Tr("Workstation (domain member)"),
        2 => Tr("Server (standalone)"),
        3 => Tr("Server (domain member)"),
        4 or 5 => Tr("Domain controller"),
        _ => "",
    };

    // MSFT_NetFirewallProfile uses GpoBoolean: 0 = no, 1 = yes, 2 = not configured
    private static string GpoBool(decimal? v) => v switch { 1 => Tr("yes"), 0 => Tr("no"), 2 => Tr("not configured"), _ => "" };

    private static string FwAction(decimal? v) => v switch { 2 => Tr("permit"), 4 => Tr("block"), 0 => Tr("not configured"), _ => "" };

    private static bool IsCustomAccount(string? account)
    {
        if (string.IsNullOrWhiteSpace(account)) return false;
        var a = account.Trim();
        return !(a.Equals("LocalSystem", StringComparison.OrdinalIgnoreCase)
                 || a.StartsWith("NT AUTHORITY\\", StringComparison.OrdinalIgnoreCase)
                 || a.StartsWith("NT-AUTORITÄT\\", StringComparison.OrdinalIgnoreCase)
                 || a.StartsWith("NT SERVICE\\", StringComparison.OrdinalIgnoreCase)
                 || a.StartsWith(".\\", StringComparison.Ordinal) && a.EndsWith('$'));
    }
}
