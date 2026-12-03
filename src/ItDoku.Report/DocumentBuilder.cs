using System.Text.Json.Nodes;
using ItDoku.Core.Access;
using ItDoku.Core.Model;
using ItDoku.Core.Net;
using static ItDoku.Report.Fmt;

namespace ItDoku.Report;

/// <summary>Baut aus den Rohdaten eines Laufs das Dokumentmodell.</summary>
public static partial class DocumentBuilder
{
    /// <summary>Ab weniger freiem Platz weist das Dokument auf Volumes und Repositories hin (Cluster und Veeam).</summary>
    internal const decimal LowFreePercent = 10;

    internal static bool IsLow(decimal? free, decimal? size) => free is { } f && size is > 0 && f * 100 / size.Value < LowFreePercent;

    /// <param name="targets">Geräte des Laufs (targets.json) für das Kapitel „Abgefragte Geräte“; leer: kein Kapitel.</param>
    /// <param name="comparisons">Zu diesem Lauf erstellte Änderungsberichte (vergleiche.json); leer: kein Hinweis.</param>
    public static DocumentModel Build(string customer, IReadOnlyList<CollectorOutput> outputs, DateTimeOffset date, IReadOnlyList<Target>? targets = null,
        IReadOnlyList<Compare.ComparisonEntry>? comparisons = null)
    {
        var doc = new DocumentModel { Title = $"IT-Dokumentation {customer}", Customer = customer, Date = date };

        var windows = outputs.Where(o => o.Collector == "windows" && o.Data["os"] is not null)
            .OrderBy(o => Name(o), StringComparer.OrdinalIgnoreCase)
            .ToList();
        if (windows.Count > 0) doc.Sections.Add(WindowsSection(windows));
        if (ClusterSection(windows) is { } cluster) doc.Sections.Add(cluster);
        if (ActiveDirectorySection(outputs, date) is { } ad) doc.Sections.Add(ad);
        if (HardwareSection(outputs, windows) is { } hardware) doc.Sections.Add(hardware);
        if (VsphereSection(outputs, windows, date) is { } vsphere) doc.Sections.Add(vsphere);
        if (ProxmoxSection(outputs, windows) is { } proxmox) doc.Sections.Add(proxmox);
        if (LinuxSection(outputs) is { } linux) doc.Sections.Add(linux);
        if (NetCliSection(outputs) is { } netcli) doc.Sections.Add(netcli);
        if (StorageCliSection(outputs) is { } storageCli) doc.Sections.Add(storageCli);
        if (FirewallSection(outputs) is { } firewall) doc.Sections.Add(firewall);
        if (WlanSection(outputs) is { } wlan) doc.Sections.Add(wlan);
        if (VeeamSection(outputs) is { } veeam) doc.Sections.Add(veeam);
        if (NetworkMapSection(outputs) is { } map) doc.Sections.Add(map);
        if (SnmpSection(outputs) is { } snmp) doc.Sections.Add(snmp);
        if (UpsSection(outputs) is { } ups) doc.Sections.Add(ups);
        if (StorageSection(outputs) is { } storage) doc.Sections.Add(storage);

        if (DevicesSection(targets ?? []) is { } devices) doc.Sections.Add(devices);
        if (ComparisonsSection(comparisons ?? []) is { } changes) doc.Sections.Add(changes);
        doc.Sections.Add(ProtocolSection(outputs));
        return doc;
    }

    internal static string Name(CollectorOutput o) =>
        Str(o.Data["computerSystem"], "DNSHostName") ?? Str(o.Data["computerSystem"], "Name") ?? o.HostName ?? o.Target;

    internal static bool IsVirtual(JsonNode? cs) => VirtualHardware.IsVirtual(Str(cs, "Manufacturer"), Str(cs, "Model"));

    private static Section WindowsSection(List<CollectorOutput> servers)
    {
        var section = new Section("Windows-Systeme");
        section.Paragraph($"{servers.Count} Windows-Systeme wurden ausgelesen.");
        section.Table(
            ["System", "Betriebssystem", "Typ", "CPU / RAM", "Letzter Start", "Neustart offen", "Virenschutz"],
            servers.Select(o =>
            {
                var os = o.Data["os"];
                var cs = o.Data["computerSystem"];
                return (IReadOnlyList<string>)
                [
                    Name(o),
                    $"{Str(os, "Caption")} ({Str(os, "BuildNumber")})",
                    IsVirtual(cs) ? "virtuell" : "physisch",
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
            ("Betriebssystem", $"{Str(os, "Caption")} {Str(os, "OSArchitecture")}".Trim()),
            ("Version / Build", $"{Str(os, "Version")}"),
            ("Rolle", DomainRole(Num(cs, "DomainRole"))),
            ("Domäne", Str(cs, "Domain")),
            ("Failover-Cluster", Str(d, "clusterName") is { } cluster ? $"Knoten von {cluster} (siehe Kapitel Failover-Cluster)" : null),
            ("Hersteller / Modell", $"{Str(cs, "Manufacturer")} {Str(cs, "Model")}".Trim()),
            ("Seriennummer", Str(bios, "SerialNumber")),
            ("BIOS", $"{Str(bios, "Manufacturer")} {Str(bios, "SMBIOSBIOSVersion")}".Trim()),
            ("Prozessoren", string.Join("; ", Rows(d, "processors").Select(p => $"{Str(p, "Name")?.Trim()} ({Num(p, "NumberOfCores")} Kerne)"))),
            ("Arbeitsspeicher", Bytes(Num(cs, "TotalPhysicalMemory"))),
            ("Installiert am", DateText(Date(os, "InstallDate"))),
            ("Letzter Start", DateTimeText(Date(os, "LastBootUpTime"))),
            ("Neustart ausstehend", YesNo(Bool(d["pendingReboot"], "pending"))),
            ("Abgefragt", DateTimeText(o.CollectedAt)));

        s.Sub("Datenträger").Table(["Laufwerk", "Bezeichnung", "Dateisystem", "Größe", "Frei", "Frei %"],
            Rows(d, "volumes").Select(v => (IReadOnlyList<string>)
            [
                Str(v, "DeviceID") ?? "", Str(v, "VolumeName") ?? "", Str(v, "FileSystem") ?? "",
                Bytes(Num(v, "Size")), Bytes(Num(v, "FreeSpace")), Percent(Num(v, "FreeSpace"), Num(v, "Size")),
            ]));

        s.Sub("Netzwerk").Table(["Adapter", "MAC", "IP-Adressen", "Gateway", "DNS-Server", "DHCP"],
            Rows(d, "networkAdapters").Select(n => (IReadOnlyList<string>)
            [
                Str(n, "Description") ?? "", Str(n, "MACAddress") ?? "", Join(n, "IPAddress"),
                Join(n, "DefaultIPGateway"), Join(n, "DNSServerSearchOrder"), YesNo(Bool(n, "DHCPEnabled")),
            ]));

        var security = s.Sub("Sicherheit");
        var av = d["antivirus"]?["defender"];
        security.KeyValues(
            ("Virenschutz", AntivirusShort(d["antivirus"])),
            ("Defender Echtzeitschutz", YesNo(Bool(av, "RealTimeProtectionEnabled"))),
            ("Defender Signaturen vom", DateText(Date(av, "AntivirusSignatureLastUpdated"))),
            ("Manipulationsschutz", YesNo(Bool(av, "IsTamperProtected"))));
        security.Table(["Firewall-Profil", "Aktiv", "Eingehend", "Ausgehend"],
            Rows(d, "firewallProfiles").Select(f => (IReadOnlyList<string>)
            [
                Str(f, "Name") ?? "", GpoBool(Num(f, "Enabled")), FwAction(Num(f, "DefaultInboundAction")), FwAction(Num(f, "DefaultOutboundAction")),
            ]));
        var admins = Rows(d, "localAdministrators").Select(a => a.ToString()).ToList();
        if (admins.Count > 0) security.KeyValues(("Lokale Administratoren", string.Join(", ", admins)));
        AddSecurityDetails(security, d);

        var features = Rows(d, "serverFeatures").Where(f => Num(f, "ParentID") is null or 0).Select(f => Str(f, "Name") ?? "").Order().ToList();
        if (features.Count > 0 || d["roles"] is not null)
        {
            var roles = s.Sub("Rollen und Features");
            if (features.Count > 0) roles.Paragraph(string.Join(", ", features));
            AddRoleDetails(roles, d);
        }
        AddHyperV(s, o);

        var services = Rows(d, "services").ToList();
        var stopped = services.Where(sv => Str(sv, "StartMode") == "Auto" && Str(sv, "State") != "Running").ToList();
        var custom = services.Where(sv => IsCustomAccount(Str(sv, "StartName"))).ToList();
        var svcSection = s.Sub("Dienste");
        svcSection.Paragraph($"{services.Count} Dienste, davon {services.Count(sv => Str(sv, "State") == "Running")} gestartet.");
        svcSection.Table(["Dienst", "Anzeigename", "Status"],
            stopped.Select(sv => (IReadOnlyList<string>)[Str(sv, "Name") ?? "", Str(sv, "DisplayName") ?? "", Str(sv, "State") ?? ""]),
            "Automatisch startende Dienste, die nicht laufen");
        svcSection.Table(["Dienst", "Anzeigename", "Konto"],
            custom.Select(sv => (IReadOnlyList<string>)[Str(sv, "Name") ?? "", Str(sv, "DisplayName") ?? "", Str(sv, "StartName") ?? ""]),
            "Dienste mit eigenem Dienstkonto");

        var shares = Rows(d, "shares").Where(sh => !(Str(sh, "Name") ?? "").EndsWith('$')).ToList();
        if (shares.Count > 0)
            s.Sub("Freigaben").Table(["Name", "Pfad", "Beschreibung"],
                shares.Select(sh => (IReadOnlyList<string>)[Str(sh, "Name") ?? "", Str(sh, "Path") ?? "", Str(sh, "Description") ?? ""]));

        var hotfixes = Rows(d, "hotfixes").OrderByDescending(h => Date(h, "InstalledOn") ?? DateTimeOffset.MinValue).ToList();
        var updates = s.Sub("Updates");
        updates.Paragraph($"{hotfixes.Count} installierte Updates, das neueste vom {DateText(hotfixes.Select(h => Date(h, "InstalledOn")).FirstOrDefault())}.");
        updates.Table(["Update", "Art", "Installiert am"],
            hotfixes.Take(10).Select(h => (IReadOnlyList<string>)[Str(h, "HotFixID") ?? "", Str(h, "Description") ?? "", DateText(Date(h, "InstalledOn"))]),
            "Die zehn neuesten Updates");
        AddUpdateSource(updates, d);

        AddScheduledTasks(s, d);
        AddCertificates(s, o);
        AddEvents(s, o);

        var software = Rows(d, "software").OrderBy(sw => Str(sw, "name"), StringComparer.OrdinalIgnoreCase).ToList();
        s.Sub("Installierte Software").Table(["Name", "Version", "Hersteller"],
            software.Select(sw => (IReadOnlyList<string>)[Str(sw, "name") ?? "", Str(sw, "version") ?? "", Str(sw, "publisher") ?? ""]));

        if (o.Warnings.Count > 0)
            s.Sub("Hinweise zur Abfrage").Table(["Hinweis"], o.Warnings.Select(w => (IReadOnlyList<string>)[w]));
        return s;
    }

    /// <summary>
    /// Die abgefragten Geräte des Laufs mit MAC und Hersteller der Netzwerkkarte, nach Adresse sortiert. Im Assistenten
    /// abgewählte Geräte stehen bewusst nicht darin: Sie gehören meist nicht zum Auftrag.
    /// </summary>
    internal static Section? DevicesSection(IReadOnlyList<Target> targets)
    {
        if (targets.Count == 0) return null;
        var sorted = targets.OrderBy(t => t.Address, AddressSort.Comparer).ToList();
        var s = new Section(DevicesTitle);
        var withMac = sorted.Count(t => TargetFacts.MacOf(t) is not null);
        s.Paragraph($"{sorted.Count} {(sorted.Count == 1 ? "Gerät" : "Geräte")} im Lauf, davon {withMac} mit bekannter MAC-Adresse.");
        s.Table(["Adresse", "Name", "MAC", "Hersteller (Netzwerkkarte)", "Art", "Offene Ports"],
            sorted.Select(t => (IReadOnlyList<string>)
            [
                t.Address, TargetFacts.NameOf(t) ?? "", TargetFacts.MacOf(t) ?? "", TargetFacts.VendorOf(t) ?? "",
                TargetFacts.KindLabel(t.Kind) + (t.Excluded ? " (abgewählt)" : ""), string.Join(", ", t.OpenPorts),
            ]));
        s.Table(["Adresse", "Weitere Merkmale"],
            sorted.Where(t => TargetFacts.Summary(t).Length > 0).Select(t => (IReadOnlyList<string>)[t.Address, TargetFacts.Summary(t)]),
            "Angaben der Geräte selbst (Ping, NetBIOS, Zertifikat, Webserver), ungeprüft");
        s.Note("Die MAC-Adresse ist nur für Geräte im selben Netz wie der suchende Rechner bekannt (Nachbartabelle) oder wenn das "
            + $"Gerät sie per NetBIOS nennt. Hersteller nach der Liste der IEEE ({MacVendors.ListDate ?? "Stand unbekannt"}).");
        return s;
    }

    internal const string DevicesTitle = "Abgefragte Geräte";

    /// <summary>Nur ein Verweis: Die Dokumentation zeigt den Ist-Stand, die Änderungen stehen im eigenen Bericht.</summary>
    internal static Section? ComparisonsSection(IReadOnlyList<Compare.ComparisonEntry> comparisons)
    {
        if (comparisons.Count == 0) return null;
        var s = new Section("Änderungen gegenüber früheren Läufen");
        foreach (var c in comparisons.OrderByDescending(c => c.OldStarted))
            s.Paragraph($"Die Änderungen seit dem Lauf vom {DateTimeText(c.OldStarted)} stehen im Bericht „{c.Word}“ (auch als „{c.Html}“) im selben Ordner.");
        return s;
    }

    private static Section ProtocolSection(IReadOnlyList<CollectorOutput> outputs)
    {
        var s = new Section("Abfrageprotokoll");
        s.Paragraph($"{outputs.Count} Abfragen: {CollectSummary.Text(outputs)}");
        s.Table(["System", "Bereich", "Status", "Dauer", "Meldung", "Behebung"],
            outputs.OrderBy(o => o.HostName ?? o.Target, StringComparer.OrdinalIgnoreCase).Select(o => (IReadOnlyList<string>)
            [
                o.HostName ?? o.Target, o.Collector, StatusText(o.Status), $"{o.DurationMs / 1000.0:0.0} s",
                string.Join("; ", o.Errors.Concat(o.Warnings.Take(o.Errors.Count == 0 ? 1 : 0))),
                AccessCatalog.Fix(o) ?? "",
            ]));
        s.Note("Alle Abfragen erfolgten ausschließlich lesend. Das vollständige Protokoll jeder einzelnen Abfrage liegt im Laufordner (audit.jsonl).");
        return s;
    }

    private static string StatusText(CollectStatus s) => CollectSummary.StatusText(s);

    private static string AntivirusShort(JsonNode? av)
    {
        var defender = av?["defender"];
        var third = Rows(av, "securityCenter").Select(p => Str(p, "displayName")).Where(n => n is not null && !n.Contains("Defender", StringComparison.OrdinalIgnoreCase)).ToList();
        if (third.Count > 0) return string.Join(", ", third!);
        if (defender is null) return "unbekannt";
        return Bool(defender, "AntivirusEnabled") == true && Bool(defender, "RealTimeProtectionEnabled") == true
            ? "Microsoft Defender (aktiv)"
            : "Microsoft Defender (nicht aktiv)";
    }

    private static string DomainRole(decimal? role) => role switch
    {
        0 => "Arbeitsstation (eigenständig)",
        1 => "Arbeitsstation (Domänenmitglied)",
        2 => "Server (eigenständig)",
        3 => "Server (Domänenmitglied)",
        4 or 5 => "Domänencontroller",
        _ => "",
    };

    // MSFT_NetFirewallProfile nutzt GpoBoolean: 0 = nein, 1 = ja, 2 = nicht konfiguriert
    private static string GpoBool(decimal? v) => v switch { 1 => "ja", 0 => "nein", 2 => "nicht konfiguriert", _ => "" };

    private static string FwAction(decimal? v) => v switch { 2 => "zulassen", 4 => "blockieren", 0 => "nicht konfiguriert", _ => "" };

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
