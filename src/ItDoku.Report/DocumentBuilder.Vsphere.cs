using System.Text.Json.Nodes;
using ItDoku.Core.Model;
using static ItDoku.Report.Fmt;

namespace ItDoku.Report;

/// <summary>Kapitel Virtualisierung, aus vCenter, direkt gelesenen ESXi-Hosts und RVTools-Exporten.</summary>
public static partial class DocumentBuilder
{
    /// <summary>
    /// Welche vSphere-Quellen gelten (eine Stelle für Kapitel und Befunde): Live gelesen geht vor dem Export derselben Umgebung
    /// (der Export ist älter und kann veraltet sein); von mehreren Exporten derselben Umgebung (auch unter anderem Namen, z. B.
    /// Adresse statt DNS-Name) gilt der neueste.
    /// </summary>
    internal static (List<CollectorOutput> Read, List<(CollectorOutput Export, string Reason)> Replaced) VsphereSources(IEnumerable<CollectorOutput> outputs)
    {
        var all = outputs.Where(o => o.Collector is "vcenter" or "esxi" or "rvtools").ToList();
        // Gelesen heißt: Das Inventar kam an (die Dienstbeschreibung allein steht schon nach der Anmeldung da).
        var live = all.Where(o => o.Collector != "rvtools" && Field(o.Data["vsphere"], "hosts") is not null).ToList();
        var exports = all.Where(o => o.Collector == "rvtools" && Field(o.Data["vsphere"], "hosts") is not null).ToList();
        var replaced = new List<(CollectorOutput Export, string Reason)>();
        var keptExports = new List<CollectorOutput>();
        foreach (var e in exports.OrderByDescending(e => e.CollectedAt))
        {
            if (live.Any(l => SameVsphere(l, e))) replaced.Add((e, "weil dieselbe Umgebung live gelesen wurde"));
            else if (keptExports.FirstOrDefault(k => SameVsphere(k, e)) is { } newer)
                replaced.Add((e, $"weil ein neuerer Export derselben Umgebung vorliegt ({SourceFile(newer)})"));
            else keptExports.Add(e);
        }
        var read = live.Concat(keptExports)
            .OrderBy(o => o.Collector switch { "vcenter" => 0, "esxi" => 1, _ => 2 })
            .ThenBy(o => o.HostName ?? o.Target, StringComparer.OrdinalIgnoreCase)
            .ToList();
        return (read, replaced);
    }

    private static Section? VsphereSection(IReadOnlyList<CollectorOutput> outputs, IReadOnlyList<CollectorOutput> windows, DateTimeOffset date)
    {
        var all = outputs.Where(o => o.Collector is "vcenter" or "esxi" or "rvtools").ToList();
        if (all.Count == 0) return null;
        var section = new Section("Virtualisierung (VMware vSphere)");
        var (read, replaced) = VsphereSources(all);
        var vcenters = read.Count(o => o.Collector == "vcenter");
        var esxi = read.Count(o => o.Collector == "esxi");
        var imported = read.Count(o => o.Collector == "rvtools");
        if (read.Count == 0)
        {
            var tried = new[]
            {
                all.Any(o => o.Collector != "rvtools") ? "an keinem vCenter oder ESXi-Host gelesen" : null,
                all.Any(o => o.Collector == "rvtools") ? "aus keinem RVTools-Export übernommen" : null,
            }.Where(x => x is not null);
            section.Paragraph($"Die Virtualisierung konnte {string.Join(" und ", tried)} werden.");
        }
        else
            section.Paragraph(string.Join(", ", new[]
            {
                vcenters switch { 0 => null, 1 => "1 vCenter", _ => $"{vcenters} vCenter" },
                esxi switch { 0 => null, 1 => "1 ESXi-Host direkt", _ => $"{esxi} ESXi-Hosts direkt" },
                imported switch { 0 => null, 1 => "1 Umgebung aus einem RVTools-Export", _ => $"{imported} Umgebungen aus RVTools-Exporten" },
            }.Where(x => x is not null)) + " gelesen.");
        foreach (var (e, reason) in replaced)
            section.Paragraph($"Der RVTools-Export von {e.Target} ({SourceFile(e)}) wurde nicht übernommen, {reason}.");

        foreach (var o in read) AddVsphereSource(section.Sub(SourceTitle(o)), o, windows, date);

        var messages = all.Where(o => o.Errors.Count + o.Warnings.Count > 0).ToList();
        if (messages.Count > 0)
            section.Sub("Hinweise zur Abfrage").Table(["System", "Hinweis"],
                messages.Select(o => (IReadOnlyList<string>)[o.HostName ?? o.Target, string.Join("; ", o.Errors.Concat(o.Warnings))]));
        return section;
    }

    private static string SourceTitle(CollectorOutput o) => o.Collector switch
    {
        "vcenter" => "vCenter " + (o.HostName ?? o.Target),
        "esxi" => "ESXi " + (o.HostName ?? o.Target),
        _ => $"{o.Target} (RVTools-Export vom {DateText(o.CollectedAt)})",
    };

    private static string SourceFile(CollectorOutput o) => Str(Field(o.Data["vsphere"], "source"), "file") ?? "RVTools";

    /// <summary>
    /// Zwei Quellen beschreiben dieselbe Umgebung: gleiche Instanz-UUID des vCenters, sonst gleicher Name
    /// (RVTools nennt den Server so, wie er beim Export eingegeben wurde: Name oder Adresse).
    /// </summary>
    private static bool SameVsphere(CollectorOutput a, CollectorOutput b)
    {
        var ua = Str(Field(a.Data["vsphere"], "about"), "instanceUuid");
        var ub = Str(Field(b.Data["vsphere"], "about"), "instanceUuid");
        if (!string.IsNullOrWhiteSpace(ua) && !string.IsNullOrWhiteSpace(ub)) return string.Equals(ua, ub, StringComparison.OrdinalIgnoreCase);
        return new[] { a.Target, a.HostName }.Any(x => x is not null && new[] { b.Target, b.HostName }.Any(y => y is not null && SameHostName(x, y)));
    }

    /// <summary>Gleicher Rechnername; Kurzname nur, wenn eine Seite keinen Domänenteil hat (web01.a.local ≠ web01.b.local).</summary>
    internal static bool SameHostName(string a, string b)
    {
        a = a.Trim().TrimEnd('.');
        b = b.Trim().TrimEnd('.');
        if (a.Length == 0 || b.Length == 0) return false;
        if (string.Equals(a, b, StringComparison.OrdinalIgnoreCase)) return true;
        // Adressen nur vollständig vergleichen (10.0.0.5 hat keinen „Kurznamen“ 10).
        if (System.Net.IPAddress.TryParse(a, out _) || System.Net.IPAddress.TryParse(b, out _)) return false;
        return (!a.Contains('.') || !b.Contains('.')) && string.Equals(a.Split('.')[0], b.Split('.')[0], StringComparison.OrdinalIgnoreCase);
    }

    private static void AddVsphereSource(Section s, CollectorOutput o, IReadOnlyList<CollectorOutput> windows, DateTimeOffset date)
    {
        var vs = o.Data["vsphere"]!;
        var about = vs["about"];
        s.KeyValues(
            ("Produkt", Str(about, "fullName")),
            ("Version", string.Join(" ", new[] { Str(about, "version"), Str(about, "build") is { } b ? $"(Build {b})" : null }.Where(x => x is not null))),
            ("Adresse", o.Target),
            ("Instanz-UUID", Str(about, "instanceUuid")),
            ("Rechenzentren", string.Join(", ", Rows(vs, "datacenters").Select(d => Str(d, "name")).OfType<string>())),
            (o.Collector == "rvtools" ? "Stand des Exports" : "Abgefragt", DateTimeText(o.CollectedAt)),
            ("Quelle", o.Collector == "rvtools" ? $"RVTools-Export {SourceFile(o)}" + (Str(vs["source"], "rvtoolsVersion") is { } v ? $" (RVTools {v})" : "") : null));
        if (o.Collector == "rvtools")
            s.Note("Aus einem RVTools-Export übernommen, nicht live gelesen: Der Stand ist der des Exports.");
        if (Bool(vs, "truncated") == true)
            s.Note("Sehr große Umgebung: Es wurde nur ein Teil der Objekte gelesen (siehe Hinweise zur Abfrage).");

        var hints = VsphereHints(vs, date).ToList();
        if (hints.Count > 0) s.Note("Auffällig: " + string.Join("; ", hints) + ".");

        AddIfFilled(s, "Cluster", sub => sub.Table(["Cluster", "Hosts", "HA", "DRS", "Zustand"],
            Rows(vs, "clusters").Select(c => (IReadOnlyList<string>)
            [
                Str(c, "name") ?? "", Num(c, "numHosts")?.ToString("0", De) ?? Rows(c, "hosts").Count().ToString(De),
                YesNo(Bool(c, "ha")), Bool(c, "drs") == true && Str(c, "drsBehavior") is { } mode ? $"ja ({mode})" : YesNo(Bool(c, "drs")),
                StatusColor(Str(c, "overallStatus")),
            ])));

        AddIfFilled(s, "Hosts", sub => sub.Table(["Host", "Cluster", "Hersteller / Modell", "Seriennummer", "CPU", "RAM", "ESXi", "Zustand"],
            Rows(vs, "hosts").OrderBy(h => Str(h, "name"), StringComparer.OrdinalIgnoreCase).Select(h => (IReadOnlyList<string>)
            [
                Str(h, "name") ?? "", Str(h, "cluster") ?? "",
                string.Join(" ", new[] { Str(h, "vendor"), Str(h, "model") }.Where(x => !string.IsNullOrWhiteSpace(x))),
                Str(h, "serviceTag") ?? Str(h, "serialNumber") ?? "",
                CpuText(h),
                Bytes(Num(h, "memoryBytes")),
                string.Join(" ", new[] { Str(h, "version"), Str(h, "build") is { } b ? $"(Build {b})" : null }.Where(x => x is not null)),
                HostState(h),
            ])));

        AddIfFilled(s, "Datastores", sub => sub.Table(["Datastore", "Typ", "Kapazität", "Frei", "Frei %", "Hosts"],
            Rows(vs, "datastores").OrderBy(d => Str(d, "name"), StringComparer.OrdinalIgnoreCase).Select(d => (IReadOnlyList<string>)
            [
                Str(d, "name") ?? "", Str(d, "type") ?? "", Bytes(Num(d, "capacityBytes")), Bytes(Num(d, "freeBytes")),
                Percent(Num(d, "freeBytes"), Num(d, "capacityBytes")), Rows(d, "hosts").Count().ToString(De),
            ])));

        AddIfFilled(s, "Netzwerk", sub =>
        {
            sub.Table(["Netzwerk", "Art", "VLAN"], Rows(vs, "networks")
                .Where(n => !(Str(n, "name") ?? "").Contains("-DVUplinks-", StringComparison.Ordinal))
                .OrderBy(n => Str(n, "name"), StringComparer.OrdinalIgnoreCase)
                .Select(n => (IReadOnlyList<string>)[Str(n, "name") ?? "", Str(n, "type") ?? "", Str(n, "vlan") ?? ""]), caption: "Netzwerke für VMs");
            sub.Table(["Host", "vSwitch", "Uplinks", "Portgruppen", "MTU"], Rows(vs, "hosts").SelectMany(h => Rows(h, "vswitches").Select(v => (IReadOnlyList<string>)
            [
                Str(h, "name") ?? "", Str(v, "name") ?? "", Join(v, "uplinks"), Join(v, "portgroups"), Num(v, "mtu")?.ToString("0", De) ?? "",
            ])), caption: "Standard-vSwitches");
            sub.Table(["Host", "Adapter", "Portgruppe", "IP-Adresse", "Maske", "MTU"], Rows(vs, "hosts").SelectMany(h => Rows(h, "vmkernel").Select(v => (IReadOnlyList<string>)
            [
                Str(h, "name") ?? "", Str(v, "device") ?? "", Str(v, "portgroup") ?? "",
                Bool(v, "dhcp") == true ? "DHCP" : Str(v, "ip") ?? "", Str(v, "mask") ?? "", Num(v, "mtu")?.ToString("0", De) ?? "",
            ])), caption: "VMkernel-Adapter (Verwaltung, vMotion, Speicher)");
        });

        AddIfFilled(s, "Virtuelle Maschinen", sub => sub.Table(["VM", "Zustand", "Host", "Gastbetriebssystem", "vCPU", "RAM", "Belegt", "IP-Adresse", "VMware Tools", "Windows-Server"],
            Rows(vs, "vms").OrderBy(v => Str(v, "name"), StringComparer.OrdinalIgnoreCase).Select(v => (IReadOnlyList<string>)
            [
                Str(v, "name") ?? "", Bool(v, "template") == true ? "Vorlage" : PowerText(Str(v, "powerState")), Str(v, "host") ?? "",
                Str(v, "guestOsRunning") ?? Str(v, "guestOs") ?? "", Num(v, "vcpu")?.ToString("0", De) ?? "",
                Num(v, "memoryMb") is { } mb ? Bytes(mb * 1024 * 1024) : "", Bytes(Num(v, "committedBytes")),
                Str(v, "ip") ?? Rows(v, "ips").Select(i => i.ToString()).FirstOrDefault() ?? "",
                Bool(v, "template") == true ? "" : ToolsText(Str(v, "toolsStatus")), WindowsServerOf(v, windows) ?? "",
            ])));

        AddIfFilled(s, "Snapshots", sub => sub.Table(["VM", "Snapshot", "Erstellt", "Alter", "Beschreibung"],
            Rows(vs, "vms").SelectMany(v => Rows(v, "snapshots").Select(sn => (Vm: v, Snapshot: sn)))
                .OrderBy(x => Date(x.Snapshot, "created") ?? DateTimeOffset.MaxValue)
                .Select(x => (IReadOnlyList<string>)
                [
                    Str(x.Vm, "name") ?? "", Str(x.Snapshot, "name") ?? "", DateTimeText(Date(x.Snapshot, "created")),
                    // Alter zum Stand der Quelle (bei einem Export dessen Datum), wie bei Hyper-V-Checkpoints.
                    Date(x.Snapshot, "created") is { } created ? AgeText(o.CollectedAt - created) : "", Str(x.Snapshot, "description") ?? "",
                ])));

        // Notizen sind Freitext aus vSphere (z. B. Ansprechpartner, Zweck); sie stehen hier, wie sie dort gepflegt sind.
        AddIfFilled(s, "Notizen zu VMs", sub => sub.Table(["VM", "Notiz"],
            Rows(vs, "vms").Where(v => !string.IsNullOrWhiteSpace(Str(v, "annotation")))
                .OrderBy(v => Str(v, "name"), StringComparer.OrdinalIgnoreCase)
                .Select(v => (IReadOnlyList<string>)[Str(v, "name") ?? "", Str(v, "annotation")!.Trim()])));

        AddIfFilled(s, "Lizenzen", sub => sub.Table(["Lizenz", "Schlüssel (Ende)", "Verwendet", "Gesamt", "Einheit", "Ablauf"],
            // Auch Lizenzen ohne lesbaren Schlüssel (Testmodus, kurze Schlüssel), damit Name und Ablauf nicht fehlen.
            Rows(vs, "licenses").Where(l => LicenseName(l) is not null || Str(l, "keyEnd") is not null).Select(l => (IReadOnlyList<string>)
            [
                LicenseName(l) ?? "", Str(l, "keyEnd") ?? "", Num(l, "used")?.ToString("0", De) ?? "",
                Num(l, "total") is 0 ? "unbegrenzt" : Num(l, "total")?.ToString("0", De) ?? "", Str(l, "costUnit") ?? "",
                Date(l, "expiration") is { } e ? DateText(e) : "",
            ])));
    }

    /// <summary>Nur eindeutige Fälle; keine Schwellen, die der Techniker anders sähe (z. B. Alter von Snapshots).</summary>
    private static IEnumerable<string> VsphereHints(JsonNode vs, DateTimeOffset date)
    {
        foreach (var h in Rows(vs, "hosts"))
        {
            var state = Str(h, "connectionState");
            if (state is { Length: > 0 } && state != "connected") yield return $"Host {Str(h, "name")} {HostState(h)}";
            else if (Bool(h, "maintenance") == true) yield return $"Host {Str(h, "name")} im Wartungsmodus";
        }
        foreach (var c in Rows(vs, "clusters").Where(c => Bool(c, "ha") == false))
            yield return $"HA im Cluster {Str(c, "name")} ausgeschaltet";
        var noTools = Rows(vs, "vms")
            .Where(v => Bool(v, "template") != true && Str(v, "powerState") == "poweredOn" && Str(v, "toolsStatus") is "toolsNotInstalled" or "toolsNotRunning")
            .Select(v => Str(v, "name")).ToList();
        if (noTools.Count > 0) yield return $"VMware Tools fehlen oder laufen nicht: {string.Join(", ", noTools)}";
        foreach (var d in Rows(vs, "datastores"))
        {
            if (Bool(d, "accessible") == false) yield return $"Datastore {Str(d, "name")} nicht erreichbar";
            else if (IsLow(Num(d, "freeBytes"), Num(d, "capacityBytes"))) yield return $"Datastore {Str(d, "name")}: weniger als {LowFreePercent:0} % frei";
        }
        foreach (var l in Rows(vs, "licenses"))
            if (Date(l, "expiration") is { } e && e < date) yield return $"Lizenz {LicenseName(l) ?? Str(l, "keyEnd") ?? "?"} abgelaufen am {DateText(e)}";
    }

    /// <summary>
    /// Zuordnung über den Gastnamen oder eine IP-Adresse des Gasts. Kurzname nur, wenn eine Seite keinen Domänenteil
    /// hat (web01.a.local und web01.b.local sind verschiedene Rechner).
    /// </summary>
    private static string? WindowsServerOf(JsonNode vm, IReadOnlyList<CollectorOutput> windows) =>
        WindowsServerOf(Str(vm, "guestHostName"), Rows(vm, "ips").Select(i => i.ToString()).Append(Str(vm, "ip")), windows);

    /// <summary>Gelesener Windows-Server zu einer VM (vSphere, Proxmox): über den Gastnamen oder eine IP-Adresse.</summary>
    private static string? WindowsServerOf(string? guestName, IEnumerable<string?> ips, IReadOnlyList<CollectorOutput> windows)
    {
        var guest = guestName?.Trim();
        var known = ips.Where(i => !string.IsNullOrEmpty(i)).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var w in windows)
        {
            var name = Name(w);
            if (guest is { Length: > 0 } && SameHostName(guest, name)) return name;
            if (known.Contains(w.Target)) return name;
        }
        return null;
    }

    private static string? LicenseName(JsonNode l) => Str(l, "name") ?? Str(l, "edition");

    private static string CpuText(JsonNode h)
    {
        var model = Str(h, "cpuModel");
        if (Num(h, "cpuSockets") is not ({ } sockets and > 0)) return model ?? "";
        var cores = Num(h, "cpuCores") is { } c ? $" × {c / sockets:0} Kerne" : " Sockel";
        return $"{sockets:0}{cores}{(model is null ? "" : ", " + model)}";
    }

    private static string HostState(JsonNode h) => Str(h, "connectionState") switch
    {
        // RVTools-Exporte kennen keinen Verbindungszustand, wohl aber den Wartungsmodus.
        null when Bool(h, "maintenance") == true => "Wartungsmodus",
        "connected" => Bool(h, "maintenance") == true ? "Wartungsmodus" : "verbunden",
        "disconnected" => "getrennt",
        "notResponding" => "reagiert nicht",
        var s => s ?? "",
    };

    private static string PowerText(string? state) => state switch
    {
        "poweredOn" => "ein",
        "poweredOff" => "aus",
        "suspended" => "angehalten",
        _ => state ?? "",
    };

    private static string ToolsText(string? status) => status switch
    {
        "toolsOk" => "aktuell",
        "toolsOld" => "veraltet",
        "toolsNotRunning" => "läuft nicht",
        "toolsNotInstalled" => "nicht installiert",
        _ => status ?? "",
    };

    private static string StatusColor(string? status) => status switch
    {
        "green" => "OK",
        "yellow" => "Warnung",
        "red" => "Fehler",
        "gray" => "unbekannt",
        _ => status ?? "",
    };

    private static string AgeText(TimeSpan age) => age.TotalDays switch
    {
        < 1 => "unter 1 Tag",
        < 2 => "1 Tag",
        var d => $"{Math.Floor(d):0} Tage",
    };
}
