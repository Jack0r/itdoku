using System.Text.Json.Nodes;
using ItDoku.Core.Model;
using static ItDoku.Report.Fmt;

namespace ItDoku.Report;

/// <summary>Virtualization chapter, from vCenter, directly read ESXi hosts and RVTools exports.</summary>
public static partial class DocumentBuilder
{
    /// <summary>
    /// Which vSphere sources apply (one place for chapter and findings): live read takes precedence over the export of the same
    /// environment (the export is older and may be outdated); of several exports of the same environment (even under a
    /// different name, e.g. address instead of DNS name) the newest applies.
    /// </summary>
    internal static (List<CollectorOutput> Read, List<(CollectorOutput Export, string Reason)> Replaced) VsphereSources(IEnumerable<CollectorOutput> outputs)
    {
        var all = outputs.Where(o => o.Collector is "vcenter" or "esxi" or "rvtools").ToList();
        // Read means: the inventory arrived (the service description alone is already there right after logon).
        var live = all.Where(o => o.Collector != "rvtools" && Field(o.Data["vsphere"], "hosts") is not null).ToList();
        var exports = all.Where(o => o.Collector == "rvtools" && Field(o.Data["vsphere"], "hosts") is not null).ToList();
        var replaced = new List<(CollectorOutput Export, string Reason)>();
        var keptExports = new List<CollectorOutput>();
        foreach (var e in exports.OrderByDescending(e => e.CollectedAt))
        {
            if (live.Any(l => SameVsphere(l, e))) replaced.Add((e, Tr("because the same environment was read live")));
            else if (keptExports.FirstOrDefault(k => SameVsphere(k, e)) is { } newer)
                replaced.Add((e, Tr($"because there is a newer export of the same environment ({SourceFile(newer)})")));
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
        var section = new Section(Tr("Virtualization (VMware vSphere)"));
        var (read, replaced) = VsphereSources(all);
        var vcenters = read.Count(o => o.Collector == "vcenter");
        var esxi = read.Count(o => o.Collector == "esxi");
        var imported = read.Count(o => o.Collector == "rvtools");
        if (read.Count == 0)
        {
            section.Paragraph((all.Any(o => o.Collector != "rvtools"), all.Any(o => o.Collector == "rvtools")) switch
            {
                (true, true) => Tr("Virtualization could not be read: neither from a vCenter or ESXi host nor from an RVTools export."),
                (_, true) => Tr("Virtualization could not be taken from any RVTools export."),
                _ => Tr("Virtualization could not be read from any vCenter or ESXi host."),
            });
        }
        else
            section.Paragraph(ReadText(new[]
            {
                vcenters switch { 0 => null, 1 => "1 vCenter", _ => $"{vcenters} vCenter" },
                esxi switch { 0 => null, 1 => Tr("1 ESXi host directly"), _ => Tr($"{esxi} ESXi hosts directly") },
                imported switch { 0 => null, 1 => Tr("1 environment from an RVTools export"), _ => Tr($"{imported} environments from RVTools exports") },
            }.OfType<string>()));
        foreach (var (e, reason) in replaced)
            section.Paragraph(Tr($"The RVTools export of {e.Target} ({SourceFile(e)}) was not imported, {reason}."));

        foreach (var o in read) AddVsphereSource(section.Sub(SourceTitle(o)), o, windows, date);

        var messages = all.Where(o => o.Errors.Count + o.Warnings.Count > 0).ToList();
        if (messages.Count > 0)
            section.Sub(Tr("Query notes")).Table(["System", Tr("Note")],
                messages.Select(o => (IReadOnlyList<string>)[o.HostName ?? o.Target, string.Join("; ", o.Errors.Concat(o.Warnings))]));
        return section;
    }

    private static string SourceTitle(CollectorOutput o) => o.Collector switch
    {
        "vcenter" => "vCenter " + (o.HostName ?? o.Target),
        "esxi" => "ESXi " + (o.HostName ?? o.Target),
        _ => Tr($"{o.Target} (RVTools export dated {DateText(o.CollectedAt)})"),
    };

    private static string SourceFile(CollectorOutput o) => Str(Field(o.Data["vsphere"], "source"), "file") ?? "RVTools";

    /// <summary>
    /// Two sources describe the same environment: same instance UUID of the vCenter, otherwise same name (RVTools names the
    /// server as it was entered during the export: name or address).
    /// </summary>
    private static bool SameVsphere(CollectorOutput a, CollectorOutput b)
    {
        var ua = Str(Field(a.Data["vsphere"], "about"), "instanceUuid");
        var ub = Str(Field(b.Data["vsphere"], "about"), "instanceUuid");
        if (!string.IsNullOrWhiteSpace(ua) && !string.IsNullOrWhiteSpace(ub)) return string.Equals(ua, ub, StringComparison.OrdinalIgnoreCase);
        return new[] { a.Target, a.HostName }.Any(x => x is not null && new[] { b.Target, b.HostName }.Any(y => y is not null && SameHostName(x, y)));
    }

    /// <summary>Same computer name; short name only if one side has no domain part (web01.a.local ≠ web01.b.local).</summary>
    internal static bool SameHostName(string a, string b)
    {
        a = a.Trim().TrimEnd('.');
        b = b.Trim().TrimEnd('.');
        if (a.Length == 0 || b.Length == 0) return false;
        if (string.Equals(a, b, StringComparison.OrdinalIgnoreCase)) return true;
        // Compare addresses only in full (10.0.0.5 has no "short name" 10).
        if (System.Net.IPAddress.TryParse(a, out _) || System.Net.IPAddress.TryParse(b, out _)) return false;
        return (!a.Contains('.') || !b.Contains('.')) && string.Equals(a.Split('.')[0], b.Split('.')[0], StringComparison.OrdinalIgnoreCase);
    }

    private static void AddVsphereSource(Section s, CollectorOutput o, IReadOnlyList<CollectorOutput> windows, DateTimeOffset date)
    {
        var vs = o.Data["vsphere"]!;
        var about = vs["about"];
        s.KeyValues(
            (Tr("Product"), Str(about, "fullName")),
            ("Version", string.Join(" ", new[] { Str(about, "version"), Str(about, "build") is { } b ? $"(Build {b})" : null }.Where(x => x is not null))),
            (Tr("Address"), o.Target),
            (Tr("Instance UUID"), Str(about, "instanceUuid")),
            (Tr("Datacenters"), string.Join(", ", Rows(vs, "datacenters").Select(d => Str(d, "name")).OfType<string>())),
            (o.Collector == "rvtools" ? Tr("Export date") : Tr("Queried"), DateTimeText(o.CollectedAt)),
            (Tr("Source"), o.Collector == "rvtools" ? $"{Tr("RVTools export")} {SourceFile(o)}" + (Str(vs["source"], "rvtoolsVersion") is { } v ? $" (RVTools {v})" : "") : null));
        if (o.Collector == "rvtools")
            s.Note(Tr("Imported from an RVTools export, not read live: the state is that of the export."));
        if (Bool(vs, "truncated") == true)
            s.Note(Tr("Very large environment: only some of the objects were read (see notes on the query)."));

        var hints = VsphereHints(vs, date).ToList();
        if (hints.Count > 0) s.Note(Tr($"Notable: {string.Join("; ", hints)}."));

        AddIfFilled(s, "Cluster", sub => sub.Table(["Cluster", "Hosts", "HA", "DRS", Tr("State")],
            Rows(vs, "clusters").Select(c => (IReadOnlyList<string>)
            [
                Str(c, "name") ?? "", Num(c, "numHosts")?.ToString("0", Texts.Culture) ?? Rows(c, "hosts").Count().ToString(Texts.Culture),
                YesNo(Bool(c, "ha")), Bool(c, "drs") == true && Str(c, "drsBehavior") is { } mode ? Tr($"yes ({mode})") : YesNo(Bool(c, "drs")),
                StatusColor(Str(c, "overallStatus")),
            ])));

        AddIfFilled(s, "Hosts", sub => sub.Table(["Host", "Cluster", Tr("Manufacturer / model"), Tr("Serial number"), "CPU", "RAM", "ESXi", Tr("State")],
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

        AddIfFilled(s, "Datastores", sub => sub.Table(["Datastore", Tr("Type"), Tr("Capacity"), Tr("Free"), Tr("Free %"), "Hosts"],
            Rows(vs, "datastores").OrderBy(d => Str(d, "name"), StringComparer.OrdinalIgnoreCase).Select(d => (IReadOnlyList<string>)
            [
                Str(d, "name") ?? "", Str(d, "type") ?? "", Bytes(Num(d, "capacityBytes")), Bytes(Num(d, "freeBytes")),
                Percent(Num(d, "freeBytes"), Num(d, "capacityBytes")), Rows(d, "hosts").Count().ToString(Texts.Culture),
            ])));

        AddIfFilled(s, Tr("Network"), sub =>
        {
            sub.Table([Tr("Network"), Tr("Kind"), "VLAN"], Rows(vs, "networks")
                .Where(n => !(Str(n, "name") ?? "").Contains("-DVUplinks-", StringComparison.Ordinal))
                .OrderBy(n => Str(n, "name"), StringComparer.OrdinalIgnoreCase)
                .Select(n => (IReadOnlyList<string>)[Str(n, "name") ?? "", Str(n, "type") ?? "", Str(n, "vlan") ?? ""]), caption: Tr("Networks for VMs"));
            sub.Table(["Host", "vSwitch", "Uplinks", Tr("Port groups"), "MTU"], Rows(vs, "hosts").SelectMany(h => Rows(h, "vswitches").Select(v => (IReadOnlyList<string>)
            [
                Str(h, "name") ?? "", Str(v, "name") ?? "", Join(v, "uplinks"), Join(v, "portgroups"), Num(v, "mtu")?.ToString("0", Texts.Culture) ?? "",
            ])), caption: Tr("Standard vSwitches"));
            sub.Table(["Host", "Adapter", Tr("Port group"), Tr("IP address"), Tr("Mask"), "MTU"], Rows(vs, "hosts").SelectMany(h => Rows(h, "vmkernel").Select(v => (IReadOnlyList<string>)
            [
                Str(h, "name") ?? "", Str(v, "device") ?? "", Str(v, "portgroup") ?? "",
                Bool(v, "dhcp") == true ? "DHCP" : Str(v, "ip") ?? "", Str(v, "mask") ?? "", Num(v, "mtu")?.ToString("0", Texts.Culture) ?? "",
            ])), caption: Tr("VMkernel adapters (management, vMotion, storage)"));
        });

        AddIfFilled(s, Tr("Virtual machines"), sub => sub.Table(["VM", Tr("State"), "Host", Tr("Guest operating system"), "vCPU", "RAM", Tr("Used"), Tr("IP address"), "VMware Tools", Tr("Windows servers")],
            Rows(vs, "vms").OrderBy(v => Str(v, "name"), StringComparer.OrdinalIgnoreCase).Select(v => (IReadOnlyList<string>)
            [
                Str(v, "name") ?? "", Bool(v, "template") == true ? Tr("Template") : PowerText(Str(v, "powerState")), Str(v, "host") ?? "",
                Str(v, "guestOsRunning") ?? Str(v, "guestOs") ?? "", Num(v, "vcpu")?.ToString("0", Texts.Culture) ?? "",
                Num(v, "memoryMb") is { } mb ? Bytes(mb * 1024 * 1024) : "", Bytes(Num(v, "committedBytes")),
                Str(v, "ip") ?? Rows(v, "ips").Select(i => i.ToString()).FirstOrDefault() ?? "",
                Bool(v, "template") == true ? "" : ToolsText(Str(v, "toolsStatus")), WindowsServerOf(v, windows) ?? "",
            ])));

        AddIfFilled(s, "Snapshots", sub => sub.Table(["VM", "Snapshot", Tr("Created"), Tr("Age"), Tr("Description")],
            Rows(vs, "vms").SelectMany(v => Rows(v, "snapshots").Select(sn => (Vm: v, Snapshot: sn)))
                .OrderBy(x => Date(x.Snapshot, "created") ?? DateTimeOffset.MaxValue)
                .Select(x => (IReadOnlyList<string>)
                [
                    Str(x.Vm, "name") ?? "", Str(x.Snapshot, "name") ?? "", DateTimeText(Date(x.Snapshot, "created")),
                    // Age relative to the date of the source (for an export its date), as with Hyper-V checkpoints.
                    Date(x.Snapshot, "created") is { } created ? AgeText(o.CollectedAt - created) : "", Str(x.Snapshot, "description") ?? "",
                ])));

        // Notes are free text from vSphere (e.g. contact person, purpose); they are shown here as maintained there.
        AddIfFilled(s, Tr("Notes on VMs"), sub => sub.Table(["VM", Tr("Note text")],
            Rows(vs, "vms").Where(v => !string.IsNullOrWhiteSpace(Str(v, "annotation")))
                .OrderBy(v => Str(v, "name"), StringComparer.OrdinalIgnoreCase)
                .Select(v => (IReadOnlyList<string>)[Str(v, "name") ?? "", Str(v, "annotation")!.Trim()])));

        AddIfFilled(s, Tr("Licenses"), sub => sub.Table([Tr("License"), Tr("Key (end)"), Tr("In use"), Tr("Total"), Tr("Unit"), Tr("Expiry")],
            // Also licenses without a readable key (evaluation mode, short keys), so that name and expiry are not missing.
            Rows(vs, "licenses").Where(l => LicenseName(l) is not null || Str(l, "keyEnd") is not null).Select(l => (IReadOnlyList<string>)
            [
                LicenseName(l) ?? "", Str(l, "keyEnd") ?? "", Num(l, "used")?.ToString("0", Texts.Culture) ?? "",
                Num(l, "total") is 0 ? Tr("unlimited") : Num(l, "total")?.ToString("0", Texts.Culture) ?? "", Str(l, "costUnit") ?? "",
                Date(l, "expiration") is { } e ? DateText(e) : "",
            ])));
    }

    /// <summary>Only unambiguous cases; no thresholds the technician would see differently (e.g. age of snapshots).</summary>
    private static IEnumerable<string> VsphereHints(JsonNode vs, DateTimeOffset date)
    {
        foreach (var h in Rows(vs, "hosts"))
        {
            var state = Str(h, "connectionState");
            if (state is { Length: > 0 } && state != "connected") yield return $"Host {Str(h, "name")} {HostState(h)}";
            else if (Bool(h, "maintenance") == true) yield return Tr($"Host {Str(h, "name")} in maintenance mode");
        }
        foreach (var c in Rows(vs, "clusters").Where(c => Bool(c, "ha") == false))
            yield return Tr($"HA disabled in cluster {Str(c, "name")}");
        var noTools = Rows(vs, "vms")
            .Where(v => Bool(v, "template") != true && Str(v, "powerState") == "poweredOn" && Str(v, "toolsStatus") is "toolsNotInstalled" or "toolsNotRunning")
            .Select(v => Str(v, "name")).ToList();
        if (noTools.Count > 0) yield return Tr($"VMware Tools missing or not running: {string.Join(", ", noTools)}");
        foreach (var d in Rows(vs, "datastores"))
        {
            if (Bool(d, "accessible") == false) yield return Tr($"Datastore {Str(d, "name")} not reachable");
            else if (IsLow(Num(d, "freeBytes"), Num(d, "capacityBytes"))) yield return Tr($"Datastore {Str(d, "name")}: less than {LowFreePercent:0}% "
                                                                         + $"free");
        }
        foreach (var l in Rows(vs, "licenses"))
            if (Date(l, "expiration") is { } e && e < date) yield return Tr($"License {LicenseName(l) ?? Str(l, "keyEnd") ?? "?"} "
                                                                         + $"expired on {DateText(e)}");
    }

    /// <summary>
    /// Assignment via the guest name or an IP address of the guest. Short name only if one side has no domain part
    /// (web01.a.local and web01.b.local are different machines).
    /// </summary>
    private static string? WindowsServerOf(JsonNode vm, IReadOnlyList<CollectorOutput> windows) =>
        WindowsServerOf(Str(vm, "guestHostName"), Rows(vm, "ips").Select(i => i.ToString()).Append(Str(vm, "ip")), windows);

    /// <summary>Read Windows server for a VM (vSphere, Proxmox): via the guest name or an IP address.</summary>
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
        var cores = Num(h, "cpuCores") is { } c ? Tr($" × {c / sockets:0} cores") : Tr(" sockets");
        return $"{sockets:0}{cores}{(model is null ? "" : ", " + model)}";
    }

    private static string HostState(JsonNode h) => Str(h, "connectionState") switch
    {
        // RVTools exports have no connection state, but they do have maintenance mode.
        null when Bool(h, "maintenance") == true => Tr("maintenance mode"),
        "connected" => Bool(h, "maintenance") == true ? Tr("maintenance mode") : Tr("connected"),
        "disconnected" => Tr("disconnected"),
        "notResponding" => Tr("unresponsive"),
        var s => s ?? "",
    };

    private static string PowerText(string? state) => state switch
    {
        "poweredOn" => Tr("on"),
        "poweredOff" => Tr("off"),
        "suspended" => Tr("paused"),
        _ => state ?? "",
    };

    private static string ToolsText(string? status) => status switch
    {
        "toolsOk" => Tr("up to date"),
        "toolsOld" => Tr("outdated"),
        "toolsNotRunning" => Tr("not running"),
        "toolsNotInstalled" => Tr("not installed"),
        _ => status ?? "",
    };

    private static string StatusColor(string? status) => status switch
    {
        "green" => "OK",
        "yellow" => Tr("Warning"),
        "red" => Tr("Error"),
        "gray" => Tr("unknown"),
        _ => status ?? "",
    };

    private static string AgeText(TimeSpan age) => age.TotalDays switch
    {
        < 1 => Tr("less than 1 day"),
        < 2 => Tr("1 day"),
        var d => Tr($"{Math.Floor(d):0} days"),
    };
}
