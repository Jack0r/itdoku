using System.Text.Json.Nodes;
using ItDoku.Core;
using ItDoku.Core.Model;
using static ItDoku.Report.Fmt;

namespace ItDoku.Report;

/// <summary>Linux systems chapter (SSH, fixed script): overview and one section per system.</summary>
public static partial class DocumentBuilder
{
    /// <summary>At most this many pending updates listed individually per system; the count is always there.</summary>
    internal const int MaxListedUpdates = 50;

    private static Section? LinuxSection(IReadOnlyList<CollectorOutput> outputs)
    {
        var all = outputs.Where(o => o.Collector == "linux").ToList();
        if (all.Count == 0) return null;
        var read = all.Where(o => o.Data["linux"] is JsonObject).OrderBy(LinuxName, StringComparer.OrdinalIgnoreCase).ToList();
        var section = new Section(Tr("Linux systems"));
        section.Paragraph(read.Count == 0
            ? Tr("Linux could not be read on any system (see query notes).")
            : Tr($"{read.Count} Linux systems were read via SSH with a fixed, read-only script.{(read.Any(o => Bool(o.Data["linux"], "sudo") == true) ? Tr(" Some read commands ran with \"sudo -n\".") : Tr(" Without sudo: information that only root may read is missing."))}"));
        if (read.Count > 0)
            section.Table(["System", "Distribution", "Kernel", Tr("Type"), "CPU / RAM", Tr("Last boot"), Tr("Updates (security)"), Tr("Restart pending")],
                read.Select(o =>
                {
                    var l = o.Data["linux"]!;
                    var updates = Rows(l["packages"], "updates").ToList();
                    return (IReadOnlyList<string>)
                    [
                        LinuxName(o), Str(l["os"], "name") ?? "", Str(l["os"], "kernel") ?? "", LinuxType(l),
                        $"{Num(l["hardware"], "cpus")?.ToString("0", Texts.Culture) ?? "?"} vCPU / {Bytes(Num(l["hardware"], "memoryBytes"))}",
                        DateText(Date(l["host"], "bootTime")),
                        UpdatesText(l, updates),
                        YesNo(Bool(l["packages"], "rebootRequired")),
                    ];
                }));
        foreach (var o in read) section.Subsections.Add(LinuxServerSection(o));

        var messages = all.Where(o => o.Errors.Count + o.Warnings.Count > 0).ToList();
        if (messages.Count > 0)
            section.Sub(Tr("Query notes")).Table(["System", Tr("Note")],
                messages.Select(o => (IReadOnlyList<string>)[o.HostName ?? o.Target, string.Join("; ", o.Errors.Concat(o.Warnings).Select(Shorten))]));
        return section;
    }

    /// <summary>Error texts can come from the server (reason for the connection abort): truncated.</summary>
    private static string Shorten(string text) => TextLimit.Shorten(text, 300);

    internal static string LinuxName(CollectorOutput o) =>
        Str(Field(o.Data["linux"], "host"), "fqdn") ?? Str(Field(o.Data["linux"], "host"), "hostname") ?? o.HostName ?? o.Target;

    private static string LinuxType(JsonNode l) => (Str(l["host"], "virtualization"), Bool(l["host"], "physical")) switch
    {
        ({ } v, _) => Tr($"virtual ({v})"),
        (null, true) => Tr("physical"),
        _ => Tr("unknown"),
    };

    private static bool Privileged(JsonNode l) => Bool(l, "sudo") == true || Bool(l, "root") == true;

    /// <summary>
    /// Updates only from the package cache. apt (dpkg) reads it without root and knows security sources; dnf/yum (rpm) only with
    /// root, and their sources are not named after security (baseos/appstream). The script does not read other package managers.
    /// </summary>
    private static string UpdatesText(JsonNode l, List<JsonNode> updates)
    {
        var manager = Str(l["packages"], "manager");
        if (manager == "rpm" && !Privileged(l)) return Tr("unknown (only with sudo)");
        if (manager is not ("dpkg" or "rpm")) return Tr("unknown");
        if (updates.Count == 0) return Tr("none");
        return manager == "dpkg" ? $"{updates.Count} ({updates.Count(u => Bool(u, "security") == true)})" : Tr($"{updates.Count} (security unknown)");
    }

    private static Section LinuxServerSection(CollectorOutput o)
    {
        var l = o.Data["linux"]!;
        var os = l["os"];
        var host = l["host"];
        var hw = l["hardware"];
        var s = new Section(LinuxName(o)) { Key = SectionKeys.Output(o) };
        s.KeyValues(
            ("Distribution", Str(os, "name")),
            ("Kernel", $"{Str(os, "kernel")} {Str(os, "arch")}".Trim()),
            ("Hostname", Str(host, "fqdn") ?? Str(host, "hostname")),
            (Tr("Type"), LinuxType(l)),
            (Tr("Manufacturer / model"), $"{Str(hw, "vendor")} {Str(hw, "model")}".Trim()),
            (Tr("Serial number"), Str(hw, "serial") ?? (Privileged(l) ? null : Tr("readable only with sudo"))),
            ("BIOS", $"{Str(hw, "biosVendor")} {Str(hw, "biosVersion")} {Str(hw, "biosDate")}".Trim()),
            (Tr("Processor"), Str(hw, "cpuModel") is { } cpu ? Tr($"{cpu} ({Num(hw, "cpus")?.ToString("0", Texts.Culture)} logical CPUs)") : null),
            (Tr("Memory"), Bytes(Num(hw, "memoryBytes"))),
            (Tr("Swap"), Num(hw, "swapBytes") is > 0 ? Bytes(Num(hw, "swapBytes")) : Tr("none")),
            (Tr("Time zone"), Str(host, "timezone")),
            (Tr("Time synchronized"), YesNo(Bool(host, "ntpSynchronized"))),
            (Tr("Last boot"), DateTimeText(Date(host, "bootTime"))),
            (Tr("Packages"), Num(l["packages"], "count") is { } n ? $"{n.ToString("0", Texts.Culture)} ({Str(l["packages"], "manager")})" : null),
            (Tr("Reboot pending"), YesNo(Bool(l["packages"], "rebootRequired"))),
            (Tr("Read with"), (Bool(l, "root") == true ? "root" : Tr("User account")) + (Bool(l, "sudo") == true ? ", sudo -n" : "")),
            (Tr("Queried"), DateTimeText(o.CollectedAt)));

        var hints = LinuxHints(l).ToList();
        if (hints.Count > 0) s.Note(Tr($"Notable: {string.Join("; ", hints)}."));

        AddIfFilled(s, Tr("File systems"), sub => sub.Table([Tr("Mount point"), Tr("Type"), Tr("Source"), Tr("Size"), Tr("Free"), Tr("Free %")],
            Rows(l, "filesystems").Select(f => (IReadOnlyList<string>)
            [
                Str(f, "mount") ?? "", Str(f, "type") ?? "", Str(f, "source") ?? "", Bytes(Num(f, "sizeBytes")), Bytes(Num(f, "freeBytes")),
                Percent(Num(f, "freeBytes"), Num(f, "sizeBytes")),
            ])));
        AddIfFilled(s, Tr("Disks"), sub => sub.Table(["Name", Tr("Size"), Tr("Model"), Tr("Kind")],
            Rows(l, "disks").Select(d => (IReadOnlyList<string>)
            [
                Str(d, "name") ?? "", Bytes(Num(d, "sizeBytes")), Str(d, "model") ?? "",
                Bool(d, "rotational") switch { true => "HDD", false => "SSD/NVMe", _ => "" },
            ])));
        AddIfFilled(s, "Software-RAID", sub => sub.Table(["Name", "RAID", Tr("State"), Tr("Members"), Tr("Degraded")],
            Rows(l, "raid").Select(r => (IReadOnlyList<string>)
                [Str(r, "name") ?? "", Str(r, "level") ?? "", Str(r, "state") ?? "", Str(r, "members") ?? "", YesNo(Bool(r, "degraded"))])));
        AddIfFilled(s, "LVM", sub => sub.Table([Tr("Volume group"), Tr("Logical volume"), Tr("Size")],
            Rows(l, "lvm").Select(v => (IReadOnlyList<string>)[Str(v, "vg") ?? "", Str(v, "lv") ?? "", Bytes(Num(v, "sizeBytes"))])));

        var gateways = Rows(l, "routes").Where(r => Str(r, "destination") == "default").Select(r => Str(r, "gateway")).OfType<string>().ToList();
        AddIfFilled(s, Tr("Network"), net =>
        {
            net.KeyValues(
                (Tr("Default gateway"), string.Join(", ", gateways)),
                (Tr("DNS server"), Join(l["dns"], "servers")),
                (Tr("DNS suffix"), Join(l["dns"], "search")));
            // As in the maps, without container and VM bridges (docker0, veth…); their number is stated alongside.
            var all = Rows(l, "interfaces").ToList();
            var shown = NetworkMap.LinuxInterfaces(l).ToList();
            net.Table([Tr("Interface"), "MAC", "Status", Tr("Addresses"), "MTU"],
                shown.Select(i => (IReadOnlyList<string>)
                    [Str(i, "name") ?? "", Str(i, "mac") ?? "", Str(i, "state") ?? "", Join(i, "addresses"), Num(i, "mtu")?.ToString("0", Texts.Culture) ?? ""]));
            if (all.Count > shown.Count) net.Paragraph(Tr($"Plus {all.Count - shown.Count} internal interfaces of containers and VMs "
                                                          + $"(not listed)."));
        });
        AddIfFilled(s, Tr("LLDP neighbors"), sub => sub.Table([Tr("Interface"), Tr("Neighbor"), "Port", Tr("Port description"), Tr("Management IP")],
            Rows(l, "lldp").Select(n => (IReadOnlyList<string>)
            [
                Str(n, "interface") ?? "", Str(n, "name") ?? Str(n, "chassisMac") ?? "", Str(n, "port") ?? "", Str(n, "portDescription") ?? "",
                Str(n, "managementIp") ?? "",
            ])));
        AddIfFilled(s, Tr("Open ports"), sub => sub.Table([Tr("Protocol"), Tr("Address"), "Port"],
            Rows(l, "listening").OrderBy(p => Num(p, "port")).ThenBy(p => Str(p, "protocol"), StringComparer.Ordinal)
                .Select(p => (IReadOnlyList<string>)[Str(p, "protocol") ?? "", Str(p, "address") ?? "", Num(p, "port")?.ToString("0", Texts.Culture) ?? ""])));

        var services = l["services"];
        if (Rows(services, "running").Any() || Rows(services, "failed").Any())
        {
            var sub = s.Sub(Tr("Services"));
            sub.Paragraph(Tr($"{Rows(services, "running").Count()} services are running, {Rows(services, "enabled").Count()} are "
                             + $"enabled at startup."));
            if (Rows(services, "failed").Any())
                sub.Table([Tr("Failed"), Tr("Description")],
                    Rows(services, "failed").Select(u => (IReadOnlyList<string>)[Str(u, "unit") ?? "", Str(u, "description") ?? ""]));
            sub.Table([Tr("Running service"), Tr("Description")],
                Rows(services, "running").Select(u => (IReadOnlyList<string>)[Str(u, "unit") ?? "", Str(u, "description") ?? ""]));
        }

        var security = l["security"];
        var fw = l["firewall"];
        var sec = s.Sub(Tr("Security"));
        sec.KeyValues(
            (Tr("Firewall service active"), Rows(fw, "active").Any() ? Join(fw, "active") : Tr("none detected")),
            ("SELinux", Str(security, "selinux")),
            ("AppArmor", YesNo(Bool(security, "apparmor"))),
            (Tr("SSH: root login"), SshdValue(security, "permitRootLogin")),
            (Tr("SSH: password login"), SshdValue(security, "passwordAuthentication")),
            (Tr("Administrators (sudo/wheel)"), string.Join("; ", Rows(l, "admins").Select(a => $"{Str(a, "group")}: {Join(a, "members")}"))));
        if (Rows(fw, "rules").Any())
            sec.Table([Tr("Firewall (excerpt)")], Rows(fw, "rules").Select(r => (IReadOnlyList<string>)[r.ToString()]));

        AddIfFilled(s, Tr("Users with a login shell"), sub => sub.Table([Tr("User"), "UID", "Home", "Shell"],
            Rows(l, "users").Select(u => (IReadOnlyList<string>)
                [Str(u, "name") ?? "", Num(u, "uid")?.ToString("0", Texts.Culture) ?? "", Str(u, "home") ?? "", Str(u, "shell") ?? ""])));
        if (Rows(l, "cron").Any() || Rows(l, "timers").Any())
        {
            var sub = s.Sub(Tr("Scheduled tasks"));
            sub.Paragraph(Tr("Cron with schedule and program; arguments are not included (they can contain passwords)."));
            if (Rows(l, "cron").Any())
                sub.Table([Tr("Source"), Tr("Schedule"), Tr("User"), Tr("Program")],
                    Rows(l, "cron").Select(c => (IReadOnlyList<string>)[Str(c, "source") ?? "", Str(c, "schedule") ?? "", Str(c, "user") ?? "", Str(c, "program") ?? ""]));
            if (Rows(l, "timers").Any())
                sub.Table([Tr("systemd timer"), Tr("Starts")],
                    Rows(l, "timers").Select(t => (IReadOnlyList<string>)[Str(t, "timer") ?? "", Str(t, "activates") ?? ""]));
        }
        AddIfFilled(s, "Container", sub => sub.Table([Tr("Runtime"), "Name", "Image", "Status"],
            Rows(l, "containers").Select(c => (IReadOnlyList<string>)[Str(c, "runtime") ?? "", Str(c, "name") ?? "", Str(c, "image") ?? "", Str(c, "status") ?? ""])));

        var updates = Rows(l["packages"], "updates").ToList();
        if (updates.Count > 0)
        {
            var sub = s.Sub(Tr("Pending updates"));
            sub.Paragraph(Tr($"{updates.Count} packages according to the server's package cache (not reloaded; how current it is "
                             + $"depends on when the server last checked for updates){(updates.Count > MaxListedUpdates ? Tr($", the first {MaxListedUpdates} with security updates first") : "")}."));
            sub.Table([Tr("Package"), "Version", Tr("Source"), Tr("Security")],
                updates.OrderByDescending(u => Bool(u, "security") == true).ThenBy(u => Str(u, "name"), StringComparer.Ordinal).Take(MaxListedUpdates)
                    .Select(u => (IReadOnlyList<string>)[Str(u, "name") ?? "", Str(u, "version") ?? "", Str(u, "source") ?? "", YesNo(Bool(u, "security"))]));
        }
        return s;
    }

    /// <summary>Value from sshd_config (first occurrence, drop-ins first; Match blocks not considered).</summary>
    private static string SshdValue(JsonNode? security, string key) =>
        Str(security, key) ?? (Bool(security, "sshdConfigReadable") == false ? Tr("not readable (only with sudo)") : Tr("not set (distribution default)"));

    private static IEnumerable<string> LinuxHints(JsonNode l)
    {
        var failed = Rows(l["services"], "failed").Count();
        if (failed > 0) yield return failed == 1 ? Tr("1 failed service") : Tr($"{failed} failed services");
        var security = Rows(l["packages"], "updates").Count(u => Bool(u, "security") == true);
        if (security > 0) yield return security == 1 ? Tr("1 pending security update") : Tr($"{security} pending security updates");
        if (Bool(l["packages"], "rebootRequired") == true) yield return Tr("Reboot pending");
        foreach (var f in Rows(l, "filesystems").Where(f => IsLow(Num(f, "freeBytes"), Num(f, "sizeBytes"))))
            yield return Tr($"low space on {Str(f, "mount")} ({Percent(Num(f, "freeBytes"), Num(f, "sizeBytes"))} free)");
        foreach (var r in Rows(l, "raid").Where(r => Bool(r, "degraded") == true)) yield return Tr($"Software RAID {Str(r, "name")} degraded");
        if (string.Equals(Str(l["security"], "permitRootLogin"), "yes", StringComparison.OrdinalIgnoreCase))
            yield return string.Equals(Str(l["security"], "passwordAuthentication"), "no", StringComparison.OrdinalIgnoreCase)
                ? Tr("SSH allows root login (key only)")
                : Tr("SSH allows root login");
        if (Bool(l["host"], "ntpSynchronized") == false) yield return Tr("Clock not synchronized");
    }
}
