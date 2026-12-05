using System.Text.Json.Nodes;
using ItDoku.Core;
using ItDoku.Core.Model;
using static ItDoku.Report.Fmt;

namespace ItDoku.Report;

/// <summary>Kapitel Linux-Systeme (SSH, festes Skript): Übersicht und je System ein Abschnitt.</summary>
public static partial class DocumentBuilder
{
    /// <summary>Höchstens so viele ausstehende Updates je System einzeln; die Zahl steht immer da.</summary>
    internal const int MaxListedUpdates = 50;

    private static Section? LinuxSection(IReadOnlyList<CollectorOutput> outputs)
    {
        var all = outputs.Where(o => o.Collector == "linux").ToList();
        if (all.Count == 0) return null;
        var read = all.Where(o => o.Data["linux"] is JsonObject).OrderBy(LinuxName, StringComparer.OrdinalIgnoreCase).ToList();
        var section = new Section("Linux-Systeme");
        section.Paragraph(read.Count == 0
            ? "Linux konnte an keinem System gelesen werden (siehe Hinweise zur Abfrage)."
            : $"{read.Count} Linux-Systeme wurden per SSH mit einem festen, nur lesenden Skript ausgelesen."
              + (read.Any(o => Bool(o.Data["linux"], "sudo") == true) ? " Einzelne Lesebefehle liefen mit „sudo -n“." : " Ohne sudo: Angaben, die nur root lesen darf, fehlen."));
        if (read.Count > 0)
            section.Table(["System", "Distribution", "Kernel", "Typ", "CPU / RAM", "Letzter Start", "Updates (Sicherheit)", "Neustart offen"],
                read.Select(o =>
                {
                    var l = o.Data["linux"]!;
                    var updates = Rows(l["packages"], "updates").ToList();
                    return (IReadOnlyList<string>)
                    [
                        LinuxName(o), Str(l["os"], "name") ?? "", Str(l["os"], "kernel") ?? "", LinuxType(l),
                        $"{Num(l["hardware"], "cpus")?.ToString("0", De) ?? "?"} vCPU / {Bytes(Num(l["hardware"], "memoryBytes"))}",
                        DateText(Date(l["host"], "bootTime")),
                        UpdatesText(l, updates),
                        YesNo(Bool(l["packages"], "rebootRequired")),
                    ];
                }));
        foreach (var o in read) section.Subsections.Add(LinuxServerSection(o));

        var messages = all.Where(o => o.Errors.Count + o.Warnings.Count > 0).ToList();
        if (messages.Count > 0)
            section.Sub("Hinweise zur Abfrage").Table(["System", "Hinweis"],
                messages.Select(o => (IReadOnlyList<string>)[o.HostName ?? o.Target, string.Join("; ", o.Errors.Concat(o.Warnings).Select(Shorten))]));
        return section;
    }

    /// <summary>Fehlertexte können vom Server stammen (Abbruchgrund der Verbindung): gekürzt.</summary>
    private static string Shorten(string text) => TextLimit.Shorten(text, 300);

    internal static string LinuxName(CollectorOutput o) =>
        Str(Field(o.Data["linux"], "host"), "fqdn") ?? Str(Field(o.Data["linux"], "host"), "hostname") ?? o.HostName ?? o.Target;

    private static string LinuxType(JsonNode l) => (Str(l["host"], "virtualization"), Bool(l["host"], "physical")) switch
    {
        ({ } v, _) => $"virtuell ({v})",
        (null, true) => "physisch",
        _ => "unbekannt",
    };

    private static bool Privileged(JsonNode l) => Bool(l, "sudo") == true || Bool(l, "root") == true;

    /// <summary>
    /// Updates nur aus dem Paket-Cache. apt (dpkg) liest ihn ohne root und kennt Sicherheitsquellen; dnf/yum (rpm) nur mit
    /// root, und deren Quellen heißen nicht nach Sicherheit (baseos/appstream). Andere Paketverwaltungen liest das Skript nicht.
    /// </summary>
    private static string UpdatesText(JsonNode l, List<JsonNode> updates)
    {
        var manager = Str(l["packages"], "manager");
        if (manager == "rpm" && !Privileged(l)) return "unbekannt (nur mit sudo)";
        if (manager is not ("dpkg" or "rpm")) return "unbekannt";
        if (updates.Count == 0) return "keine";
        return manager == "dpkg" ? $"{updates.Count} ({updates.Count(u => Bool(u, "security") == true)})" : $"{updates.Count} (Sicherheit unbekannt)";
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
            ("Typ", LinuxType(l)),
            ("Hersteller / Modell", $"{Str(hw, "vendor")} {Str(hw, "model")}".Trim()),
            ("Seriennummer", Str(hw, "serial") ?? (Privileged(l) ? null : "nur mit sudo lesbar")),
            ("BIOS", $"{Str(hw, "biosVendor")} {Str(hw, "biosVersion")} {Str(hw, "biosDate")}".Trim()),
            ("Prozessor", Str(hw, "cpuModel") is { } cpu ? $"{cpu} ({Num(hw, "cpus")?.ToString("0", De)} logische CPUs)" : null),
            ("Arbeitsspeicher", Bytes(Num(hw, "memoryBytes"))),
            ("Auslagerung", Num(hw, "swapBytes") is > 0 ? Bytes(Num(hw, "swapBytes")) : "keine"),
            ("Zeitzone", Str(host, "timezone")),
            ("Zeit synchronisiert", YesNo(Bool(host, "ntpSynchronized"))),
            ("Letzter Start", DateTimeText(Date(host, "bootTime"))),
            ("Pakete", Num(l["packages"], "count") is { } n ? $"{n.ToString("0", De)} ({Str(l["packages"], "manager")})" : null),
            ("Neustart ausstehend", YesNo(Bool(l["packages"], "rebootRequired"))),
            ("Gelesen mit", (Bool(l, "root") == true ? "root" : "Benutzerkonto") + (Bool(l, "sudo") == true ? ", sudo -n" : "")),
            ("Abgefragt", DateTimeText(o.CollectedAt)));

        var hints = LinuxHints(l).ToList();
        if (hints.Count > 0) s.Note("Auffällig: " + string.Join("; ", hints) + ".");

        AddIfFilled(s, "Dateisysteme", sub => sub.Table(["Einhängepunkt", "Typ", "Quelle", "Größe", "Frei", "Frei %"],
            Rows(l, "filesystems").Select(f => (IReadOnlyList<string>)
            [
                Str(f, "mount") ?? "", Str(f, "type") ?? "", Str(f, "source") ?? "", Bytes(Num(f, "sizeBytes")), Bytes(Num(f, "freeBytes")),
                Percent(Num(f, "freeBytes"), Num(f, "sizeBytes")),
            ])));
        AddIfFilled(s, "Datenträger", sub => sub.Table(["Name", "Größe", "Modell", "Art"],
            Rows(l, "disks").Select(d => (IReadOnlyList<string>)
            [
                Str(d, "name") ?? "", Bytes(Num(d, "sizeBytes")), Str(d, "model") ?? "",
                Bool(d, "rotational") switch { true => "HDD", false => "SSD/NVMe", _ => "" },
            ])));
        AddIfFilled(s, "Software-RAID", sub => sub.Table(["Name", "RAID", "Zustand", "Mitglieder", "Beeinträchtigt"],
            Rows(l, "raid").Select(r => (IReadOnlyList<string>)
                [Str(r, "name") ?? "", Str(r, "level") ?? "", Str(r, "state") ?? "", Str(r, "members") ?? "", YesNo(Bool(r, "degraded"))])));
        AddIfFilled(s, "LVM", sub => sub.Table(["Volume-Gruppe", "Logisches Volume", "Größe"],
            Rows(l, "lvm").Select(v => (IReadOnlyList<string>)[Str(v, "vg") ?? "", Str(v, "lv") ?? "", Bytes(Num(v, "sizeBytes"))])));

        var gateways = Rows(l, "routes").Where(r => Str(r, "destination") == "default").Select(r => Str(r, "gateway")).OfType<string>().ToList();
        AddIfFilled(s, "Netzwerk", net =>
        {
            net.KeyValues(
                ("Standard-Gateway", string.Join(", ", gateways)),
                ("DNS-Server", Join(l["dns"], "servers")),
                ("DNS-Suffix", Join(l["dns"], "search")));
            // Wie in den Karten ohne Container- und VM-Brücken (docker0, veth…); deren Zahl steht dabei.
            var all = Rows(l, "interfaces").ToList();
            var shown = NetworkMap.LinuxInterfaces(l).ToList();
            net.Table(["Schnittstelle", "MAC", "Status", "Adressen", "MTU"],
                shown.Select(i => (IReadOnlyList<string>)
                    [Str(i, "name") ?? "", Str(i, "mac") ?? "", Str(i, "state") ?? "", Join(i, "addresses"), Num(i, "mtu")?.ToString("0", De) ?? ""]));
            if (all.Count > shown.Count) net.Paragraph($"Dazu {all.Count - shown.Count} interne Schnittstellen von Containern und VMs (nicht aufgeführt).");
        });
        AddIfFilled(s, "LLDP-Nachbarn", sub => sub.Table(["Schnittstelle", "Nachbar", "Port", "Port-Beschreibung", "Management-IP"],
            Rows(l, "lldp").Select(n => (IReadOnlyList<string>)
            [
                Str(n, "interface") ?? "", Str(n, "name") ?? Str(n, "chassisMac") ?? "", Str(n, "port") ?? "", Str(n, "portDescription") ?? "",
                Str(n, "managementIp") ?? "",
            ])));
        AddIfFilled(s, "Offene Ports", sub => sub.Table(["Protokoll", "Adresse", "Port"],
            Rows(l, "listening").OrderBy(p => Num(p, "port")).ThenBy(p => Str(p, "protocol"), StringComparer.Ordinal)
                .Select(p => (IReadOnlyList<string>)[Str(p, "protocol") ?? "", Str(p, "address") ?? "", Num(p, "port")?.ToString("0", De) ?? ""])));

        var services = l["services"];
        if (Rows(services, "running").Any() || Rows(services, "failed").Any())
        {
            var sub = s.Sub("Dienste");
            sub.Paragraph($"{Rows(services, "running").Count()} Dienste laufen, {Rows(services, "enabled").Count()} sind beim Start aktiviert.");
            if (Rows(services, "failed").Any())
                sub.Table(["Fehlgeschlagen", "Beschreibung"],
                    Rows(services, "failed").Select(u => (IReadOnlyList<string>)[Str(u, "unit") ?? "", Str(u, "description") ?? ""]));
            sub.Table(["Laufender Dienst", "Beschreibung"],
                Rows(services, "running").Select(u => (IReadOnlyList<string>)[Str(u, "unit") ?? "", Str(u, "description") ?? ""]));
        }

        var security = l["security"];
        var fw = l["firewall"];
        var sec = s.Sub("Sicherheit");
        sec.KeyValues(
            ("Firewall-Dienst aktiv", Rows(fw, "active").Any() ? Join(fw, "active") : "keiner erkannt"),
            ("SELinux", Str(security, "selinux")),
            ("AppArmor", YesNo(Bool(security, "apparmor"))),
            ("SSH: Anmeldung als root", SshdValue(security, "permitRootLogin")),
            ("SSH: Kennwort-Anmeldung", SshdValue(security, "passwordAuthentication")),
            ("Administratoren (sudo/wheel)", string.Join("; ", Rows(l, "admins").Select(a => $"{Str(a, "group")}: {Join(a, "members")}"))));
        if (Rows(fw, "rules").Any())
            sec.Table(["Firewall (Auszug)"], Rows(fw, "rules").Select(r => (IReadOnlyList<string>)[r.ToString()]));

        AddIfFilled(s, "Benutzer mit Anmelde-Shell", sub => sub.Table(["Benutzer", "UID", "Home", "Shell"],
            Rows(l, "users").Select(u => (IReadOnlyList<string>)
                [Str(u, "name") ?? "", Num(u, "uid")?.ToString("0", De) ?? "", Str(u, "home") ?? "", Str(u, "shell") ?? ""])));
        if (Rows(l, "cron").Any() || Rows(l, "timers").Any())
        {
            var sub = s.Sub("Geplante Aufgaben");
            sub.Paragraph("Cron mit Zeitplan und Programm; Argumente werden nicht übernommen (sie können Kennwörter enthalten).");
            if (Rows(l, "cron").Any())
                sub.Table(["Quelle", "Zeitplan", "Benutzer", "Programm"],
                    Rows(l, "cron").Select(c => (IReadOnlyList<string>)[Str(c, "source") ?? "", Str(c, "schedule") ?? "", Str(c, "user") ?? "", Str(c, "program") ?? ""]));
            if (Rows(l, "timers").Any())
                sub.Table(["systemd-Timer", "Startet"],
                    Rows(l, "timers").Select(t => (IReadOnlyList<string>)[Str(t, "timer") ?? "", Str(t, "activates") ?? ""]));
        }
        AddIfFilled(s, "Container", sub => sub.Table(["Laufzeit", "Name", "Image", "Status"],
            Rows(l, "containers").Select(c => (IReadOnlyList<string>)[Str(c, "runtime") ?? "", Str(c, "name") ?? "", Str(c, "image") ?? "", Str(c, "status") ?? ""])));

        var updates = Rows(l["packages"], "updates").ToList();
        if (updates.Count > 0)
        {
            var sub = s.Sub("Ausstehende Updates");
            sub.Paragraph($"{updates.Count} Pakete laut Paket-Cache des Servers (nicht neu geladen; der Stand hängt davon ab, wann der Server "
                          + $"zuletzt nach Updates gesucht hat){(updates.Count > MaxListedUpdates ? $", die ersten {MaxListedUpdates} mit Sicherheitsupdates zuerst" : "")}.");
            sub.Table(["Paket", "Version", "Quelle", "Sicherheit"],
                updates.OrderByDescending(u => Bool(u, "security") == true).ThenBy(u => Str(u, "name"), StringComparer.Ordinal).Take(MaxListedUpdates)
                    .Select(u => (IReadOnlyList<string>)[Str(u, "name") ?? "", Str(u, "version") ?? "", Str(u, "source") ?? "", YesNo(Bool(u, "security"))]));
        }
        return s;
    }

    /// <summary>Wert aus sshd_config (erste Angabe, Drop-ins zuerst; Match-Blöcke nicht berücksichtigt).</summary>
    private static string SshdValue(JsonNode? security, string key) =>
        Str(security, key) ?? (Bool(security, "sshdConfigReadable") == false ? "nicht lesbar (nur mit sudo)" : "nicht gesetzt (Standard der Distribution)");

    private static IEnumerable<string> LinuxHints(JsonNode l)
    {
        var failed = Rows(l["services"], "failed").Count();
        if (failed > 0) yield return $"{failed} fehlgeschlagene Dienste";
        var security = Rows(l["packages"], "updates").Count(u => Bool(u, "security") == true);
        if (security > 0) yield return $"{security} ausstehende Sicherheitsupdates";
        if (Bool(l["packages"], "rebootRequired") == true) yield return "Neustart ausstehend";
        foreach (var f in Rows(l, "filesystems").Where(f => IsLow(Num(f, "freeBytes"), Num(f, "sizeBytes"))))
            yield return $"wenig Platz auf {Str(f, "mount")} ({Percent(Num(f, "freeBytes"), Num(f, "sizeBytes"))} frei)";
        foreach (var r in Rows(l, "raid").Where(r => Bool(r, "degraded") == true)) yield return $"Software-RAID {Str(r, "name")} beeinträchtigt";
        if (string.Equals(Str(l["security"], "permitRootLogin"), "yes", StringComparison.OrdinalIgnoreCase))
            yield return string.Equals(Str(l["security"], "passwordAuthentication"), "no", StringComparison.OrdinalIgnoreCase)
                ? "SSH erlaubt die Anmeldung als root (nur mit Schlüssel)"
                : "SSH erlaubt die Anmeldung als root";
        if (Bool(l["host"], "ntpSynchronized") == false) yield return "Uhrzeit nicht synchronisiert";
    }
}
