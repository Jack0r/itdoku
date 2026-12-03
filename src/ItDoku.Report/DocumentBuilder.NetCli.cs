using System.Text.Json.Nodes;
using ItDoku.Core.Model;
using static ItDoku.Report.Fmt;

namespace ItDoku.Report;

/// <summary>Kapitel Netzwerkgeräte (SSH-CLI): Übersicht und je Gerät ein Abschnitt; die geschwärzte Konfiguration liegt als Datei bei.</summary>
public static partial class DocumentBuilder
{
    /// <summary>Ordner neben dem Dokument mit den geschwärzten Konfigurationen.</summary>
    public const string ConfigFolder = "Konfigurationen";

    private static Section? NetCliSection(IReadOnlyList<CollectorOutput> outputs)
    {
        var all = outputs.Where(o => o.Collector == "netcli" && o.Status != CollectStatus.Covered).ToList();
        if (all.Count == 0) return null;
        var read = all.Where(o => o.Data["netcli"] is JsonObject).OrderBy(NetCliName, StringComparer.OrdinalIgnoreCase).ToList();
        var section = new Section("Netzwerkgeräte (SSH-CLI)");
        section.Paragraph(read.Count == 0
            ? "Kein Netzwerkgerät konnte per SSH-CLI gelesen werden (siehe Hinweise zur Abfrage)."
            : $"{read.Count} Switches und Router wurden per SSH mit festen show-/display-Befehlen gelesen. Ihre Konfiguration liegt "
              + $"mit geschwärzten Kennwörtern, Schlüsseln und Communities im Ordner „{ConfigFolder}“ neben diesem Dokument.");
        if (read.Count > 0)
            section.Table(["Gerät", "Plattform", "Modell", "Seriennummer", "Version", "Erkannt über", "Konfiguration"],
                read.Select(o =>
                {
                    var d = o.Data["netcli"]!;
                    var sys = d["system"];
                    return (IReadOnlyList<string>)
                    [
                        NetCliName(o), $"{Str(d, "vendor")} {Str(d, "family")}".Trim(), Str(sys, "model") ?? "", Str(sys, "serial") ?? "",
                        Str(sys, "version") ?? "", Str(d, "detectedBy") ?? "", d["config"] is null ? "nicht gelesen" : "Datei",
                    ];
                }));
        foreach (var o in read) section.Subsections.Add(NetCliDeviceSection(o));

        var messages = all.Where(o => o.Errors.Count + o.Warnings.Count > 0).ToList();
        if (messages.Count > 0)
            section.Sub("Hinweise zur Abfrage").Table(["Gerät", "Hinweis"],
                messages.Select(o => (IReadOnlyList<string>)[NetCliName(o), string.Join("; ", o.Errors.Concat(o.Warnings).Select(Shorten))]));
        return section;
    }

    /// <summary>Geschwärzte Konfiguration aus den Rohdaten; null, wenn sie fehlt oder kein Text ist.</summary>
    internal static string? ConfigText(CollectorOutput o) =>
        Field(Field(o.Data["netcli"], "config"), "text") is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;

    internal static string NetCliName(CollectorOutput o) => Str(Field(o.Data["netcli"], "system"), "hostname") ?? o.HostName ?? o.Target;

    /// <summary>Dateiname der geschwärzten Konfiguration (eine Stelle für Dokument und <see cref="ReportWriter"/>).</summary>
    /// <remarks>Der Name wird vorher gekürzt: Sonst schnitte die Längengrenze die Adresse ab, und zwei Geräte mit demselben
    /// langen Namen überschrieben sich.</remarks>
    public static string ConfigFileName(CollectorOutput o) => DeviceFileName(NetCliName(o), o.Target);

    /// <summary>Textdatei je Gerät: „Name_Adresse.txt“, ohne Pfadzeichen (für Konfigurationen und Speicher-Ausgaben).</summary>
    internal static string DeviceFileName(string name, string target)
    {
        if (name.Length > 40) name = name[..40];
        return RunStore.SafeName($"{name}_{target}".Replace(':', '-')) + ".txt";
    }

    private static Section NetCliDeviceSection(CollectorOutput o)
    {
        var d = o.Data["netcli"]!;
        var sys = d["system"];
        var summary = d["summary"];
        var config = d["config"];
        var s = new Section(NetCliName(o)) { Key = SectionKeys.Output(o) };
        s.KeyValues(
            ("Plattform", $"{Str(d, "vendor")} {Str(d, "family")}".Trim()),
            ("Adresse", o.Target),
            ("Modell", Str(sys, "model")),
            ("Seriennummer", Str(sys, "serial")),
            ("Software", Str(sys, "version")),
            ("Basis-MAC", Str(sys, "baseMac")),
            ("Laufzeit", Str(sys, "uptime")),
            ("NTP-Server", Join(summary, "ntp")),
            ("Syslog-Server", Join(summary, "syslog")),
            ("DNS-Server", Join(summary, "dns")),
            ("Anmeldung (AAA)", Join(summary, "aaa")),
            ("SNMP", Join(summary, "snmp")),
            ("Lokale Benutzer", Num(summary, "localUsers")?.ToString("0", De)),
            ("Konfiguration", config is null
                ? "nicht gelesen"
                : $"{ConfigFolder}/{ConfigFileName(o)} ({Num(config, "lines")?.ToString("0", De)} Zeilen, {Num(config, "redactions")?.ToString("0", De)} Stellen geschwärzt)"),
            ("Gelesen mit", Bool(d, "privileged") == true ? "privilegierter Stufe" : "Benutzerstufe"),
            ("Erkannt über", Str(d, "detectedBy")),
            ("Abgefragt", DateTimeText(o.CollectedAt)));

        var hints = new List<string>();
        if (Bool(summary, "telnet") == true) hints.Add("Telnet ist erlaubt (unverschlüsselt)");
        if (Bool(summary, "web") == true) hints.Add("Web-Verwaltung ist eingeschaltet");
        if (Rows(summary, "snmp").Any(v => v.ToString() == "v2c")) hints.Add("SNMPv2c-Community konfiguriert (unverschlüsselt)");
        if (summary is not null && !Rows(summary, "ntp").Any()) hints.Add("kein NTP-Server konfiguriert");
        if (summary is not null && !Rows(summary, "syslog").Any()) hints.Add("kein Syslog-Server konfiguriert");
        if (hints.Count > 0) s.Note("Auffällig: " + string.Join("; ", hints) + ".");

        AddIfFilled(s, "Schnittstellen", sub => sub.Table(["Port", "Status", "VLAN", "Geschwindigkeit", "Typ", "Beschreibung"],
            Rows(d, "interfaces").Select(i => (IReadOnlyList<string>)
            [
                Str(i, "name") ?? "", Str(i, "status") ?? "", Str(i, "vlan") ?? "",
                string.Join(" ", new[] { Str(i, "speed"), Str(i, "duplex") }.Where(x => x is not null)), Str(i, "type") ?? "", Str(i, "description") ?? "",
            ])));
        AddIfFilled(s, "IP-Adressen", sub => sub.Table(["Schnittstelle", "Adresse"],
            Rows(d, "addresses").Select(a => (IReadOnlyList<string>)[Str(a, "interface") ?? "", Str(a, "address") ?? ""])));
        AddIfFilled(s, "VLANs", sub => sub.Table(["VLAN", "Name", "Status"],
            Rows(d, "vlans").Select(v => (IReadOnlyList<string>)[Num(v, "id")?.ToString("0", De) ?? "", Str(v, "name") ?? "", Str(v, "status") ?? ""])));
        AddIfFilled(s, "Nachbarn (LLDP/CDP)", sub => sub.Table(["Port", "Nachbar", "Port am Nachbarn", "Management-IP", "Protokoll", "Beschreibung"],
            Rows(d, "neighbors").Select(n => (IReadOnlyList<string>)
            [
                Str(n, "localPort") ?? "", Str(n, "name") ?? Str(n, "chassisId") ?? "", Str(n, "port") ?? "", Str(n, "address") ?? "",
                Str(n, "protocol") ?? "", Str(n, "description") ?? "",
            ])));
        return s;
    }
}
