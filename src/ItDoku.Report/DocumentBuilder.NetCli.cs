using System.Text.Json.Nodes;
using ItDoku.Core.Model;
using static ItDoku.Report.Fmt;

namespace ItDoku.Report;

/// <summary>Network devices chapter (SSH CLI): overview and one section per device; the redacted configuration is enclosed as a
/// file.</summary>
public static partial class DocumentBuilder
{
    /// <summary>Folder next to the document with the redacted configurations.</summary>
    public const string ConfigFolder = "Configurations";

    private static Section? NetCliSection(IReadOnlyList<CollectorOutput> outputs)
    {
        var all = outputs.Where(o => o.Collector == "netcli" && o.Status != CollectStatus.Covered).ToList();
        if (all.Count == 0) return null;
        var read = all.Where(o => o.Data["netcli"] is JsonObject).OrderBy(NetCliName, StringComparer.OrdinalIgnoreCase).ToList();
        var section = new Section(Tr("Network devices (SSH CLI)"));
        section.Paragraph(read.Count == 0
            ? Tr("No network device could be read via SSH CLI (see query notes).")
            : Tr($"{read.Count} switches and routers were read via SSH with fixed show/display commands. Their configuration is "
                 + $"stored, with passwords, keys and communities redacted, in the folder \"{ConfigFolder}\" next to this document."));
        if (read.Count > 0)
            section.Table([Tr("Device"), Tr("Platform"), Tr("Model"), Tr("Serial number"), "Version", Tr("Detected via"), Tr("Configuration")],
                read.Select(o =>
                {
                    var d = o.Data["netcli"]!;
                    var sys = d["system"];
                    return (IReadOnlyList<string>)
                    [
                        NetCliName(o), $"{Str(d, "vendor")} {Str(d, "family")}".Trim(), Str(sys, "model") ?? "", Str(sys, "serial") ?? "",
                        Str(sys, "version") ?? "", Str(d, "detectedBy") ?? "", d["config"] is null ? Tr("not read") : Tr("File"),
                    ];
                }));
        foreach (var o in read) section.Subsections.Add(NetCliDeviceSection(o));

        var messages = all.Where(o => o.Errors.Count + o.Warnings.Count > 0).ToList();
        if (messages.Count > 0)
            section.Sub(Tr("Query notes")).Table([Tr("Device"), Tr("Note")],
                messages.Select(o => (IReadOnlyList<string>)[NetCliName(o), string.Join("; ", o.Errors.Concat(o.Warnings).Select(Shorten))]));
        return section;
    }

    /// <summary>Redacted configuration from the raw data; null if it is missing or not text.</summary>
    internal static string? ConfigText(CollectorOutput o) =>
        Field(Field(o.Data["netcli"], "config"), "text") is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;

    internal static string NetCliName(CollectorOutput o) => Str(Field(o.Data["netcli"], "system"), "hostname") ?? o.HostName ?? o.Target;

    /// <summary>File name of the redacted configuration (one place for document and <see cref="ReportWriter"/>).</summary>
    /// <remarks>The name is shortened beforehand: otherwise the length limit would cut off the address, and two devices with
    /// the same
    /// long name would overwrite each other.</remarks>
    public static string ConfigFileName(CollectorOutput o) => DeviceFileName(NetCliName(o), o.Target);

    /// <summary>Text file per device: "Name_Address.txt", without path characters (for configurations and storage
    /// outputs).</summary>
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
            (Tr("Platform"), $"{Str(d, "vendor")} {Str(d, "family")}".Trim()),
            (Tr("Address"), o.Target),
            (Tr("Model"), Str(sys, "model")),
            (Tr("Serial number"), Str(sys, "serial")),
            ("Software", Str(sys, "version")),
            (Tr("Base MAC"), Str(sys, "baseMac")),
            (Tr("Uptime"), Str(sys, "uptime")),
            (Tr("NTP server"), Join(summary, "ntp")),
            (Tr("Syslog server"), Join(summary, "syslog")),
            (Tr("DNS server"), Join(summary, "dns")),
            (Tr("Logon (AAA)"), Join(summary, "aaa")),
            ("SNMP", Join(summary, "snmp")),
            (Tr("Local users"), Num(summary, "localUsers")?.ToString("0", Texts.Culture)),
            (Tr("Configuration"), config is null
                ? Tr("not read")
                : Tr($"{ConfigFolder}/{ConfigFileName(o)} ({Num(config, "lines")?.ToString("0", Texts.Culture)} lines, "
                     + $"{Num(config, "redactions")?.ToString("0", Texts.Culture)} places redacted)")),
            (Tr("Read with"), Bool(d, "privileged") == true ? Tr("privileged level") : Tr("User level")),
            (Tr("Detected via"), Str(d, "detectedBy")),
            (Tr("Queried"), DateTimeText(o.CollectedAt)));

        var hints = new List<string>();
        if (Bool(summary, "telnet") == true) hints.Add(Tr("Telnet is allowed (unencrypted)"));
        if (Bool(summary, "web") == true) hints.Add(Tr("web management is enabled"));
        if (Rows(summary, "snmp").Any(v => v.ToString() == "v2c")) hints.Add(Tr("SNMPv2c community configured (unencrypted)"));
        if (summary is not null && !Rows(summary, "ntp").Any()) hints.Add(Tr("no NTP server configured"));
        if (summary is not null && !Rows(summary, "syslog").Any()) hints.Add(Tr("no syslog server configured"));
        if (hints.Count > 0) s.Note(Tr($"Notable: {string.Join("; ", hints)}."));

        AddIfFilled(s, Tr("Interfaces"), sub => sub.Table(["Port", "Status", "VLAN", Tr("Speed"), Tr("Type"), Tr("Description")],
            Rows(d, "interfaces").Select(i => (IReadOnlyList<string>)
            [
                Str(i, "name") ?? "", Str(i, "status") ?? "", Str(i, "vlan") ?? "",
                string.Join(" ", new[] { Str(i, "speed"), Str(i, "duplex") }.Where(x => x is not null)), Str(i, "type") ?? "", Str(i, "description") ?? "",
            ])));
        AddIfFilled(s, Tr("IP addresses"), sub => sub.Table([Tr("Interface"), Tr("Address")],
            Rows(d, "addresses").Select(a => (IReadOnlyList<string>)[Str(a, "interface") ?? "", Str(a, "address") ?? ""])));
        AddIfFilled(s, "VLANs", sub => sub.Table(["VLAN", "Name", "Status"],
            Rows(d, "vlans").Select(v => (IReadOnlyList<string>)[Num(v, "id")?.ToString("0", Texts.Culture) ?? "", Str(v, "name") ?? "", Str(v, "status") ?? ""])));
        AddIfFilled(s, Tr("Neighbors (LLDP/CDP)"), sub => sub.Table(["Port", Tr("Neighbor"), Tr("Port on neighbor"), Tr("Management IP"), Tr("Protocol"), Tr("Description")],
            Rows(d, "neighbors").Select(n => (IReadOnlyList<string>)
            [
                Str(n, "localPort") ?? "", Str(n, "name") ?? Str(n, "chassisId") ?? "", Str(n, "port") ?? "", Str(n, "address") ?? "",
                Str(n, "protocol") ?? "", Str(n, "description") ?? "",
            ])));
        return s;
    }
}
