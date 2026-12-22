using System.Globalization;
using System.Text.Json.Nodes;
using ItDoku.Core.Model;
using static ItDoku.Report.Fmt;

namespace ItDoku.Report;

/// <summary>Sections from stage 1a: scheduled tasks, certificates, events, BitLocker, security, roles, Hyper-V.</summary>
public static partial class DocumentBuilder
{
    private static void AddSecurityDetails(Section security, JsonNode? d)
    {
        var bitlocker = Rows(d, "bitlocker").ToList();
        if (bitlocker.Count > 0)
            security.Table([Tr("Drive"), Tr("Protection"), Tr("Encryption")],
                bitlocker.Select(b => (IReadOnlyList<string>)[Str(b, "DriveLetter") ?? Str(b, "DeviceID") ?? "", BitLockerProtection(Num(b, "ProtectionStatus")), BitLockerConversion(Num(b, "ConversionStatus"))]),
                "BitLocker");

        var smb = Obj(d, "smbServer");
        security.KeyValues(
            ("SMB1 (Server)", smb is null ? Tr("not determined") : Bool(smb, "EnableSMB1Protocol") == true ? Tr("active") : Tr("off")),
            (Tr("SMB signing required"), smb is null ? Tr("not determined") : YesNo(Bool(smb, "RequireSecuritySignature"))));

        var sec = Obj(d, "security");
        if (sec is null) return;
        var rdp = Field(sec, "rdp");
        var rdpDeny = Num(rdp, "policyDenyConnections") ?? Num(rdp, "denyConnections");
        var nla = Num(rdp, "policyNetworkLevelAuthentication") ?? Num(rdp, "networkLevelAuthentication");
        security.KeyValues(
            (Tr("Remote Desktop"), rdpDeny switch { 0 => Tr("allowed"), 1 => Tr("not allowed"), _ => "" }
                + (Num(rdp, "policyDenyConnections") is not null ? Tr(" (by group policy)") : "")),
            (Tr("Remote Desktop with NLA"), nla switch { 1 => Tr("yes"), 0 => Tr("no"), _ => "" }),
            (Tr("Remote Desktop port"), Num(rdp, "port")?.ToString(CultureInfo.InvariantCulture)));

        // If the part is missing entirely, it was not readable (the warning is in the run); then do not claim "default".
        if (sec["schannel"] is JsonObject { Count: > 0 } schannel)
            security.Table([Tr("Protocol"), Tr("Enabled"), Tr("Disabled by default")],
                schannel.Select(p => (IReadOnlyList<string>)[p.Key, RegBool(Num(p.Value, "enabled")), RegBool(Num(p.Value, "disabledByDefault"))]),
                Tr("Explicitly set TLS/SSL settings (all others: operating system default)"));
        else if (sec["schannel"] is JsonObject)
            security.Note(Tr("TLS/SSL: no explicit settings, the operating system default applies."));
    }

    private static void AddUpdateSource(Section updates, JsonNode? d)
    {
        var source = Field(Field(d, "security"), "updateSource");
        if (source is null) return;
        var wsus = Str(source, "wsusServer");
        updates.KeyValues(
            (Tr("Update source"), wsus is not null && Num(source, "useWsus") == 1 ? $"WSUS: {wsus}" : Tr("Windows Update (no WSUS policy)")),
            (Tr("WSUS target group"), Str(source, "targetGroup")));
    }

    private static void AddScheduledTasks(Section s, JsonNode? d)
    {
        if (Field(d, "scheduledTasks") is null) return;
        var tasks = Rows(d, "scheduledTasks").ToList();
        var t = s.Sub(Tr("Scheduled tasks"));
        if (tasks.Count == 0)
        {
            t.Paragraph(Tr("No custom scheduled tasks (tasks of Windows itself are not listed)."));
            return;
        }
        t.Table([Tr("Task"), "Status", Tr("Account"), Tr("Action")],
            tasks.Select(task => (IReadOnlyList<string>)
            [
                $"{Str(task, "path")}{Str(task, "name")}",
                TaskState(Num(task, "state")),
                Str(task, "user") ?? "",
                string.Join("; ", Rows(task, "actions").Select(TaskAction)),
            ]),
            Tr("Without tasks of Windows itself."));
        t.Note(UnchangedTextNote(Tr("Command-line arguments and descriptions of the tasks")));
    }

    private static string TaskAction(JsonNode action) =>
        Str(action, "execute") is { } exe
            ? $"{exe} {Str(action, "arguments")}".Trim()
            : Str(action, "classId") is { } classId ? Tr($"COM handler {classId}") : "";

    /// <summary>
    /// Free texts from the target system are taken over unchanged (client's decision, no masking);
    /// whoever passes the document on should know this.
    /// </summary>
    private static string UnchangedTextNote(string what) =>
        Tr($"{what} are taken unchanged from the system. They may contain passwords, names or other personal data: check before "
           + $"passing on.");

    private static void AddCertificates(Section s, CollectorOutput o)
    {
        if (o.Data["certificates"] is null) return;
        var certs = Rows(o.Data, "certificates").OrderBy(c => Date(c, "notAfter") ?? DateTimeOffset.MaxValue).ToList();
        var c = s.Sub(Tr("Certificates"));
        if (certs.Count == 0)
        {
            c.Paragraph(Tr("No certificates in the computer stores \"Personal\", \"Web Hosting\" and \"Remote Desktop\"."));
            return;
        }
        c.Table([Tr("Storage"), Tr("Issued to"), Tr("Issuer"), Tr("Valid until"), Tr("Days until expiry")],
            certs.Select(cert => (IReadOnlyList<string>)
            [
                Str(cert, "store") ?? "",
                Subject(cert),
                Str(cert, "issuer") ?? "",
                DateText(Date(cert, "notAfter")),
                DaysUntil(Date(cert, "notAfter"), o.CollectedAt),
            ]),
            Tr("Days until expiry calculated from the time of the query; negative = expired."));
    }

    private static string Subject(JsonNode cert)
    {
        if (Str(cert, "error") is { } error) return Str(cert, "thumbprint") is { } thumb ? $"{thumb} ({error})" : error;
        var names = Rows(cert, "dnsNames").Select(n => n.ToString()).ToList();
        var subject = Str(cert, "subject") ?? "";
        return names.Count == 0 ? subject : $"{subject} ({string.Join(", ", names)})";
    }

    private static void AddEvents(Section s, CollectorOutput o)
    {
        var events = o.Data["events"];
        if (events is null) return;
        var e = s.Sub(Tr("Errors of the last 7 days"));
        var total = Num(events, "total") ?? 0;
        var groups = Num(events, "groupCount") ?? 0;
        var rows = Rows(events, "groups").ToList();
        if (total == 0)
        {
            e.Paragraph(Tr("No errors or critical events in the System and Application logs."));
            return;
        }
        e.Paragraph(Tr($"{total} errors and critical events since {DateTimeText(Date(events, "since"))} in {groups} groups (log, "
                       + $"source, event ID).{(rows.Count < groups ? Tr($" The {rows.Count} most frequent groups are listed.") : "")}"));
        e.Table([Tr("Log"), Tr("Source"), "ID", Tr("Count"), Tr("Last occurrence"), Tr("Message (most recent)")],
            rows.Select(g => (IReadOnlyList<string>)
            [
                Str(g, "log") ?? "", Str(g, "source") ?? "", Str(g, "eventId") ?? "", Str(g, "count") ?? "",
                DateTimeText(Date(g, "last")), Flatten(Str(g, "message")),
            ]));
        if (Str(events, "messageError") is { } messageError)
            e.Note(Tr($"Not all message texts could be read ({messageError}); the count is not affected."));
        e.Note(UnchangedTextNote(Tr("The event messages")));
    }

    /// <summary>Collapse line breaks and multiple spaces so that the table stays readable; the text itself stays
    /// complete.</summary>
    internal static string Flatten(string? text) => text is null ? "" : Whitespace().Replace(text, " ").Trim();

    [System.Text.RegularExpressions.GeneratedRegex(@"\s+")]
    private static partial System.Text.RegularExpressions.Regex Whitespace();

    private static void AddRoleDetails(Section roles, JsonNode? d)
    {
        var r = Field(d, "roles");
        if (r is null) return;
        var zones = Rows(r, "dnsZones").ToList();
        if (zones.Count > 0)
            roles.Table([Tr("DNS zone"), Tr("Type"), Tr("AD-integrated"), "Reverse", Tr("Dynamic updates")],
                zones.Select(z => (IReadOnlyList<string>)
                [
                    Str(z, "Name") ?? "", DnsZoneType(Num(z, "ZoneType")), YesNo(Bool(z, "DsIntegrated")), YesNo(Bool(z, "Reverse")), DnsUpdates(Num(z, "AllowUpdate")),
                ]),
                Tr("DNS server: zones"));
        if (r["dnsForwarders"] is JsonArray forwarders)
            roles.KeyValues((Tr("DNS forwarders"), forwarders.Count == 0 ? Tr("none") : string.Join(", ", forwarders.Select(f => f?.ToString()))));

        var sql = Rows(r, "sqlInstances").ToList();
        if (sql.Count > 0)
            roles.Table([Tr("SQL instance"), "Edition", "Version", Tr("Patch level")],
                sql.Select(i => (IReadOnlyList<string>)
                    [Str(i, "name") ?? "", Str(i, "error") is { } err ? Tr($"not readable ({err})") : Str(i, "edition") ?? "", Str(i, "version") ?? "", Str(i, "patchLevel") ?? ""]),
                "SQL Server");

        if (r["certificateAuthority"] is { } ca)
            roles.KeyValues((Tr("Certification authority"), $"{Str(ca, "name")} ({CaType(Num(ca, "type"))})"));
        if (r["wsus"] is { } wsus)
            roles.KeyValues(("WSUS", Tr($"Content: {Str(wsus, "contentDirectory")}, port {Str(wsus, "port")}, database: "
                                        + $"{Str(wsus, "sqlServer")}")));

        var missing = Rows(r, "notCollected").Select(n => n.ToString()).ToList();
        if (missing.Count > 0)
            roles.Note(Tr($"Present, details not yet recorded in this version: {string.Join(", ", missing)}."));
    }

    private static void AddHyperV(Section s, CollectorOutput o)
    {
        var h = o.Data["hyperV"];
        if (h is null) return;
        var section = s.Sub("Hyper-V");
        var vms = Rows(h, "vms").ToList();
        section.KeyValues(
            (Tr("Virtual machines"), vms.Count.ToString(CultureInfo.InvariantCulture)),
            (Tr("Virtual switches"), Join(h, "switches")),
            (Tr("Default path for VHDs"), Str(h["host"], "DefaultVirtualHardDiskPath")),
            (Tr("Default path VM configuration"), Str(h["host"], "DefaultExternalDataRoot")));
        if (vms.Count == 0) return;

        section.Table(["VM", Tr("State"), "Gen.", "vCPU", "RAM", Tr("Disks"), "Switch / VLAN", "Heartbeat", "Checkpoints"],
            vms.Select(vm => (IReadOnlyList<string>)
            [
                Str(vm, "name") ?? "",
                VmState(Num(vm, "state")),
                Str(vm, "generation") ?? "",
                Str(vm, "vcpu") ?? "",
                VmMemory(vm),
                string.Join("; ", Rows(vm, "disks").Select(p => p.ToString())
                    .Concat(Rows(vm, "mountedMedia").Select(p => Tr($"mounted: {p}")))),
                SwitchText(vm),
                Heartbeat(vm["heartbeat"]),
                Rows(vm, "checkpoints").Count().ToString(CultureInfo.InvariantCulture),
            ]));

        var checkpoints = vms.SelectMany(vm => Rows(vm, "checkpoints").Select(c => (Vm: Str(vm, "name") ?? "", Checkpoint: c))).ToList();
        if (checkpoints.Count > 0)
            section.Table(["VM", "Checkpoint", Tr("Kind"), Tr("Created"), Tr("Age (days)")],
                checkpoints.OrderBy(c => Date(c.Checkpoint, "created") ?? DateTimeOffset.MaxValue).Select(c => (IReadOnlyList<string>)
                [
                    c.Vm, Str(c.Checkpoint, "name") ?? "",
                    Str(c.Checkpoint, "type") == "recovery" ? Tr("Backup (recovery)") : "Standard",
                    DateTimeText(Date(c.Checkpoint, "created")), AgeDays(Date(c.Checkpoint, "created"), o.CollectedAt),
                ]),
                Tr("Checkpoints with their age at the time of the query. Old checkpoints grow and slow down the VM; leftover "
                   + "recovery checkpoints indicate an aborted backup."));

        var notes = vms.Select(vm => (Vm: Str(vm, "name") ?? "", Text: Join(vm, "notes", " "))).Where(n => !string.IsNullOrWhiteSpace(n.Text)).ToList();
        if (notes.Count > 0)
        {
            section.Table(["VM", Tr("Note text")], notes.Select(n => (IReadOnlyList<string>)[n.Vm, Flatten(n.Text)]), Tr("Notes of the virtual machines"));
            section.Note(UnchangedTextNote(Tr("The VM notes")));
        }
    }

    private static string VmMemory(JsonNode vm)
    {
        var mb = Num(vm, "memoryMB");
        var text = mb is null ? "" : Bytes(mb * 1024 * 1024);
        if (Bool(vm, "dynamicMemory") != true) return text;
        var min = Num(vm, "memoryMinimumMB");
        var max = Num(vm, "memoryMaximumMB");
        return (min, max) switch
        {
            (null, null) => Tr($"{text} dynamic"),
            (_, null) => Tr($"{text} dynamic (from {Bytes(min * 1024 * 1024)})"),
            (null, _) => Tr($"{text} dynamic (up to {Bytes(max * 1024 * 1024)})"),
            _ => Tr($"{text} dynamic ({Bytes(min * 1024 * 1024)} – {Bytes(max * 1024 * 1024)})"),
        };
    }

    private static string SwitchText(JsonNode vm)
    {
        var switches = string.Join(", ", Rows(vm, "switches").Select(n => n.ToString()));
        var vlans = Rows(vm, "vlans").Select(v => Num(v, "OperationMode") switch
        {
            1 => Num(v, "AccessVlanId") is { } id and not 0 ? $"VLAN {id}" : null,
            2 => $"Trunk {Join(v, "TrunkVlanIdArray")}",
            _ => null,
        }).OfType<string>().ToList();
        return vlans.Count == 0 ? switches : $"{switches} ({string.Join(", ", vlans)})";
    }

    private static string Heartbeat(JsonNode? hb)
    {
        if (hb is null) return "";
        if (Num(hb, "EnabledState") == 3) return Tr("off");
        var status = Rows(hb, "OperationalStatus").Select(s => s is JsonValue v && v.TryGetValue<decimal>(out var n) ? n : 0).FirstOrDefault();
        return status switch { 2 => "OK", 12 or 13 => Tr("no response"), 0 => "", _ => $"Status {status}" };
    }

    private static string DaysUntil(DateTimeOffset? end, DateTimeOffset from) =>
        end is null ? "" : ((int)Math.Floor((end.Value - from).TotalDays)).ToString(CultureInfo.InvariantCulture);

    private static string AgeDays(DateTimeOffset? start, DateTimeOffset at) =>
        start is null ? "" : ((int)Math.Floor((at - start.Value).TotalDays)).ToString(CultureInfo.InvariantCulture);

    private static string RegBool(decimal? v) => v switch { null => "", 0 => Tr("no"), _ => Tr("yes") };

    private static string TaskState(decimal? v) => v switch
    {
        1 => Tr("disabled"), 2 => Tr("queued"), 3 => Tr("ready"), 4 => Tr("running"), _ => Tr("unknown"),
    };

    private static string BitLockerProtection(decimal? v) => v switch { 0 => Tr("off"), 1 => Tr("on"), 2 => Tr("unknown (locked)"), _ => "" };

    private static string BitLockerConversion(decimal? v) => v switch
    {
        0 => Tr("not encrypted"), 1 => Tr("fully encrypted"), 2 => Tr("encrypting"), 3 => Tr("decrypting"),
        4 => Tr("encryption paused"), 5 => Tr("decryption paused"), _ => "",
    };

    private static string DnsZoneType(decimal? v) => v switch { 0 => "Cache", 1 => Tr("primary"), 2 => Tr("secondary"), 3 => "Stub", 4 => Tr("Forwarder"), _ => "" };

    private static string DnsUpdates(decimal? v) => v switch { 0 => Tr("none"), 1 => Tr("nonsecure and secure"), 2 => Tr("secure only"), _ => "" };

    private static string CaType(decimal? v) => v switch
    {
        0 => Tr("enterprise, root"), 1 => Tr("enterprise, subordinate"), 3 => Tr("standalone, root"), 4 => Tr("standalone, subordinate"), _ => Tr("unknown type"),
    };

    // Msvm_ComputerSystem.EnabledState
    private static string VmState(decimal? v) => v switch
    {
        2 => Tr("running"), 3 => Tr("off"), 6 => Tr("saved"), 9 => Tr("paused"), 32768 => Tr("paused"), 32769 => Tr("saved"),
        32770 => Tr("starting"), 32773 => Tr("saving"), 32774 => Tr("shutting down"), 32776 => Tr("pausing"), 32777 => Tr("resuming"),
        _ => Tr("unknown"),
    };
}
