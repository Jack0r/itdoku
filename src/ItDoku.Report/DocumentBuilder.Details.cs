using System.Globalization;
using System.Text.Json.Nodes;
using ItDoku.Core.Model;
using static ItDoku.Report.Fmt;

namespace ItDoku.Report;

/// <summary>Abschnitte aus Etappe 1a: Aufgaben, Zertifikate, Ereignisse, BitLocker, Sicherheit, Rollen, Hyper-V.</summary>
public static partial class DocumentBuilder
{
    private static void AddSecurityDetails(Section security, JsonNode? d)
    {
        var bitlocker = Rows(d, "bitlocker").ToList();
        if (bitlocker.Count > 0)
            security.Table(["Laufwerk", "Schutz", "Verschlüsselung"],
                bitlocker.Select(b => (IReadOnlyList<string>)[Str(b, "DriveLetter") ?? Str(b, "DeviceID") ?? "", BitLockerProtection(Num(b, "ProtectionStatus")), BitLockerConversion(Num(b, "ConversionStatus"))]),
                "BitLocker");

        var smb = Obj(d, "smbServer");
        security.KeyValues(
            ("SMB1 (Server)", smb is null ? "nicht ermittelt" : Bool(smb, "EnableSMB1Protocol") == true ? "aktiv" : "aus"),
            ("SMB-Signierung erforderlich", smb is null ? "nicht ermittelt" : YesNo(Bool(smb, "RequireSecuritySignature"))));

        var sec = Obj(d, "security");
        if (sec is null) return;
        var rdp = Field(sec, "rdp");
        var rdpDeny = Num(rdp, "policyDenyConnections") ?? Num(rdp, "denyConnections");
        var nla = Num(rdp, "policyNetworkLevelAuthentication") ?? Num(rdp, "networkLevelAuthentication");
        security.KeyValues(
            ("Remotedesktop", rdpDeny switch { 0 => "erlaubt", 1 => "gesperrt", _ => "" }
                + (Num(rdp, "policyDenyConnections") is not null ? " (per Gruppenrichtlinie)" : "")),
            ("Remotedesktop mit NLA", nla switch { 1 => "ja", 0 => "nein", _ => "" }),
            ("Remotedesktop-Port", Num(rdp, "port")?.ToString(CultureInfo.InvariantCulture)));

        // Fehlt der Teil ganz, war er nicht lesbar (Hinweis steht im Lauf); dann nicht „Standard“ behaupten.
        if (sec["schannel"] is JsonObject { Count: > 0 } schannel)
            security.Table(["Protokoll", "Aktiviert", "Standardmäßig aus"],
                schannel.Select(p => (IReadOnlyList<string>)[p.Key, RegBool(Num(p.Value, "enabled")), RegBool(Num(p.Value, "disabledByDefault"))]),
                "Ausdrücklich gesetzte TLS/SSL-Einstellungen (alle anderen: Standard des Betriebssystems)");
        else if (sec["schannel"] is JsonObject)
            security.Note("TLS/SSL: keine ausdrücklichen Einstellungen, es gilt der Standard des Betriebssystems.");
    }

    private static void AddUpdateSource(Section updates, JsonNode? d)
    {
        var source = Field(Field(d, "security"), "updateSource");
        if (source is null) return;
        var wsus = Str(source, "wsusServer");
        updates.KeyValues(
            ("Updatequelle", wsus is not null && Num(source, "useWsus") == 1 ? $"WSUS: {wsus}" : "Windows Update (keine WSUS-Richtlinie)"),
            ("WSUS-Zielgruppe", Str(source, "targetGroup")));
    }

    private static void AddScheduledTasks(Section s, JsonNode? d)
    {
        if (Field(d, "scheduledTasks") is null) return;
        var tasks = Rows(d, "scheduledTasks").ToList();
        var t = s.Sub("Geplante Aufgaben");
        if (tasks.Count == 0)
        {
            t.Paragraph("Keine eigenen geplanten Aufgaben (Aufgaben von Windows selbst sind nicht aufgeführt).");
            return;
        }
        t.Table(["Aufgabe", "Status", "Konto", "Aktion"],
            tasks.Select(task => (IReadOnlyList<string>)
            [
                $"{Str(task, "path")}{Str(task, "name")}",
                TaskState(Num(task, "state")),
                Str(task, "user") ?? "",
                string.Join("; ", Rows(task, "actions").Select(TaskAction)),
            ]),
            "Ohne Aufgaben von Windows selbst.");
        t.Note(UnchangedTextNote("Aufrufparameter und Beschreibungen der Aufgaben"));
    }

    private static string TaskAction(JsonNode action) =>
        Str(action, "execute") is { } exe
            ? $"{exe} {Str(action, "arguments")}".Trim()
            : Str(action, "classId") is { } classId ? $"COM-Handler {classId}" : "";

    /// <summary>
    /// Freitexte vom Zielsystem werden unverändert übernommen (Entscheidung des Auftraggebers, keine Maskierung);
    /// wer das Dokument weitergibt, soll das wissen.
    /// </summary>
    private static string UnchangedTextNote(string what) =>
        $"{what} sind unverändert vom System übernommen. Sie können Kennwörter, Namen oder andere personenbezogene Daten enthalten: vor der Weitergabe prüfen.";

    private static void AddCertificates(Section s, CollectorOutput o)
    {
        if (o.Data["certificates"] is null) return;
        var certs = Rows(o.Data, "certificates").OrderBy(c => Date(c, "notAfter") ?? DateTimeOffset.MaxValue).ToList();
        var c = s.Sub("Zertifikate");
        if (certs.Count == 0)
        {
            c.Paragraph("Keine Zertifikate in den Computerspeichern „Eigene Zertifikate“, „Webhosting“ und „Remotedesktop“.");
            return;
        }
        c.Table(["Speicher", "Ausgestellt für", "Aussteller", "Gültig bis", "Tage bis Ablauf"],
            certs.Select(cert => (IReadOnlyList<string>)
            [
                Str(cert, "store") ?? "",
                Subject(cert),
                Str(cert, "issuer") ?? "",
                DateText(Date(cert, "notAfter")),
                DaysUntil(Date(cert, "notAfter"), o.CollectedAt),
            ]),
            "Tage bis Ablauf gerechnet ab dem Zeitpunkt der Abfrage; negativ = abgelaufen.");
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
        var e = s.Sub("Fehler der letzten 7 Tage");
        var total = Num(events, "total") ?? 0;
        var groups = Num(events, "groupCount") ?? 0;
        var rows = Rows(events, "groups").ToList();
        if (total == 0)
        {
            e.Paragraph("Keine Fehler oder kritischen Ereignisse in den Protokollen System und Anwendung.");
            return;
        }
        e.Paragraph($"{total} Fehler und kritische Ereignisse seit {DateTimeText(Date(events, "since"))} in {groups} Gruppen (Protokoll, Quelle, Ereignis-ID)."
                    + (rows.Count < groups ? $" Aufgeführt sind die {rows.Count} häufigsten Gruppen." : ""));
        e.Table(["Protokoll", "Quelle", "ID", "Anzahl", "Zuletzt", "Meldung (jüngste)"],
            rows.Select(g => (IReadOnlyList<string>)
            [
                Str(g, "log") ?? "", Str(g, "source") ?? "", Str(g, "eventId") ?? "", Str(g, "count") ?? "",
                DateTimeText(Date(g, "last")), Flatten(Str(g, "message")),
            ]));
        if (Str(events, "messageError") is { } messageError)
            e.Note($"Nicht alle Meldungstexte konnten gelesen werden ({messageError}); die Zählung ist davon nicht betroffen.");
        e.Note(UnchangedTextNote("Die Ereignismeldungen"));
    }

    /// <summary>Zeilenumbrüche und Mehrfach-Leerzeichen zusammenfassen, damit die Tabelle lesbar bleibt; der Text selbst bleibt vollständig.</summary>
    internal static string Flatten(string? text) => text is null ? "" : Whitespace().Replace(text, " ").Trim();

    [System.Text.RegularExpressions.GeneratedRegex(@"\s+")]
    private static partial System.Text.RegularExpressions.Regex Whitespace();

    private static void AddRoleDetails(Section roles, JsonNode? d)
    {
        var r = Field(d, "roles");
        if (r is null) return;
        var zones = Rows(r, "dnsZones").ToList();
        if (zones.Count > 0)
            roles.Table(["DNS-Zone", "Typ", "AD-integriert", "Reverse", "Dynamische Updates"],
                zones.Select(z => (IReadOnlyList<string>)
                [
                    Str(z, "Name") ?? "", DnsZoneType(Num(z, "ZoneType")), YesNo(Bool(z, "DsIntegrated")), YesNo(Bool(z, "Reverse")), DnsUpdates(Num(z, "AllowUpdate")),
                ]),
                "DNS-Server: Zonen");
        if (r["dnsForwarders"] is JsonArray forwarders)
            roles.KeyValues(("DNS-Weiterleitungen", forwarders.Count == 0 ? "keine" : string.Join(", ", forwarders.Select(f => f?.ToString()))));

        var sql = Rows(r, "sqlInstances").ToList();
        if (sql.Count > 0)
            roles.Table(["SQL-Instanz", "Edition", "Version", "Patchstand"],
                sql.Select(i => (IReadOnlyList<string>)
                    [Str(i, "name") ?? "", Str(i, "error") is { } err ? $"nicht lesbar ({err})" : Str(i, "edition") ?? "", Str(i, "version") ?? "", Str(i, "patchLevel") ?? ""]),
                "SQL Server");

        if (r["certificateAuthority"] is { } ca)
            roles.KeyValues(("Zertifizierungsstelle", $"{Str(ca, "name")} ({CaType(Num(ca, "type"))})"));
        if (r["wsus"] is { } wsus)
            roles.KeyValues(("WSUS", $"Inhalte: {Str(wsus, "contentDirectory")}, Port {Str(wsus, "port")}, Datenbank: {Str(wsus, "sqlServer")}"));

        var missing = Rows(r, "notCollected").Select(n => n.ToString()).ToList();
        if (missing.Count > 0)
            roles.Note($"Vorhanden, Details in dieser Version noch nicht erfasst: {string.Join(", ", missing)}.");
    }

    private static void AddHyperV(Section s, CollectorOutput o)
    {
        var h = o.Data["hyperV"];
        if (h is null) return;
        var section = s.Sub("Hyper-V");
        var vms = Rows(h, "vms").ToList();
        section.KeyValues(
            ("Virtuelle Maschinen", vms.Count.ToString(CultureInfo.InvariantCulture)),
            ("Virtuelle Switches", Join(h, "switches")),
            ("Standardpfad VHDs", Str(h["host"], "DefaultVirtualHardDiskPath")),
            ("Standardpfad VM-Konfiguration", Str(h["host"], "DefaultExternalDataRoot")));
        if (vms.Count == 0) return;

        section.Table(["VM", "Zustand", "Gen.", "vCPU", "RAM", "Datenträger", "Switch / VLAN", "Heartbeat", "Checkpoints"],
            vms.Select(vm => (IReadOnlyList<string>)
            [
                Str(vm, "name") ?? "",
                VmState(Num(vm, "state")),
                Str(vm, "generation") ?? "",
                Str(vm, "vcpu") ?? "",
                VmMemory(vm),
                string.Join("; ", Rows(vm, "disks").Select(p => p.ToString())
                    .Concat(Rows(vm, "mountedMedia").Select(p => $"eingelegt: {p}"))),
                SwitchText(vm),
                Heartbeat(vm["heartbeat"]),
                Rows(vm, "checkpoints").Count().ToString(CultureInfo.InvariantCulture),
            ]));

        var checkpoints = vms.SelectMany(vm => Rows(vm, "checkpoints").Select(c => (Vm: Str(vm, "name") ?? "", Checkpoint: c))).ToList();
        if (checkpoints.Count > 0)
            section.Table(["VM", "Checkpoint", "Art", "Erstellt", "Alter (Tage)"],
                checkpoints.OrderBy(c => Date(c.Checkpoint, "created") ?? DateTimeOffset.MaxValue).Select(c => (IReadOnlyList<string>)
                [
                    c.Vm, Str(c.Checkpoint, "name") ?? "",
                    Str(c.Checkpoint, "type") == "recovery" ? "Sicherung (Recovery)" : "Standard",
                    DateTimeText(Date(c.Checkpoint, "created")), AgeDays(Date(c.Checkpoint, "created"), o.CollectedAt),
                ]),
                "Checkpoints mit Alter zum Zeitpunkt der Abfrage. Alte Checkpoints wachsen und bremsen die VM; "
                + "liegengebliebene Recovery-Checkpoints deuten auf eine abgebrochene Sicherung hin.");

        var notes = vms.Select(vm => (Vm: Str(vm, "name") ?? "", Text: Join(vm, "notes", " "))).Where(n => !string.IsNullOrWhiteSpace(n.Text)).ToList();
        if (notes.Count > 0)
        {
            section.Table(["VM", "Notiz"], notes.Select(n => (IReadOnlyList<string>)[n.Vm, Flatten(n.Text)]), "Notizen der virtuellen Maschinen");
            section.Note(UnchangedTextNote("Die VM-Notizen"));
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
            (null, null) => $"{text} dynamisch",
            (_, null) => $"{text} dynamisch (ab {Bytes(min * 1024 * 1024)})",
            (null, _) => $"{text} dynamisch (bis {Bytes(max * 1024 * 1024)})",
            _ => $"{text} dynamisch ({Bytes(min * 1024 * 1024)} – {Bytes(max * 1024 * 1024)})",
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
        if (Num(hb, "EnabledState") == 3) return "aus";
        var status = Rows(hb, "OperationalStatus").Select(s => s is JsonValue v && v.TryGetValue<decimal>(out var n) ? n : 0).FirstOrDefault();
        return status switch { 2 => "OK", 12 or 13 => "keine Antwort", 0 => "", _ => $"Status {status}" };
    }

    private static string DaysUntil(DateTimeOffset? end, DateTimeOffset from) =>
        end is null ? "" : ((int)Math.Floor((end.Value - from).TotalDays)).ToString(CultureInfo.InvariantCulture);

    private static string AgeDays(DateTimeOffset? start, DateTimeOffset at) =>
        start is null ? "" : ((int)Math.Floor((at - start.Value).TotalDays)).ToString(CultureInfo.InvariantCulture);

    private static string RegBool(decimal? v) => v switch { null => "", 0 => "nein", _ => "ja" };

    private static string TaskState(decimal? v) => v switch
    {
        1 => "deaktiviert", 2 => "in Warteschlange", 3 => "bereit", 4 => "läuft", _ => "unbekannt",
    };

    private static string BitLockerProtection(decimal? v) => v switch { 0 => "aus", 1 => "ein", 2 => "unbekannt (gesperrt)", _ => "" };

    private static string BitLockerConversion(decimal? v) => v switch
    {
        0 => "nicht verschlüsselt", 1 => "vollständig verschlüsselt", 2 => "wird verschlüsselt", 3 => "wird entschlüsselt",
        4 => "Verschlüsselung angehalten", 5 => "Entschlüsselung angehalten", _ => "",
    };

    private static string DnsZoneType(decimal? v) => v switch { 0 => "Cache", 1 => "primär", 2 => "sekundär", 3 => "Stub", 4 => "Weiterleitung", _ => "" };

    private static string DnsUpdates(decimal? v) => v switch { 0 => "keine", 1 => "unsicher und sicher", 2 => "nur sicher", _ => "" };

    private static string CaType(decimal? v) => v switch
    {
        0 => "Unternehmen, Stamm", 1 => "Unternehmen, untergeordnet", 3 => "eigenständig, Stamm", 4 => "eigenständig, untergeordnet", _ => "Typ unbekannt",
    };

    // Msvm_ComputerSystem.EnabledState
    private static string VmState(decimal? v) => v switch
    {
        2 => "läuft", 3 => "aus", 6 => "gespeichert", 9 => "angehalten", 32768 => "angehalten", 32769 => "gespeichert",
        32770 => "startet", 32773 => "wird gespeichert", 32774 => "fährt herunter", 32776 => "wird angehalten", 32777 => "wird fortgesetzt",
        _ => "unbekannt",
    };
}
