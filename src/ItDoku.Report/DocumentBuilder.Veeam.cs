using System.Globalization;
using System.Text.Json.Nodes;
using ItDoku.Core.Model;
using static ItDoku.Report.Fmt;

namespace ItDoku.Report;

/// <summary>Kapitel Datensicherung (Veeam), aus dem gemeinsamen Modell beider Lesewege (REST oder PowerShell).</summary>
public static partial class DocumentBuilder
{
    private static Section? VeeamSection(IReadOnlyList<CollectorOutput> outputs)
    {
        var all = outputs.Where(o => o.Collector == "veeam").ToList();
        if (all.Count == 0) return null;
        var section = new Section("Datensicherung (Veeam)");
        var read = all.Where(o => o.Data["veeam"] is not null).OrderBy(o => o.HostName ?? o.Target, StringComparer.OrdinalIgnoreCase).ToList();
        if (read.Count == 0)
            section.Paragraph("Veeam Backup & Replication konnte auf keinem Server gelesen werden.");
        foreach (var o in read)
            AddVeeamServer(section.Sub($"Veeam-Server {Str(Field(o.Data["veeam"], "server"), "name") ?? o.HostName ?? o.Target}"), o);

        var messages = all.Where(o => o.Errors.Count + o.Warnings.Count > 0).ToList();
        if (messages.Count > 0)
            section.Sub("Hinweise zur Abfrage").Table(["Server", "Hinweis"],
                messages.Select(o => (IReadOnlyList<string>)[o.HostName ?? o.Target, string.Join("; ", o.Errors.Concat(o.Warnings))]));
        return section;
    }

    private static void AddVeeamServer(Section s, CollectorOutput o)
    {
        var v = o.Data["veeam"]!;
        var server = v["server"];
        var license = v["license"];
        s.KeyValues(
            ("Version", Str(server, "version")),
            ("Datenbank", Str(server, "database")),
            ("Gelesen über", Str(v, "source") == "rest" ? "REST-API" : "PowerShell-Modul (Remoting)"),
            ("Lizenz", license is null ? NotReadText : string.Join(", ", new[] { Str(license, "edition"), Str(license, "type"), Str(license, "status") }.Where(x => !string.IsNullOrEmpty(x)))),
            ("Lizenz gültig bis", DateText(Date(license, "expires"))),
            ("Support bis", DateText(Date(license, "supportExpires"))),
            ("Lizenziert für", Str(license, "licensedTo")),
            ("Instanzen (genutzt / lizenziert)", Num(license, "instancesUsed") is { } used
                ? $"{used:0} / " + (Num(license, "instancesLicensed") is { } licensed ? $"{licensed:0}" : "unbekannt")
                : null),
            ("Abgefragt", DateTimeText(o.CollectedAt)));

        AddVeeamJobs(s.Sub("Sicherungsjobs"), v);
        AddVeeamRepositories(s.Sub("Repositories"), v);

        var infra = s.Sub("Infrastruktur");
        if (!NotRead(infra, v, "proxies"))
            infra.Table(["Proxy", "Typ", "Max. Aufgaben", "Transportmodus"],
                Rows(v, "proxies").Select(p => (IReadOnlyList<string>)[Str(p, "name") ?? "", Str(p, "type") ?? "", Str(p, "maxTasks") ?? "", Str(p, "transportMode") ?? ""]),
                "Proxies");
        if (!NotRead(infra, v, "managedServers"))
        {
            var servers = Rows(v, "managedServers").ToList();
            infra.Table(["Server", "Typ", "Zustand", "Beschreibung"],
                servers.Select(m => (IReadOnlyList<string>)[Str(m, "name") ?? "", Str(m, "type") ?? "", ServerStatus(Str(m, "status")), Flatten(Str(m, "description"))]),
                "Verwaltete Server");
            if (servers.Any(m => !string.IsNullOrWhiteSpace(Str(m, "description"))))
                infra.Note(UnchangedTextNote("Die Beschreibungen der verwalteten Server"));
            var unavailable = servers.Where(m => string.Equals(Str(m, "status"), "Unavailable", StringComparison.OrdinalIgnoreCase)).Select(m => Str(m, "name")).ToList();
            if (unavailable.Count > 0) infra.Note($"Nicht erreichbare Server: {string.Join(", ", unavailable)}.");
        }

        var cb = s.Sub("Konfigurations-Backup");
        if (NotRead(cb, v, "configBackup")) return;
        var c = v["configBackup"];
        cb.KeyValues(
            ("Aktiv", YesNo(Bool(c, "enabled"))),
            ("Ziel", Str(c, "repository")),
            ("Wiederherstellungspunkte", Str(c, "restorePoints")),
            ("Letzte erfolgreiche Sicherung", DateTimeText(Date(c, "lastSuccess"))),
            ("Letztes Ergebnis", JobResult(Str(c, "lastResult"))),
            ("Verschlüsselt", YesNo(Bool(c, "encrypted"))));
        if (Bool(c, "enabled") == false)
            cb.Note("Das Konfigurations-Backup ist ausgeschaltet: Nach einem Verlust des VBR-Servers fehlen Jobs, Repositories und Zugangsdaten.");
        else if (Bool(c, "encrypted") == false)
            cb.Note("Das Konfigurations-Backup ist nicht verschlüsselt: Gespeicherte Kennwörter werden dann nicht mitgesichert und müssen nach einer Wiederherstellung neu eingegeben werden.");
    }

    private static void AddVeeamJobs(Section s, JsonNode v)
    {
        if (NotRead(s, v, "jobs")) return;
        var jobs = Rows(v, "jobs").OrderBy(j => Str(j, "name"), StringComparer.OrdinalIgnoreCase).ToList();
        if (jobs.Count == 0)
        {
            s.Paragraph("Keine Sicherungsjobs.");
            return;
        }
        s.Table(["Job", "Typ", "Aktiv", "Zeitplan", "Aufbewahrung", "Ziel", "Letztes Ergebnis", "Letzter Lauf", "Nächster Lauf"],
            jobs.Select(j => (IReadOnlyList<string>)
            [
                Str(j, "name") ?? "", Str(j, "type") ?? "", YesNo(Bool(j, "enabled")), Schedule(j["schedule"]), Retention(j["retention"]),
                Str(j, "repository") ?? "", JobResult(Str(j, "lastResult")), DateTimeText(Date(j, "lastRun")), DateTimeText(Date(j, "nextRun")),
            ]));
        var failed = jobs.Where(j => Str(j, "lastResult") is "Failed").Select(j => Str(j, "name")).ToList();
        if (failed.Count > 0) s.Note($"Zuletzt fehlgeschlagen: {string.Join(", ", failed)}.");
        var warning = jobs.Where(j => Str(j, "lastResult") is "Warning").Select(j => Str(j, "name")).ToList();
        if (warning.Count > 0) s.Note($"Zuletzt mit Warnung: {string.Join(", ", warning)}.");
        var disabled = jobs.Where(j => Bool(j, "enabled") == false).Select(j => Str(j, "name")).ToList();
        if (disabled.Count > 0) s.Note($"Deaktiviert: {string.Join(", ", disabled)}.");

        var descriptions = jobs.Where(j => !string.IsNullOrWhiteSpace(Str(j, "description"))).ToList();
        if (descriptions.Count > 0)
        {
            s.Table(["Job", "Beschreibung"], descriptions.Select(j => (IReadOnlyList<string>)[Str(j, "name") ?? "", Flatten(Str(j, "description"))]), "Beschreibungen der Jobs");
            s.Note(UnchangedTextNote("Die Job-Beschreibungen"));
        }
    }

    private static void AddVeeamRepositories(Section s, JsonNode v)
    {
        if (NotRead(s, v, "repositories")) return;
        var repos = Rows(v, "repositories").OrderBy(r => Str(r, "name"), StringComparer.OrdinalIgnoreCase).ToList();
        if (repos.Count == 0)
        {
            s.Paragraph("Keine Repositories.");
            return;
        }
        s.Table(["Repository", "Typ", "Server / Pfad", "Größe", "Frei", "Frei %", "Unveränderbar"],
            repos.Select(r => (IReadOnlyList<string>)
            [
                Str(r, "name") ?? "", Str(r, "type") ?? "",
                string.Join(" ", new[] { Str(r, "host"), Str(r, "path") }.Where(x => !string.IsNullOrEmpty(x))),
                Bytes(Num(r, "capacityBytes")), Bytes(Num(r, "freeBytes")), Percent(Num(r, "freeBytes"), Num(r, "capacityBytes")),
                Bool(r, "immutable") switch
                {
                    true => Num(r, "immutableDays") is { } d ? $"ja ({d:0} Tage)" : "ja",
                    false => "nein",
                    _ => "",
                },
            ]));
        var low = repos.Where(r => IsLow(Num(r, "freeBytes"), Num(r, "capacityBytes"))).Select(r => Str(r, "name")).ToList();
        if (low.Count > 0) s.Note($"Weniger als {LowFreePercent:0} % frei: {string.Join(", ", low)}.");
        if (!repos.Any(r => Bool(r, "immutable") == true))
            s.Note("Kein Repository mit Unveränderbarkeit (Immutability) erkannt: Mit Administratorrechten (z. B. nach einem Angriff) lassen sich alle Sicherungen löschen.");
    }

    private static string Schedule(JsonNode? s)
    {
        if (s is null) return "";
        var time = Str(s, "time");
        return Str(s, "kind") switch
        {
            "daily" => $"täglich {time}".Trim() + (s["days"] is JsonArray { Count: > 0 } ? $" ({Join(s, "days")})" : ""),
            "monthly" => $"monatlich {time}".Trim(),
            "periodically" => Num(s, "frequency") is { } f
                ? $"alle {f.ToString("0", CultureInfo.InvariantCulture)} {Str(s, "unit") switch { "hours" => "Stunden", "minutes" or null => "Minuten", "days" => "Tage", "seconds" => "Sekunden", var u => u }}"
                : "periodisch",
            "continuous" => "fortlaufend",
            "after" => Str(s, "afterJob") is { } after ? $"nach Job {after}" : "nach einem anderen Job",
            "manual" => "manuell",
            _ => "",
        };
    }

    private static string Retention(JsonNode? r) => Num(r, "quantity") is not { } q ? ""
        : Str(r, "type") == "days" ? $"{q:0} Tage" : $"{q:0} Wiederherstellungspunkte";

    private static string JobResult(string? result) => result switch
    {
        "Success" => "erfolgreich",
        "Warning" => "Warnung",
        "Failed" => "fehlgeschlagen",
        "None" => "noch nicht gelaufen",
        null or "" => "",
        _ => result,
    };

    private static string ServerStatus(string? status) => status switch
    {
        "Available" => "erreichbar",
        "Unavailable" => "nicht erreichbar",
        null => "",
        _ => status,
    };
}
