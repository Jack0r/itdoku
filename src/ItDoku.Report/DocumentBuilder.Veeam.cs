using System.Globalization;
using System.Text.Json.Nodes;
using ItDoku.Core.Model;
using static ItDoku.Report.Fmt;

namespace ItDoku.Report;

/// <summary>Backup chapter (Veeam), from the common model of both read paths (REST or PowerShell).</summary>
public static partial class DocumentBuilder
{
    private static Section? VeeamSection(IReadOnlyList<CollectorOutput> outputs)
    {
        var all = outputs.Where(o => o.Collector == "veeam").ToList();
        if (all.Count == 0) return null;
        var section = new Section(Tr("Backup (Veeam)"));
        var read = all.Where(o => o.Data["veeam"] is not null).OrderBy(o => o.HostName ?? o.Target, StringComparer.OrdinalIgnoreCase).ToList();
        if (read.Count == 0)
            section.Paragraph(Tr("Veeam Backup & Replication could not be read on any server."));
        foreach (var o in read)
            AddVeeamServer(section.Sub($"{Tr("Veeam server")} {Str(Field(o.Data["veeam"], "server"), "name") ?? o.HostName ?? o.Target}"), o);

        var messages = all.Where(o => o.Errors.Count + o.Warnings.Count > 0).ToList();
        if (messages.Count > 0)
            section.Sub(Tr("Query notes")).Table(["Server", Tr("Note")],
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
            (Tr("Database"), Str(server, "database")),
            (Tr("Read via"), Str(v, "source") == "rest" ? Tr("REST API") : Tr("PowerShell module (remoting)")),
            (Tr("License"), license is null ? NotReadText : string.Join(", ", new[] { Str(license, "edition"), Str(license, "type"), Str(license, "status") }.Where(x => !string.IsNullOrEmpty(x)))),
            (Tr("License valid until"), DateText(Date(license, "expires"))),
            (Tr("Support until"), DateText(Date(license, "supportExpires"))),
            (Tr("Licensed to"), Str(license, "licensedTo")),
            (Tr("Instances (used / licensed)"), Num(license, "instancesUsed") is { } used
                ? $"{used:0} / " + (Num(license, "instancesLicensed") is { } licensed ? $"{licensed:0}" : Tr("unknown"))
                : null),
            (Tr("Queried"), DateTimeText(o.CollectedAt)));

        AddVeeamJobs(s.Sub(Tr("Backup jobs")), v);
        AddVeeamRepositories(s.Sub("Repositories"), v);

        var infra = s.Sub(Tr("Infrastructure"));
        if (!NotRead(infra, v, "proxies"))
            infra.Table(["Proxy", Tr("Type"), Tr("Max. tasks"), Tr("Transport mode")],
                Rows(v, "proxies").Select(p => (IReadOnlyList<string>)[Str(p, "name") ?? "", Str(p, "type") ?? "", Str(p, "maxTasks") ?? "", Str(p, "transportMode") ?? ""]),
                "Proxies");
        if (!NotRead(infra, v, "managedServers"))
        {
            var servers = Rows(v, "managedServers").ToList();
            infra.Table(["Server", Tr("Type"), Tr("State"), Tr("Description")],
                servers.Select(m => (IReadOnlyList<string>)[Str(m, "name") ?? "", Str(m, "type") ?? "", ServerStatus(Str(m, "status")), Flatten(Str(m, "description"))]),
                Tr("Managed servers"));
            if (servers.Any(m => !string.IsNullOrWhiteSpace(Str(m, "description"))))
                infra.Note(UnchangedTextNote(Tr("The descriptions of the managed servers")));
            var unavailable = servers.Where(m => string.Equals(Str(m, "status"), "Unavailable", StringComparison.OrdinalIgnoreCase)).Select(m => Str(m, "name")).ToList();
            if (unavailable.Count > 0) infra.Note(Tr($"Unreachable servers: {string.Join(", ", unavailable)}."));
        }

        var cb = s.Sub(Tr("Veeam configuration backup"));
        if (NotRead(cb, v, "configBackup")) return;
        var c = v["configBackup"];
        cb.KeyValues(
            (Tr("Active"), YesNo(Bool(c, "enabled"))),
            (Tr("Target"), Str(c, "repository")),
            (Tr("Restore points"), Str(c, "restorePoints")),
            (Tr("Last successful backup"), DateTimeText(Date(c, "lastSuccess"))),
            (Tr("Last result"), JobResult(Str(c, "lastResult"))),
            (Tr("Encrypted"), YesNo(Bool(c, "encrypted"))));
        if (Bool(c, "enabled") == false)
            cb.Note(Tr("Configuration backup is disabled: after losing the VBR server, jobs, repositories and credentials are "
                       + "missing."));
        else if (Bool(c, "encrypted") == false)
            cb.Note(Tr("The configuration backup is not encrypted: stored passwords are then not included and have to be re-entered "
                       + "after a restore."));
    }

    private static void AddVeeamJobs(Section s, JsonNode v)
    {
        if (NotRead(s, v, "jobs")) return;
        var jobs = Rows(v, "jobs").OrderBy(j => Str(j, "name"), StringComparer.OrdinalIgnoreCase).ToList();
        if (jobs.Count == 0)
        {
            s.Paragraph(Tr("No backup jobs."));
            return;
        }
        s.Table(["Job", Tr("Type"), Tr("Active"), Tr("Schedule"), Tr("Retention"), Tr("Target"), Tr("Last result"), Tr("Last run"), Tr("Next run")],
            jobs.Select(j => (IReadOnlyList<string>)
            [
                Str(j, "name") ?? "", Str(j, "type") ?? "", YesNo(Bool(j, "enabled")), Schedule(j["schedule"]), Retention(j["retention"]),
                Str(j, "repository") ?? "", JobResult(Str(j, "lastResult")), DateTimeText(Date(j, "lastRun")), DateTimeText(Date(j, "nextRun")),
            ]));
        var failed = jobs.Where(j => Str(j, "lastResult") is "Failed").Select(j => Str(j, "name")).ToList();
        if (failed.Count > 0) s.Note(Tr($"Failed most recently: {string.Join(", ", failed)}."));
        var warning = jobs.Where(j => Str(j, "lastResult") is "Warning").Select(j => Str(j, "name")).ToList();
        if (warning.Count > 0) s.Note(Tr($"Most recently with warnings: {string.Join(", ", warning)}."));
        var disabled = jobs.Where(j => Bool(j, "enabled") == false).Select(j => Str(j, "name")).ToList();
        if (disabled.Count > 0) s.Note(Tr($"Disabled: {string.Join(", ", disabled)}."));

        var descriptions = jobs.Where(j => !string.IsNullOrWhiteSpace(Str(j, "description"))).ToList();
        if (descriptions.Count > 0)
        {
            s.Table(["Job", Tr("Description")], descriptions.Select(j => (IReadOnlyList<string>)[Str(j, "name") ?? "", Flatten(Str(j, "description"))]), Tr("Job descriptions"));
            s.Note(UnchangedTextNote(Tr("The job descriptions")));
        }
    }

    private static void AddVeeamRepositories(Section s, JsonNode v)
    {
        if (NotRead(s, v, "repositories")) return;
        var repos = Rows(v, "repositories").OrderBy(r => Str(r, "name"), StringComparer.OrdinalIgnoreCase).ToList();
        if (repos.Count == 0)
        {
            s.Paragraph(Tr("No repositories."));
            return;
        }
        s.Table(["Repository", Tr("Type"), Tr("Server / path"), Tr("Size"), Tr("Free"), Tr("Free %"), Tr("Immutable")],
            repos.Select(r => (IReadOnlyList<string>)
            [
                Str(r, "name") ?? "", Str(r, "type") ?? "",
                string.Join(" ", new[] { Str(r, "host"), Str(r, "path") }.Where(x => !string.IsNullOrEmpty(x))),
                Bytes(Num(r, "capacityBytes")), Bytes(Num(r, "freeBytes")), Percent(Num(r, "freeBytes"), Num(r, "capacityBytes")),
                Bool(r, "immutable") switch
                {
                    true => Num(r, "immutableDays") is { } d ? Tr($"yes ({d:0} days)") : Tr("yes"),
                    false => Tr("no"),
                    _ => "",
                },
            ]));
        var low = repos.Where(r => IsLow(Num(r, "freeBytes"), Num(r, "capacityBytes"))).Select(r => Str(r, "name")).ToList();
        if (low.Count > 0) s.Note(Tr($"Less than {LowFreePercent:0}% free: {string.Join(", ", low)}."));
        if (!repos.Any(r => Bool(r, "immutable") == true))
            s.Note(Tr("No repository with immutability detected: with administrator rights (e.g. after an attack), all backups can "
                      + "be deleted."));
    }

    private static string Schedule(JsonNode? s)
    {
        if (s is null) return "";
        var time = Str(s, "time");
        return Str(s, "kind") switch
        {
            "daily" => Tr($"daily {time}").Trim() + (s["days"] is JsonArray { Count: > 0 } ? $" ({Join(s, "days")})" : ""),
            "monthly" => $"{Tr("monthly")} {time}".Trim(),
            "periodically" => Num(s, "frequency") is { } f
                ? Tr($"every {f.ToString("0", CultureInfo.InvariantCulture)} {Str(s, "unit") switch { "hours" => Tr("hours"), "minutes" or null => Tr("minutes"), "days" => Tr("days"), "seconds" => Tr("seconds"), var u => u }}")
                : Tr("periodic"),
            "continuous" => Tr("continuous"),
            "after" => Str(s, "afterJob") is { } after ? Tr($"after job {after}") : Tr("after another job"),
            "manual" => Tr("manual"),
            _ => "",
        };
    }

    private static string Retention(JsonNode? r) => Num(r, "quantity") is not { } q ? ""
        : Str(r, "type") == "days" ? Tr($"{q:0} days") : Tr($"{q:0} restore points");

    private static string JobResult(string? result) => result switch
    {
        "Success" => Tr("successful"),
        "Warning" => Tr("Warning"),
        "Failed" => Tr("failed"),
        "None" => Tr("not yet run"),
        null or "" => "",
        _ => result,
    };

    private static string ServerStatus(string? status) => status switch
    {
        "Available" => Tr("reachable"),
        "Unavailable" => Tr("not reachable"),
        null => "",
        _ => status,
    };
}
