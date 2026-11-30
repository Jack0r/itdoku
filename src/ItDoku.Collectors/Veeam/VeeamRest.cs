using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using ItDoku.Collectors.Engine;
using ItDoku.Core;
using ItDoku.Core.Scope;
using ItDoku.Transports.Http;

namespace ItDoku.Collectors.Veeam;

/// <summary>
/// Veeam-REST-API (ab v12): Anmeldung per Token (Kennwort-Verfahren), danach nur GET, am Ende Abmelden,
/// damit kein gültiges Refresh-Token zurückbleibt. Jeder Teil ist ein eigener Abschnitt: Fehlt der Rolle
/// ein Recht (z. B. auf das Konfigurations-Backup), bleiben die übrigen Teile erhalten.
/// </summary>
internal static class VeeamRest
{
    /// <summary>Älteste Revision von v12; neuere Server verstehen sie weiterhin.</summary>
    public const string ApiVersion = "1.1-rev0";
    private const int PageSize = 200;
    // Schutz gegen eine Antwort, die nie endet (z. B. falsche Zählung): 100 Seiten à 200 Einträge.
    private const int MaxPages = 100;

    public static Uri BaseUri(string host) => new UriBuilder(Uri.UriSchemeHttps, host, VeeamCollector.RestPort).Uri;

    internal static HttpWritePolicy Policy() =>
        new HttpWritePolicy().AllowLoginPost("/api/oauth2/token").AllowLogoutPost("/api/oauth2/logout");

    /// <returns>Das Modell, oder null, wenn die API nicht nutzbar ist (Grund als Hinweis im Ergebnis).</returns>
    public static async Task<JsonObject?> ReadAsync(CollectContext ctx, CredentialProfile credential, Uri baseUri, CancellationToken ct)
    {
        using var http = new SafeHttp(ctx.Transport, Policy(), target: ctx.Target.ConnectName);
        http.SetSessionHeader("x-api-version", ApiVersion);
        http.SetSessionHeader("Accept", "application/json");
        string token;
        try
        {
            token = await LoginAsync(http, credential, baseUri, ctx.CredentialVerified, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when ((!CollectContext.IsFatal(ex) || ex is OperationCanceledException && !ct.IsCancellationRequested)
                                   && ex.Innermost() is not (ScopeViolationException or ReadOnlyViolationException))
        {
            // Nicht erreichbar, kein Veeam ab v12 oder Zeitüberschreitung: kein Anmeldefehler, der andere Weg kann es schaffen.
            ctx.Output.Warnings.Add($"REST-API nicht nutzbar ({ex.Innermost().Message}).");
            return null;
        }
        // Bewusst kein MarkAuthenticated: Das Zertifikat ist beim ersten Kontakt ungeprüft, ein fremder Dienst könnte jedes Kennwort
        // „annehmen“. Ein Token hier bestätigt das Profil also nicht für den übrigen Lauf.
        http.SetBearer(token);

        var raw = new JsonObject();
        try
        {
            await ctx.SectionAsync("Server lesen", async () => raw["server"] = MapServer(await GetAsync(http, baseUri, "api/v1/serverInfo", ct).ConfigureAwait(false))).ConfigureAwait(false);
            await ctx.SectionAsync("Lizenz lesen", async () => raw["license"] = MapLicense(await GetAsync(http, baseUri, "api/v1/license", ct).ConfigureAwait(false))).ConfigureAwait(false);
            await ctx.SectionAsync("Jobs lesen", async () =>
            {
                var states = await GetAllAsync(http, baseUri, "api/v1/jobs/states", ct).ConfigureAwait(false);
                var configs = await GetAllAsync(http, baseUri, "api/v1/jobs", ct).ConfigureAwait(false);
                raw["jobs"] = MapJobs(states, configs);
            }).ConfigureAwait(false);
            await ctx.SectionAsync("Repositories lesen", async () =>
            {
                var states = await GetAllAsync(http, baseUri, "api/v1/backupInfrastructure/repositories/states", ct).ConfigureAwait(false);
                var configs = await GetAllAsync(http, baseUri, "api/v1/backupInfrastructure/repositories", ct).ConfigureAwait(false);
                raw["repositories"] = MapRepositories(states, configs);
            }).ConfigureAwait(false);
            await ctx.SectionAsync("Proxies lesen", async () =>
                raw["proxies"] = MapProxies(await GetAllAsync(http, baseUri, "api/v1/backupInfrastructure/proxies", ct).ConfigureAwait(false))).ConfigureAwait(false);
            await ctx.SectionAsync("Verwaltete Server lesen", async () =>
                raw["managedServers"] = MapManagedServers(await GetAllAsync(http, baseUri, "api/v1/backupInfrastructure/managedServers", ct).ConfigureAwait(false))).ConfigureAwait(false);
            await ctx.SectionAsync("Konfigurations-Backup lesen", async () =>
                raw["configBackup"] = MapConfigBackup(await GetAsync(http, baseUri, "api/v1/configBackup", ct).ConfigureAwait(false), raw["repositories"])).ConfigureAwait(false);
        }
        finally
        {
            await LogoutAsync(http, baseUri).ConfigureAwait(false);
        }
        return VeeamModel.Sanitize(raw, "rest");
    }

    private static async Task<string> LoginAsync(SafeHttp http, CredentialProfile credential, Uri baseUri, bool verified, CancellationToken ct)
    {
        using var doc = await http.PasswordGrantAsync(new Uri(baseUri, "api/oauth2/token"), credential, ct, verified).ConfigureAwait(false);
        return doc.RootElement.ValueKind == JsonValueKind.Object && doc.RootElement.TryGetProperty("access_token", out var token)
               && token.ValueKind == JsonValueKind.String && token.GetString() is { Length: > 0 } t
            ? t
            : throw new IOException("Anmeldung an der REST-API: kein Token in der Antwort");
    }

    /// <summary>
    /// Eigenes kurzes Zeitlimit, unabhängig vom Auftrag: Auch nach Abbruch oder Zeitüberschreitung soll das Token widerrufen werden.
    /// </summary>
    private static async Task LogoutAsync(SafeHttp http, Uri baseUri)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        try
        {
            await http.PostAsync(new Uri(baseUri, "api/oauth2/logout"), timeout.Token).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not ReadOnlyViolationException)
        {
            // Abmelden ist Aufräumen und darf das Ergebnis nicht verwerfen. Scheitert es, bleibt das Refresh-Token
            // bis zu seinem Ablauf gültig; das Audit-Log hält den Versuch fest.
        }
    }

    private static async Task<JsonNode?> GetAsync(SafeHttp http, Uri baseUri, string path, CancellationToken ct)
    {
        try
        {
            using var doc = await http.GetJsonAsync(new Uri(baseUri, path), ct).ConfigureAwait(false);
            return JsonNode.Parse(doc.RootElement.GetRawText());
        }
        catch (AuthenticationFailedException)
        {
            // Das Kennwort wurde beim Login angenommen; ein 401 jetzt betrifft das Token (abgelaufen, widerrufen).
            // Abschnittsfehler statt Profilsperre, die alle übrigen Ziele träfe. Ohne innere Ausnahme, sonst gälte sie als fatal.
            throw new IOException($"{path}: Token abgelehnt (HTTP 401)");
        }
    }

    /// <summary>
    /// Seitenweise über skip/limit, bis die gemeldete Gesamtzahl erreicht ist. Fehlt sie,
    /// geht es weiter, solange Seiten voll sind (sonst würde nach der ersten Seite still abgeschnitten).
    /// </summary>
    internal static async Task<List<JsonNode>> GetAllAsync(SafeHttp http, Uri baseUri, string path, CancellationToken ct)
    {
        var items = new List<JsonNode>();
        var skip = 0;
        for (var page = 0; page < MaxPages; page++)
        {
            var node = await GetAsync(http, baseUri, $"{path}?skip={skip}&limit={PageSize}", ct).ConfigureAwait(false);
            var data = node?["data"] as JsonArray ?? [];
            skip += data.Count;
            items.AddRange(data.Where(x => x is not null).Select(x => x!));
            var total = Long(node?["pagination"], "total");
            if (data.Count == 0 || (total is null ? data.Count < PageSize : skip >= total)) return items;
        }
        throw new IOException($"{path}: mehr als {MaxPages * PageSize} Einträge, Lesen abgebrochen");
    }

    internal static JsonObject MapServer(JsonNode? s) => new()
    {
        ["name"] = Value(s, "name"),
        ["version"] = Value(s, "buildVersion"),
        ["database"] = string.Join(" ", new[] { Text(s, "databaseVendor"), Text(s, "sqlServerVersion") }.Where(x => x is not null)) is { Length: > 0 } db ? db : null,
    };

    internal static JsonObject MapLicense(JsonNode? l) => new()
    {
        ["status"] = Value(l, "status"),
        ["type"] = Value(l, "type"),
        ["edition"] = Value(l, "edition"),
        ["expires"] = Value(l, "expirationDate"),
        ["supportExpires"] = Value(l, "supportExpirationDate"),
        ["licensedTo"] = Value(l, "licensedTo"),
        ["instancesLicensed"] = Value(l?["instanceLicenseSummary"], "licensedInstancesNumber"),
        ["instancesUsed"] = Value(l?["instanceLicenseSummary"], "usedInstancesNumber"),
    };

    /// <summary>Grundlage sind die Zustände (sie enthalten alle Jobs); Einstellungen kommen aus der Job-Liste dazu.</summary>
    internal static JsonArray MapJobs(IReadOnlyList<JsonNode> states, IReadOnlyList<JsonNode> configs)
    {
        var byId = configs.Where(c => Text(c, "id") is not null).GroupBy(c => Text(c, "id")!).ToDictionary(g => g.Key, g => g.First());
        return new JsonArray(states.Select(s =>
        {
            var config = Text(s, "id") is { } id ? byId.GetValueOrDefault(id) : null;
            var retention = config?["storage"]?["retentionPolicy"];
            return (JsonNode?)new JsonObject
            {
                ["name"] = Value(s, "name"),
                ["type"] = Value(s, "type"),
                ["description"] = Value(config ?? s, "description"),
                ["enabled"] = config?["isDisabled"] is JsonValue disabled && disabled.TryGetValue<bool>(out var d) ? !d
                    : Text(s, "status") is { } status ? !string.Equals(status, "disabled", StringComparison.OrdinalIgnoreCase) : null,
                ["schedule"] = MapSchedule(config?["schedule"]),
                ["retention"] = retention is null ? null : new JsonObject
                {
                    ["type"] = string.Equals(Text(retention, "type"), "Days", StringComparison.OrdinalIgnoreCase) ? "days" : "points",
                    ["quantity"] = Value(retention, "quantity"),
                },
                ["lastResult"] = Value(s, "lastResult"),
                ["lastRun"] = Value(s, "lastRun"),
                ["nextRun"] = Value(s, "nextRun"),
                ["repository"] = Value(s, "repositoryName"),
            };
        }).ToArray());
    }

    internal static JsonObject? MapSchedule(JsonNode? s)
    {
        if (s is null) return null;
        if (s["runAutomatically"] is JsonValue auto && auto.TryGetValue<bool>(out var a) && !a) return new JsonObject { ["kind"] = "manual" };
        if (Enabled(s["daily"])) return new JsonObject
        {
            ["kind"] = "daily", ["time"] = Value(s["daily"], "localTime"),
            ["days"] = string.Equals(Text(s["daily"], "dailyKind"), "SelectedDays", StringComparison.OrdinalIgnoreCase) ? s["daily"]?["days"]?.DeepClone() : null,
        };
        if (Enabled(s["monthly"])) return new JsonObject { ["kind"] = "monthly", ["time"] = Value(s["monthly"], "localTime") };
        if (Enabled(s["periodically"])) return new JsonObject
        {
            ["kind"] = "periodically", ["frequency"] = Value(s["periodically"], "frequency"),
            ["unit"] = Text(s["periodically"], "periodicallyKind")?.ToLowerInvariant(),
        };
        if (Enabled(s["continuously"])) return new JsonObject { ["kind"] = "continuous" };
        if (Enabled(s["afterThisJob"])) return new JsonObject { ["kind"] = "after", ["afterJob"] = Value(s["afterThisJob"], "jobName") };
        return new JsonObject { ["kind"] = "manual" };
    }

    internal static JsonArray MapRepositories(IReadOnlyList<JsonNode> states, IReadOnlyList<JsonNode> configs)
    {
        var byId = configs.Where(c => Text(c, "id") is not null).GroupBy(c => Text(c, "id")!).ToDictionary(g => g.Key, g => g.First());
        return new JsonArray(states.Select(s =>
        {
            var config = Text(s, "id") is { } id ? byId.GetValueOrDefault(id) : null;
            var (immutable, days) = config is null ? (null, null) : Immutability(config);
            return (JsonNode?)new JsonObject
            {
                ["id"] = Value(s, "id"), // nur für die Zuordnung des Konfigurations-Backups; das Modell übernimmt es nicht
                ["name"] = Value(s, "name"),
                ["type"] = Value(s, "type"),
                ["path"] = Value(s, "path"),
                ["host"] = Value(s, "hostName"),
                // Veeam rechnet in GB zur Basis 1024.
                ["capacityBytes"] = Gigabytes(s, "capacityGB"),
                ["freeBytes"] = Gigabytes(s, "freeGB"),
                ["immutable"] = immutable,
                ["immutableDays"] = days,
            };
        }).ToArray());
    }

    /// <summary>
    /// Unveränderbarkeit steht je Repository-Art an anderer Stelle (gehärtetes Linux-Repository:
    /// makeRecentBackupsImmutableDays; Objektspeicher: immutability.isEnabled/daysCount). Gesucht wird im ganzen Objekt.
    /// </summary>
    internal static (bool? Enabled, long? Days) Immutability(JsonNode config)
    {
        bool? enabled = null;
        long? days = null;
        foreach (var (key, value) in Walk(config))
        {
            if (key.Equals("makeRecentBackupsImmutableDays", StringComparison.OrdinalIgnoreCase) && Long(value) is { } d)
            {
                enabled = (enabled ?? false) || d > 0;
                days ??= d > 0 ? d : null;
            }
            else if (key.Equals("immutability", StringComparison.OrdinalIgnoreCase) && value is JsonObject imm)
            {
                if (imm["isEnabled"] is JsonValue v && v.TryGetValue<bool>(out var on)) enabled = (enabled ?? false) || on;
                if (Long(imm["daysCount"]) is { } dc && dc > 0) days ??= dc;
            }
        }
        // Keine Angabe gefunden: Diese Art kennt keine Unveränderbarkeit.
        return (enabled ?? false, days);
    }

    private static IEnumerable<(string Key, JsonNode? Value)> Walk(JsonNode? node)
    {
        if (node is not JsonObject obj) yield break;
        foreach (var (key, value) in obj)
        {
            yield return (key, value);
            foreach (var inner in Walk(value)) yield return inner;
        }
    }

    internal static JsonArray MapProxies(IReadOnlyList<JsonNode> proxies) => new(proxies.Select(p => (JsonNode?)new JsonObject
    {
        ["name"] = Value(p, "name"),
        ["type"] = Value(p, "type"),
        ["maxTasks"] = Value(p["server"], "maxTaskCount"),
        ["transportMode"] = Value(p["server"], "transportMode"),
    }).ToArray());

    internal static JsonArray MapManagedServers(IReadOnlyList<JsonNode> servers) => new(servers.Select(s => (JsonNode?)new JsonObject
    {
        ["name"] = Value(s, "name"),
        ["type"] = Value(s, "type"),
        ["description"] = Value(s, "description"),
        ["status"] = Value(s, "status"),
    }).ToArray());

    internal static JsonObject MapConfigBackup(JsonNode? c, JsonNode? repositories)
    {
        var repoId = Text(c, "backupRepositoryId");
        var repo = repositories is JsonArray list ? list.FirstOrDefault(r => repoId is not null && Text(r, "id") == repoId) : null;
        return new JsonObject
        {
            ["enabled"] = Value(c, "isEnabled"),
            ["repository"] = repo is null ? (repoId is null ? null : JsonValue.Create(repoId)) : Value(repo, "name"),
            ["restorePoints"] = Value(c, "restorePointsToKeep"),
            ["lastSuccess"] = Value(c?["lastSuccessfulBackup"], "lastSuccessfulTime"),
            ["encrypted"] = Value(c?["encryption"], "isEnabled"),
        };
    }

    private static bool Enabled(JsonNode? node) => node?["isEnabled"] is JsonValue v && v.TryGetValue<bool>(out var b) && b;

    private static JsonNode? Value(JsonNode? node, string key) => node?[key] is JsonValue v ? v.DeepClone() : null;

    private static string? Text(JsonNode? node, string key) => node?[key] is JsonValue v ? v.ToString() : null;

    private static long? Long(JsonNode? node, string key) => Long(node?[key]);

    private static long? Long(JsonNode? value) =>
        value is JsonValue v && decimal.TryParse(v.ToString(), NumberStyles.Float, CultureInfo.InvariantCulture, out var d) ? (long)d : null;

    private static JsonNode? Gigabytes(JsonNode? node, string key) =>
        node?[key] is JsonValue v && decimal.TryParse(v.ToString(), NumberStyles.Float, CultureInfo.InvariantCulture, out var gb)
            ? JsonValue.Create(decimal.Round(gb * 1024 * 1024 * 1024))
            : null;

}
