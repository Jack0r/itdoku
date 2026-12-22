using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using ItDoku.Collectors.Engine;
using ItDoku.Core;
using ItDoku.Core.Scope;
using ItDoku.Transports.Http;

namespace ItDoku.Collectors.Veeam;

/// <summary>
/// Veeam REST API (from v12): logon with a token (password grant), then only GET, logoff at the end so that no valid refresh
/// token remains. Each part is its own section: if the role lacks a permission (e.g. for the configuration backup), the other
/// parts are kept.
/// </summary>
internal static class VeeamRest
{
    /// <summary>Oldest revision of v12; newer servers still understand it.</summary>
    public const string ApiVersion = "1.1-rev0";
    private const int PageSize = 200;
    // Protection against a response that never ends (e.g. wrong count): 100 pages of 200 entries.
    private const int MaxPages = 100;

    public static Uri BaseUri(string host) => new UriBuilder(Uri.UriSchemeHttps, host, VeeamCollector.RestPort).Uri;

    internal static HttpWritePolicy Policy() =>
        new HttpWritePolicy().AllowLoginPost("/api/oauth2/token").AllowLogoutPost("/api/oauth2/logout");

    /// <returns>The model, or null if the API is not usable (reason as a hint in the result).</returns>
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
            // Not reachable, no Veeam from v12 or timeout: not a logon error, the other path can succeed.
            ctx.Output.Warnings.Add(Tr($"REST API not usable ({ex.Innermost().Message})."));
            return null;
        }
        // Deliberately no MarkAuthenticated: the certificate is unchecked on first contact, a foreign service could "accept"
        // any password. So a token here does not confirm the profile for the rest of the run.
        http.SetBearer(token);

        var raw = new JsonObject();
        try
        {
            await ctx.SectionAsync(Tr("Read server"), async () => raw["server"] = MapServer(await GetAsync(http, baseUri, "api/v1/serverInfo", ct).ConfigureAwait(false))).ConfigureAwait(false);
            await ctx.SectionAsync(Tr("Read license"), async () => raw["license"] = MapLicense(await GetAsync(http, baseUri, "api/v1/license", ct).ConfigureAwait(false))).ConfigureAwait(false);
            await ctx.SectionAsync(Tr("Read jobs"), async () =>
            {
                var states = await GetAllAsync(http, baseUri, "api/v1/jobs/states", ct).ConfigureAwait(false);
                var configs = await GetAllAsync(http, baseUri, "api/v1/jobs", ct).ConfigureAwait(false);
                raw["jobs"] = MapJobs(states, configs);
            }).ConfigureAwait(false);
            await ctx.SectionAsync(Tr("Read repositories"), async () =>
            {
                var states = await GetAllAsync(http, baseUri, "api/v1/backupInfrastructure/repositories/states", ct).ConfigureAwait(false);
                var configs = await GetAllAsync(http, baseUri, "api/v1/backupInfrastructure/repositories", ct).ConfigureAwait(false);
                raw["repositories"] = MapRepositories(states, configs);
            }).ConfigureAwait(false);
            await ctx.SectionAsync(Tr("Read proxies"), async () =>
                raw["proxies"] = MapProxies(await GetAllAsync(http, baseUri, "api/v1/backupInfrastructure/proxies", ct).ConfigureAwait(false))).ConfigureAwait(false);
            await ctx.SectionAsync(Tr("Read managed servers"), async () =>
                raw["managedServers"] = MapManagedServers(await GetAllAsync(http, baseUri, "api/v1/backupInfrastructure/managedServers", ct).ConfigureAwait(false))).ConfigureAwait(false);
            await ctx.SectionAsync(Tr("Read configuration backup"), async () =>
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
            : throw new IOException(Tr("REST API logon: no token in the response"));
    }

    /// <summary>
    /// Own short timeout, independent of the job: the token should be revoked even after abort or timeout.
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
            // Logoff is cleanup and must not discard the result. If it fails, the refresh token stays valid until it expires;
            // the audit log records the attempt.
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
            // The password was accepted at login; a 401 now concerns the token (expired, revoked). Section error instead of
            // disabling the profile, which would affect all remaining targets. Without an inner exception, otherwise it would
            // count as fatal.
            throw new IOException(Tr($"{path}: token rejected (HTTP 401)"));
        }
    }

    /// <summary>
    /// Page by page via skip/limit until the reported total is reached. If it is missing, continue as long as pages are full
    /// (otherwise it would be silently cut off after the first page).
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
        throw new IOException(Tr($"{path}: more than {MaxPages * PageSize} entries, reading aborted"));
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

    /// <summary>The states are the basis (they contain all jobs); settings are added from the job list.</summary>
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
                ["id"] = Value(s, "id"), // only for mapping the configuration backup; the model does not take it over
                ["name"] = Value(s, "name"),
                ["type"] = Value(s, "type"),
                ["path"] = Value(s, "path"),
                ["host"] = Value(s, "hostName"),
                // Veeam calculates GB on base 1024.
                ["capacityBytes"] = Gigabytes(s, "capacityGB"),
                ["freeBytes"] = Gigabytes(s, "freeGB"),
                ["immutable"] = immutable,
                ["immutableDays"] = days,
            };
        }).ToArray());
    }

    /// <summary>
    /// Immutability is in a different place for each repository type (hardened Linux repository:
    /// makeRecentBackupsImmutableDays; object storage: immutability.isEnabled/daysCount). The whole object is searched.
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
        // No value found: this type has no immutability.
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
