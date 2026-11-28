using System.Text.Json.Nodes;

namespace ItDoku.Collectors.Veeam;

/// <summary>
/// Gemeinsames Datenmodell beider Lesewege (REST und PowerShell). Eine Stelle für die erlaubten Felder:
/// Was hier nicht steht, gelangt nicht in die Rohdaten. Fehlt ein Teil (null), wurde er nicht gelesen;
/// ein leeres Array heißt „keine“.
/// </summary>
internal static class VeeamModel
{
    private static readonly string[] ServerKeys = ["name", "version", "database"];
    private static readonly string[] LicenseKeys = ["status", "type", "edition", "expires", "supportExpires", "licensedTo", "instancesLicensed", "instancesUsed"];
    private static readonly string[] JobKeys = ["name", "type", "description", "enabled", "lastResult", "lastRun", "nextRun", "repository"];
    /// <summary>kind: daily, monthly, periodically, continuous, after, manual.</summary>
    private static readonly string[] ScheduleKeys = ["kind", "time", "days", "frequency", "unit", "afterJob"];
    /// <summary>type: points (Wiederherstellungspunkte) oder days.</summary>
    private static readonly string[] RetentionKeys = ["type", "quantity"];
    private static readonly string[] RepositoryKeys = ["name", "type", "path", "host", "capacityBytes", "freeBytes", "immutable", "immutableDays"];
    private static readonly string[] ProxyKeys = ["name", "type", "maxTasks", "transportMode"];
    private static readonly string[] ServerListKeys = ["name", "type", "description", "status"];
    private static readonly string[] ConfigBackupKeys = ["enabled", "repository", "restorePoints", "lastSuccess", "lastResult", "encrypted"];

    public static JsonObject Sanitize(JsonObject raw, string source) => new()
    {
        ["source"] = source,
        ["server"] = Pick(raw["server"], ServerKeys),
        ["license"] = Pick(raw["license"], LicenseKeys),
        ["jobs"] = Map(raw["jobs"], j =>
        {
            var job = Pick(j, JobKeys)!;
            job["schedule"] = Pick(j["schedule"], ScheduleKeys);
            job["retention"] = Pick(j["retention"], RetentionKeys);
            return job;
        }),
        ["repositories"] = Map(raw["repositories"], r => Pick(r, RepositoryKeys)!),
        ["proxies"] = Map(raw["proxies"], p => Pick(p, ProxyKeys)!),
        ["managedServers"] = Map(raw["managedServers"], s => Pick(s, ServerListKeys)!),
        ["configBackup"] = Pick(raw["configBackup"], ConfigBackupKeys),
    };

    /// <summary>Nur einfache Werte (und Listen einfacher Werte) der erlaubten Felder.</summary>
    private static JsonObject? Pick(JsonNode? source, string[] keys)
    {
        if (source is not JsonObject obj) return null;
        var result = new JsonObject();
        foreach (var key in keys)
        {
            var value = obj.FirstOrDefault(p => string.Equals(p.Key, key, StringComparison.OrdinalIgnoreCase)).Value;
            result[key] = value switch
            {
                JsonValue v => v.DeepClone(),
                JsonArray a when a.All(x => x is JsonValue) => a.DeepClone(),
                _ => null,
            };
        }
        return result;
    }

    private static JsonArray? Map(JsonNode? source, Func<JsonNode, JsonObject> map) =>
        source is JsonArray a ? new JsonArray(a.Where(x => x is JsonObject).Select(x => (JsonNode?)map(x!)).ToArray()) : null;
}
