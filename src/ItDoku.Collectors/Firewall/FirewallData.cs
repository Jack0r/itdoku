using System.Globalization;
using System.Text.RegularExpressions;
using System.Text.Json.Nodes;
using ItDoku.Collectors.NetCli;
using ItDoku.Collectors.StorageCli;

namespace ItDoku.Collectors.Firewall;

/// <summary>
/// Common data model of the firewall readers: every vendor fills the same lists, document and notes know only this format. Only
/// selected fields are taken over, never whole responses: so no secret (PSK, hash, private key, community) gets into the raw
/// data. Free texts (comments, descriptions) are additionally redacted.
/// </summary>
internal sealed partial class FirewallData
{
    internal const int MaxRows = 5000;
    internal const int MaxListItems = 200;

    public JsonObject System { get; } = new();
    public JsonArray Interfaces { get; } = [];
    public JsonArray Zones { get; } = [];
    public JsonArray Rules { get; } = [];
    public JsonArray Nat { get; } = [];
    public JsonArray Vpn { get; } = [];
    public JsonArray Routes { get; } = [];
    public JsonArray Addresses { get; } = [];
    public JsonArray Services { get; } = [];
    public JsonArray Admins { get; } = [];
    /// <summary>DNS, NTP, syslog, SNMP and remote access (SSL VPN/GlobalProtect).</summary>
    public JsonObject Settings { get; } = new();
    /// <summary>Whether the device supplied hit counts for the rules (otherwise no note "without hits").</summary>
    public bool HitCounts { get; set; }

    /// <summary>Lists that reached the maximum number (name for the note).</summary>
    public IEnumerable<string> Truncated() =>
        new (string Name, JsonArray List)[]
        {
            (Tr("Interfaces"), Interfaces), (Tr("Zones"), Zones), (ItDoku.Core.Model.FirewallSections.RulesList, Rules), ("NAT", Nat), ("VPN", Vpn), (Tr("Routes"), Routes),
            (Tr("Address objects"), Addresses), (Tr("Service objects"), Services), (Tr("Administrators"), Admins),
        }.Where(x => x.List.Count >= MaxRows).Select(x => x.Name);

    public static void Add(JsonArray list, JsonObject row)
    {
        if (row.Count > 0 && list.Count < MaxRows) list.Add(row);
    }

    /// <summary>Cleaned, unique list (names of objects, interfaces); the vendors' "all"/"ALL" becomes "any".</summary>
    public static JsonArray List(IEnumerable<string?> values, bool normalizeAny = true)
    {
        var list = new JsonArray();
        foreach (var v in values.Select(NetCliParser.Text).OfType<string>().Select(v => normalizeAny ? AnyName(v) : v).Distinct(StringComparer.Ordinal).Take(MaxListItems))
            list.Add(v);
        return list;
    }

    /// <summary>Vendor words for "everything" (FortiGate "all"/"ALL", PAN-OS and Sophos "any"/"Any") uniformly as
    /// "any".</summary>
    public static string AnyName(string value) =>
        value.Equals("all", StringComparison.OrdinalIgnoreCase) || value.Equals("any", StringComparison.OrdinalIgnoreCase) ? "any" : value;

    /// <summary>Free text (comment, description): cleaned and redacted like the storage outputs.</summary>
    public static string? Free(string? text) =>
        NetCliParser.Text(text) is { } t ? NetCliParser.Text(RedactFree(t)) : null;

    /// <summary>Redaction of free texts without cleaning and truncating; also for the free texts of the storage APIs.</summary>
    internal static string RedactFree(string text) =>
        FreeSecret().Replace(StorageCliCollector.Redact(text), m => m.Groups["key"].Value + " " + ConfigRedactor.Mark);

    /// <summary>
    /// In addition to the redaction of the storage outputs: comments on firewalls often name credentials without a separator
    /// ("VPN PSK Summer2024", "password Summer2024"). The word after it is redacted, even if it was none (rather too much).
    /// </summary>
    [GeneratedRegex(@"(?<key>\b(?:\w*kennwort|\w*passwort|\w*password|passwd|pwd|pw|psk|pre-?shared[ _-]?key|schlüssel|geheimnis|secret|key(?=\s*[:=]))\b)\s*[:=]?\s*[^\s<:=]\S*",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 1000)]
    private static partial Regex FreeSecret();

    public static void SetText(JsonObject o, string key, string? value)
    {
        if (NetCliParser.Text(value) is { } t) o[key] = t;
    }

    public static void SetNumber(JsonObject o, string key, long? value)
    {
        if (value is { } v) o[key] = v;
    }

    public static void SetBool(JsonObject o, string key, bool? value)
    {
        if (value is { } v) o[key] = v;
    }

    public JsonObject ToJson(FirewallPlatform platform, int port)
    {
        var o = new JsonObject
        {
            ["platform"] = platform.Id,
            ["vendor"] = platform.Vendor,
            ["family"] = platform.Family,
            ["port"] = port,
            ["system"] = System,
            ["interfaces"] = Interfaces,
            ["zones"] = Zones,
            ["rules"] = Rules,
            ["nat"] = Nat,
            ["vpn"] = Vpn,
            ["routes"] = Routes,
            ["addresses"] = Addresses,
            ["services"] = Services,
            ["admins"] = Admins,
            ["settings"] = Settings,
            ["hitCounts"] = HitCounts,
        };
        o["findings"] = FirewallFindings.Evaluate(o);
        return o;
    }

    public static string Num(long v) => v.ToString(CultureInfo.InvariantCulture);
}

/// <summary>
/// Notes on anything conspicuous, only from what the device supplies (no assessment of the individual rules): rules that allow
/// everything, disabled rules, allow rules without a log, active rules without hits (only with counters), missing NTP/syslog
/// servers, management via WAN, unencrypted SNMP. Pure function, so that it applies equally to every vendor.
/// </summary>
public static class FirewallFindings
{
    /// <summary>A note names at most this many rule names; the rest is given as a count.</summary>
    internal const int MaxNames = 10;

    public static JsonArray Evaluate(JsonObject data)
    {
        var findings = new List<string>();
        var rules = Items(data["rules"]).ToList();
        bool Allow(JsonObject r) => Str(r, "action") == "allow" && Bool(r, "enabled") != false;

        // Rules with users or groups apply only after logon: not "any traffic".
        foreach (var r in rules.Where(r => Allow(r) && Has(r, "source", "any") && Has(r, "destination", "any") && Has(r, "service", "any")
                                           && (r["application"] is null || Has(r, "application", "any")) && r["users"] is not JsonArray { Count: > 0 }))
            findings.Add(Tr($"Rule {Label(r)} allows all traffic (source, destination and service \"any\")."));

        var disabled = rules.Where(r => Bool(r, "enabled") == false).ToList();
        if (disabled.Count > 0) findings.Add(Tr($"{Count(disabled.Count, Tr("rule is"), Tr("rules are"))} disabled: {Names(disabled)}."));

        var noLog = rules.Where(r => Allow(r) && Bool(r, "log") == false).ToList();
        if (noLog.Count > 0) findings.Add(Tr($"{Count(noLog.Count, Tr("allow rule logs"), Tr("allow rules log"))} no traffic: "
                                             + $"{Names(noLog)}."));

        if (data["hitCounts"]?.GetValue<bool>() == true)
        {
            var unused = rules.Where(r => Allow(r) && r["hits"] is JsonValue h && h.GetValue<long>() == 0).ToList();
            if (unused.Count > 0)
                findings.Add(Tr($"{Count(unused.Count, Tr("active rule has"), Tr("active rules have"))} no hits since the last "
                                + $"restart or counter reset: {Names(unused)}."));
        }

        var settings = data["settings"] as JsonObject;
        // Only if the device supplied the list: if it is missing (no permissions, section failed), no note.
        if (settings?["ntp"] is JsonArray { Count: 0 }) findings.Add(Tr("No NTP server configured."));
        if (settings?["syslog"] is JsonArray { Count: 0 }) findings.Add(Tr("No external log server (syslog, FortiAnalyzer, Panorama or "
                                                                         + "similar) configured."));
        if (settings?["snmpV2c"]?.GetValue<bool>() == true) findings.Add(Tr("SNMPv1/v2c community configured (unencrypted)."));

        foreach (var i in Items(data["interfaces"]).Where(i => i["wanAccess"] is JsonArray a && a.Count > 0))
            findings.Add(Tr($"Management over WAN interface {Str(i, "name")} allowed ({string.Join(", ", ((JsonArray)i["wanAccess"]!).Select(x => x!.ToString()))})."));

        return new JsonArray(findings.Select(f => (JsonNode)JsonValue.Create(f)!).ToArray());
    }

    private static IEnumerable<JsonObject> Items(JsonNode? node) => node is JsonArray a ? a.OfType<JsonObject>() : [];

    private static string? Str(JsonObject o, string key) => o[key] is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;

    private static bool? Bool(JsonObject o, string key) => o[key] is JsonValue v && v.TryGetValue<bool>(out var b) ? b : null;

    private static bool Has(JsonObject o, string key, string value) =>
        o[key] is JsonArray a && a.Any(x => x is JsonValue v && v.TryGetValue<string>(out var s) && s == value);

    /// <summary>Text in the quotation marks of the language.</summary>
    internal static string Quoted(string text) => Tr($"\"{text}\"");

    /// <summary>Name, number and direction: "LAN → WAN" and "WAN → LAN" are very different findings.</summary>
    private static string Label(JsonObject r)
    {
        var parts = new List<string>();
        if (r["position"] is JsonValue p) parts.Add(Tr($"No. {p}"));
        if (r["from"] is JsonArray { Count: > 0 } from && r["to"] is JsonArray { Count: > 0 } to)
            parts.Add($"{string.Join(", ", from.Select(x => x!.ToString()))} → {string.Join(", ", to.Select(x => x!.ToString()))}");
        return Quoted(Str(r, "name") ?? Str(r, "id") ?? "?") + (parts.Count > 0 ? $" ({string.Join(", ", parts)})" : "");
    }

    private static string Names(List<JsonObject> rules) =>
        string.Join(", ", rules.Take(MaxNames).Select(r => Str(r, "name") ?? Str(r, "id") ?? "?"))
        + (rules.Count > MaxNames ? Tr($" and {rules.Count - MaxNames} more") : "");

    private static string Count(int n, string one, string many) => n == 1 ? $"1 {one}" : $"{n} {many}";
}
