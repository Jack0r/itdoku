using System.Globalization;
using System.Text.Json.Nodes;
using ItDoku.Collectors.Firewall;
using ItDoku.Collectors.NetCli;

namespace ItDoku.Collectors.Wlan;

/// <summary>
/// Common data model of the WLAN controller readers: every vendor fills the same lists, document and notes only know this
/// format. Only selected fields are taken over, never whole responses: so no passphrase, no RADIUS secret and no device key
/// gets into the raw data. ITDoku does not read clients (stations) at all.
/// </summary>
internal sealed class WlanData
{
    internal const int MaxRows = 5000;

    public JsonObject System { get; } = new();
    public JsonArray Sites { get; } = [];
    public JsonArray Devices { get; } = [];
    public JsonArray Ssids { get; } = [];
    public JsonArray Networks { get; } = [];
    public JsonArray Radius { get; } = [];
    /// <summary>Administrators: name and role only. null if the API does not deliver them (then no "no
    /// administrators").</summary>
    public JsonArray? Admins { get; set; }

    public IEnumerable<string> Truncated() =>
        new (string Name, JsonArray? List)[]
        {
            ("Sites", Sites), (Tr("Devices"), Devices), ("SSIDs", Ssids), (Tr("Networks"), Networks), (Tr("RADIUS profiles"), Radius), (Tr("Administrators"), Admins),
        }.Where(x => x.List?.Count >= MaxRows).Select(x => x.Name);

    public static void Add(JsonArray list, JsonObject row)
    {
        if (row.Count > 0 && list.Count < MaxRows) list.Add(row);
    }

    /// <summary>Text from the device, sanitized (control characters, length).</summary>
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

    /// <summary>VLAN as a number if it is one, otherwise as text (e.g. a name or a list).</summary>
    public static void SetVlan(JsonObject row, string? vlan)
    {
        if (vlan is null) return;
        if (long.TryParse(vlan, NumberStyles.None, CultureInfo.InvariantCulture, out var n)) SetNumber(row, "vlan", n);
        else SetText(row, "vlan", vlan);
    }

    public JsonObject ToJson(WlanPlatform platform, int port) => ToJson(platform.Id, platform.Vendor, platform.Family, port);

    /// <summary>Also for controllers that are not read via their API (9800 via the SSH CLI).</summary>
    public JsonObject ToJson(string platformId, string vendor, string family, int port)
    {
        var o = new JsonObject
        {
            ["platform"] = platformId,
            ["vendor"] = vendor,
            ["family"] = family,
            ["port"] = port,
            ["system"] = System,
            ["sites"] = Sites,
            ["devices"] = Devices,
            ["ssids"] = Ssids,
            ["networks"] = Networks,
            ["radius"] = Radius,
        };
        if (Admins is not null) o["admins"] = Admins;
        o["findings"] = WlanFindings.Evaluate(o);
        return o;
    }
}

/// <summary>
/// Notes on anything conspicuous, only from the common model: open SSIDs, WEP, WPA(1)/TKIP, disconnected devices and available
/// firmware updates. Pure function so that it applies equally to every vendor.
/// </summary>
public static class WlanFindings
{
    internal const int MaxNames = 10;

    public static JsonArray Evaluate(JsonObject data)
    {
        var findings = new List<string>();
        foreach (var s in Items(data["ssids"]).Where(s => Bool(s, "enabled") != false))
        {
            var name = FirewallFindings.Quoted(Str(s, "name") ?? "?") + (Str(s, "site") is { } site ? Tr($" (site {site})") : "");
            switch (Str(s, "securityClass"))
            {
                case "open":
                    findings.Add(Tr($"SSID {name} is open (no encryption){(Bool(s, "guest") == true ? Tr(", set up as a guest network") : "")}."));
                    break;
                case "wep":
                    findings.Add(Tr($"SSID {name} uses WEP (considered broken)."));
                    break;
            }
            if (Bool(s, "legacyWpa") == true) findings.Add(Tr($"SSID {name} allows WPA (version 1) or TKIP (outdated)."));
        }
        var devices = Items(data["devices"]).ToList();
        var offline = devices.Where(d => Bool(d, "connected") == false).ToList();
        if (offline.Count > 0) findings.Add(Tr($"{Count(offline.Count, Tr("device is"), Tr("devices are"))} not connected to the "
                                               + $"controller: {Names(offline)}."));
        var updates = devices.Where(d => Bool(d, "updateAvailable") == true).ToList();
        if (updates.Count > 0) findings.Add(Tr($"The controller reports a firmware update for "
                                               + $"{Count(updates.Count, Tr("Device"), Tr("Devices"))}: {Names(updates)}."));
        return new JsonArray(findings.Select(f => (JsonNode)JsonValue.Create(f)!).ToArray());
    }

    private static IEnumerable<JsonObject> Items(JsonNode? node) => node is JsonArray a ? a.OfType<JsonObject>() : [];

    private static string? Str(JsonObject o, string key) => o[key] is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;

    private static bool? Bool(JsonObject o, string key) => o[key] is JsonValue v && v.TryGetValue<bool>(out var b) ? b : null;

    private static string Names(List<JsonObject> rows) =>
        string.Join(", ", rows.Take(MaxNames).Select(r => Str(r, "name") ?? Str(r, "mac") ?? "?"))
        + (rows.Count > MaxNames ? Tr($" and {rows.Count - MaxNames} more") : "");

    private static string Count(int n, string one, string many) => n == 1 ? $"1 {one}" : $"{n} {many}";
}
