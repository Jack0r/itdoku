using System.Globalization;
using System.Text.Json.Nodes;
using ItDoku.Collectors.NetCli;

namespace ItDoku.Collectors.Wlan;

/// <summary>
/// Gemeinsames Datenmodell der WLAN-Controller-Leser: Jeder Hersteller füllt dieselben Listen, Dokument und Hinweise kennen nur
/// dieses Format. Übernommen werden nur ausgewählte Felder, nie ganze Antworten: So gelangt keine Passphrase, kein
/// RADIUS-Secret und kein Geräteschlüssel in die Rohdaten. Clients (Stationen) liest ITDoku gar nicht.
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
    /// <summary>Administratoren: nur Name und Rolle. null, wenn die API sie nicht liefert (dann kein „keine Administratoren“).</summary>
    public JsonArray? Admins { get; set; }

    public IEnumerable<string> Truncated() =>
        new (string Name, JsonArray? List)[]
        {
            ("Sites", Sites), ("Geräte", Devices), ("SSIDs", Ssids), ("Netze", Networks), ("RADIUS-Profile", Radius), ("Administratoren", Admins),
        }.Where(x => x.List?.Count >= MaxRows).Select(x => x.Name);

    public static void Add(JsonArray list, JsonObject row)
    {
        if (row.Count > 0 && list.Count < MaxRows) list.Add(row);
    }

    /// <summary>Text aus dem Gerät, bereinigt (Steuerzeichen, Länge).</summary>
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

    /// <summary>VLAN als Zahl, wenn es eine ist, sonst als Text (z. B. ein Name oder eine Liste).</summary>
    public static void SetVlan(JsonObject row, string? vlan)
    {
        if (vlan is null) return;
        if (long.TryParse(vlan, NumberStyles.None, CultureInfo.InvariantCulture, out var n)) SetNumber(row, "vlan", n);
        else SetText(row, "vlan", vlan);
    }

    public JsonObject ToJson(WlanPlatform platform, int port) => ToJson(platform.Id, platform.Vendor, platform.Family, port);

    /// <summary>Auch für Controller, die nicht über ihre API gelesen werden (9800 über die SSH-CLI).</summary>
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
/// Hinweise auf Auffälliges, nur aus dem gemeinsamen Modell: offene SSIDs, WEP, WPA(1)/TKIP, nicht verbundene Geräte und
/// verfügbare Firmware-Updates. Reine Funktion, damit sie für jeden Hersteller gleich gilt.
/// </summary>
public static class WlanFindings
{
    internal const int MaxNames = 10;

    public static JsonArray Evaluate(JsonObject data)
    {
        var findings = new List<string>();
        foreach (var s in Items(data["ssids"]).Where(s => Bool(s, "enabled") != false))
        {
            var name = $"„{Str(s, "name") ?? "?"}“" + (Str(s, "site") is { } site ? $" (Site {site})" : "");
            switch (Str(s, "securityClass"))
            {
                case "open":
                    findings.Add($"SSID {name} ist offen (ohne Verschlüsselung){(Bool(s, "guest") == true ? ", als Gastnetz eingerichtet" : "")}.");
                    break;
                case "wep":
                    findings.Add($"SSID {name} verwendet WEP (gilt als gebrochen).");
                    break;
            }
            if (Bool(s, "legacyWpa") == true) findings.Add($"SSID {name} erlaubt WPA (Version 1) bzw. TKIP (veraltet).");
        }
        var devices = Items(data["devices"]).ToList();
        var offline = devices.Where(d => Bool(d, "connected") == false).ToList();
        if (offline.Count > 0) findings.Add($"{Count(offline.Count, "Gerät ist", "Geräte sind")} nicht mit dem Controller verbunden: {Names(offline)}.");
        var updates = devices.Where(d => Bool(d, "updateAvailable") == true).ToList();
        if (updates.Count > 0) findings.Add($"Für {Count(updates.Count, "Gerät", "Geräte")} meldet der Controller ein Firmware-Update: {Names(updates)}.");
        return new JsonArray(findings.Select(f => (JsonNode)JsonValue.Create(f)!).ToArray());
    }

    private static IEnumerable<JsonObject> Items(JsonNode? node) => node is JsonArray a ? a.OfType<JsonObject>() : [];

    private static string? Str(JsonObject o, string key) => o[key] is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;

    private static bool? Bool(JsonObject o, string key) => o[key] is JsonValue v && v.TryGetValue<bool>(out var b) ? b : null;

    private static string Names(List<JsonObject> rows) =>
        string.Join(", ", rows.Take(MaxNames).Select(r => Str(r, "name") ?? Str(r, "mac") ?? "?"))
        + (rows.Count > MaxNames ? $" und {rows.Count - MaxNames} weitere" : "");

    private static string Count(int n, string one, string many) => n == 1 ? $"1 {one}" : $"{n} {many}";
}
