using System.Globalization;
using System.Text.RegularExpressions;
using System.Text.Json.Nodes;
using ItDoku.Collectors.NetCli;
using ItDoku.Collectors.StorageCli;

namespace ItDoku.Collectors.Firewall;

/// <summary>
/// Gemeinsames Datenmodell der Firewall-Leser: Jeder Hersteller füllt dieselben Listen, Dokument und Hinweise kennen nur
/// dieses Format. Übernommen werden nur ausgewählte Felder, nie ganze Antworten: So gelangt kein Geheimnis (PSK, Hash,
/// privater Schlüssel, Community) in die Rohdaten. Freitexte (Kommentare, Beschreibungen) werden zusätzlich geschwärzt.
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
    /// <summary>DNS, NTP, Syslog, SNMP und Fernzugriff (SSL-VPN/GlobalProtect).</summary>
    public JsonObject Settings { get; } = new();
    /// <summary>Ob das Gerät Trefferzähler der Regeln geliefert hat (sonst kein Hinweis „ohne Treffer“).</summary>
    public bool HitCounts { get; set; }

    /// <summary>Listen, die die Höchstzahl erreicht haben (Name für den Hinweis).</summary>
    public IEnumerable<string> Truncated() =>
        new (string Name, JsonArray List)[]
        {
            ("Schnittstellen", Interfaces), ("Zonen", Zones), (ItDoku.Core.Model.FirewallSections.RulesList, Rules), ("NAT", Nat), ("VPN", Vpn), ("Routen", Routes),
            ("Adressobjekte", Addresses), ("Dienstobjekte", Services), ("Administratoren", Admins),
        }.Where(x => x.List.Count >= MaxRows).Select(x => x.Name);

    public static void Add(JsonArray list, JsonObject row)
    {
        if (row.Count > 0 && list.Count < MaxRows) list.Add(row);
    }

    /// <summary>Bereinigte, eindeutige Liste (Namen von Objekten, Schnittstellen); „all“/„ALL“ der Hersteller wird „any“.</summary>
    public static JsonArray List(IEnumerable<string?> values, bool normalizeAny = true)
    {
        var list = new JsonArray();
        foreach (var v in values.Select(NetCliParser.Text).OfType<string>().Select(v => normalizeAny ? AnyName(v) : v).Distinct(StringComparer.Ordinal).Take(MaxListItems))
            list.Add(v);
        return list;
    }

    /// <summary>Herstellerwörter für „alles“ (FortiGate „all“/„ALL“, PAN-OS und Sophos „any“/„Any“) einheitlich als „any“.</summary>
    public static string AnyName(string value) =>
        value.Equals("all", StringComparison.OrdinalIgnoreCase) || value.Equals("any", StringComparison.OrdinalIgnoreCase) ? "any" : value;

    /// <summary>Freitext (Kommentar, Beschreibung): bereinigt und wie die Speicher-Ausgaben geschwärzt.</summary>
    public static string? Free(string? text) =>
        NetCliParser.Text(text) is { } t ? NetCliParser.Text(RedactFree(t)) : null;

    /// <summary>Schwärzung der Freitexte ohne Bereinigen und Kürzen; auch für die Freitexte der Speicher-APIs.</summary>
    internal static string RedactFree(string text) =>
        FreeSecret().Replace(StorageCliCollector.Redact(text), m => m.Groups["key"].Value + " " + ConfigRedactor.Mark);

    /// <summary>
    /// Zusätzlich zur Schwärzung der Speicher-Ausgaben: Kommentare an Firewalls nennen Zugangsdaten oft ohne Trennzeichen
    /// („VPN PSK Sommer2024“, „Kennwort Sommer2024“). Das Wort danach wird geschwärzt, auch wenn es keins war (lieber zu viel).
    /// </summary>
    [GeneratedRegex(@"(?<key>\b(?:kennwort|passwort|password|passwd|pwd|pw|psk|pre-?shared[ _-]?key|schlüssel|secret)\b)\s*[:=]?\s*[^\s<:=]\S*",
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
/// Hinweise auf Auffälliges, nur aus dem, was das Gerät liefert (keine Bewertung der Regeln im Einzelnen): Regeln, die alles
/// erlauben, deaktivierte Regeln, erlaubende Regeln ohne Protokoll, aktive Regeln ohne Treffer (nur mit Zählern), fehlende
/// NTP-/Syslog-Server, Verwaltung über WAN, unverschlüsseltes SNMP. Reine Funktion, damit sie für jeden Hersteller gleich gilt.
/// </summary>
public static class FirewallFindings
{
    /// <summary>So viele Regelnamen nennt ein Hinweis höchstens; der Rest steht als Anzahl.</summary>
    internal const int MaxNames = 10;

    public static JsonArray Evaluate(JsonObject data)
    {
        var findings = new List<string>();
        var rules = Items(data["rules"]).ToList();
        bool Allow(JsonObject r) => Str(r, "action") == "allow" && Bool(r, "enabled") != false;

        // Regeln mit Benutzern oder Gruppen gelten nur nach Anmeldung: kein „jeder Verkehr“.
        foreach (var r in rules.Where(r => Allow(r) && Has(r, "source", "any") && Has(r, "destination", "any") && Has(r, "service", "any")
                                           && (r["application"] is null || Has(r, "application", "any")) && r["users"] is not JsonArray { Count: > 0 }))
            findings.Add($"Regel {Label(r)} erlaubt jeden Verkehr (Quelle, Ziel und Dienst „any“).");

        var disabled = rules.Where(r => Bool(r, "enabled") == false).ToList();
        if (disabled.Count > 0) findings.Add($"{Count(disabled.Count, "Regel ist", "Regeln sind")} deaktiviert: {Names(disabled)}.");

        var noLog = rules.Where(r => Allow(r) && Bool(r, "log") == false).ToList();
        if (noLog.Count > 0) findings.Add($"{Count(noLog.Count, "erlaubende Regel protokolliert", "erlaubende Regeln protokollieren")} keinen Verkehr: {Names(noLog)}.");

        if (data["hitCounts"]?.GetValue<bool>() == true)
        {
            var unused = rules.Where(r => Allow(r) && r["hits"] is JsonValue h && h.GetValue<long>() == 0).ToList();
            if (unused.Count > 0)
                findings.Add($"{Count(unused.Count, "aktive Regel hat", "aktive Regeln haben")} keine Treffer seit dem letzten Neustart oder Zurücksetzen der Zähler: {Names(unused)}.");
        }

        var settings = data["settings"] as JsonObject;
        // Nur wenn das Gerät die Liste geliefert hat: fehlt sie (keine Rechte, Abschnitt fehlgeschlagen), kein Hinweis.
        if (settings?["ntp"] is JsonArray { Count: 0 }) findings.Add("Kein NTP-Server konfiguriert.");
        if (settings?["syslog"] is JsonArray { Count: 0 }) findings.Add("Kein externer Protokollserver (Syslog, FortiAnalyzer, Panorama o. Ä.) konfiguriert.");
        if (settings?["snmpV2c"]?.GetValue<bool>() == true) findings.Add("SNMPv1/v2c-Community konfiguriert (unverschlüsselt).");

        foreach (var i in Items(data["interfaces"]).Where(i => i["wanAccess"] is JsonArray a && a.Count > 0))
            findings.Add($"Verwaltung über WAN-Schnittstelle {Str(i, "name")} erlaubt ({string.Join(", ", ((JsonArray)i["wanAccess"]!).Select(x => x!.ToString()))}).");

        return new JsonArray(findings.Select(f => (JsonNode)JsonValue.Create(f)!).ToArray());
    }

    private static IEnumerable<JsonObject> Items(JsonNode? node) => node is JsonArray a ? a.OfType<JsonObject>() : [];

    private static string? Str(JsonObject o, string key) => o[key] is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;

    private static bool? Bool(JsonObject o, string key) => o[key] is JsonValue v && v.TryGetValue<bool>(out var b) ? b : null;

    private static bool Has(JsonObject o, string key, string value) =>
        o[key] is JsonArray a && a.Any(x => x is JsonValue v && v.TryGetValue<string>(out var s) && s == value);

    /// <summary>Name, Nummer und Richtung: „LAN → WAN“ und „WAN → LAN“ sind sehr verschiedene Befunde.</summary>
    private static string Label(JsonObject r)
    {
        var parts = new List<string>();
        if (r["position"] is JsonValue p) parts.Add($"Nr. {p}");
        if (r["from"] is JsonArray { Count: > 0 } from && r["to"] is JsonArray { Count: > 0 } to)
            parts.Add($"{string.Join(", ", from.Select(x => x!.ToString()))} → {string.Join(", ", to.Select(x => x!.ToString()))}");
        return $"„{Str(r, "name") ?? Str(r, "id") ?? "?"}“" + (parts.Count > 0 ? $" ({string.Join(", ", parts)})" : "");
    }

    private static string Names(List<JsonObject> rules) =>
        string.Join(", ", rules.Take(MaxNames).Select(r => Str(r, "name") ?? Str(r, "id") ?? "?"))
        + (rules.Count > MaxNames ? $" und {rules.Count - MaxNames} weitere" : "");

    private static string Count(int n, string one, string many) => n == 1 ? $"1 {one}" : $"{n} {many}";
}
