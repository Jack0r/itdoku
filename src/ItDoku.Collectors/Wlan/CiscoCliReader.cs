using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using ItDoku.Collectors.NetCli;
using static ItDoku.Collectors.Wlan.WlanData;

namespace ItDoku.Collectors.Wlan;

/// <summary>
/// Cisco Catalyst 9800 über die SSH-CLI ins gemeinsame WLAN-Modell. Access Points, Funkmodule, Site-Tags und der Zustand der
/// WLANs aus Show-Befehlen (die keine Schlüssel ausgeben); WLAN-Sicherheit, Policy-Profile mit VLAN, Policy-Tags, RADIUS-Server
/// und Konten aus der bereits geschwärzten Konfiguration. Die Sicherheit wertet dieselbe Regel aus wie bei RESTCONF
/// (<see cref="CiscoReader.Wlan"/>, Standardwerte aus dem YANG-Modell). Ohne lesbare Konfiguration steht bei der Sicherheit nur
/// der Text aus „show wlan summary“, ohne Bewertung. Ausgabeformate nach Beispielen aus Cisco-Dokumenten; an einem echten
/// Controller nicht geprüft.
/// </summary>
internal static partial class CiscoCliReader
{
    public const int Port = 22;

    /// <summary>Zeilen über dieser Länge wertet kein Ausdruck aus (Laufzeit bei präparierten Ausgaben); echte Zeilen sind weit kürzer.</summary>
    private const int MaxLineChars = 4096;

    /// <summary>
    /// Liest das WLAN-Modell. Die Hinweise gehen an <paramref name="warnings"/> und stehen zusätzlich im Modell („warnings“), damit
    /// das WLAN-Kapitel sie neben dem Controller zeigt.
    /// </summary>
    public static JsonObject Read(IReadOnlyDictionary<string, string> outputs, string? config, JsonObject system, ICollection<string> warnings)
    {
        var notes = new List<string>();
        string Out(string key) => outputs.GetValueOrDefault(key) ?? "";
        var platform = NetPlatforms.Find(NetPlatforms.Cisco9800Cli)!;
        var data = new WlanData();
        var model = WlanJson.Text(system, "model");
        SetText(data.System, "controller", model is null ? "Catalyst 9800" : $"Catalyst 9800 ({model})");
        SetText(data.System, "api", config is null ? "SSH-CLI (show-Befehle, Konfiguration nicht lesbar)" : "SSH-CLI (show-Befehle und geschwärzte Konfiguration)");
        SetText(data.System, "version", WlanJson.Text(system, "version"));
        SetText(data.System, "hostname", WlanJson.Text(system, "hostname"));
        var controller = new JsonObject();
        SetText(controller, "name", WlanJson.Text(system, "hostname") ?? "Controller");
        SetText(controller, "type", "Controller");
        SetText(controller, "model", model);
        SetText(controller, "serial", WlanJson.Text(system, "serial"));
        SetText(controller, "firmware", WlanJson.Text(system, "version"));
        Add(data.Devices, controller);

        ReadAps(Out("aps"), Out("aptags"), [("2,4 GHz", Out("radio24")), ("5 GHz", Out("radio5")), ("6 GHz", Out("radio6"))], data, notes);

        var parsed = config is null ? null : Parse(config);
        if (parsed is not null)
        {
            foreach (var (name, policy) in parsed.Policies) Add(data.Networks, CiscoReader.PolicyRow(name, policy.Vlan, policy.Enabled));
            // Mitglieder, deren Name geschwärzt ist, fehlen in ihrer Gruppe (die übrigen stimmen); geraten wird nichts.
            var radius = new CiscoReader.RadiusGroups();
            foreach (var (server, (ip, auth, acct)) in parsed.RadiusServers)
                foreach (var group in parsed.RadiusGroups.Where(g => g.Value.Contains(server)).Select(g => g.Key).DefaultIfEmpty(null))
                    radius.Add(group, ip, auth, acct);
            radius.AddTo(data.Radius);
            if (parsed.Users.Count > 0)
            {
                var admins = new JsonArray();
                foreach (var (name, privilege, known) in parsed.Users)
                {
                    var row = CiscoReader.AdminRow(name, privilege);
                    if (!known) SetText(row, "role", "unbekannt (Zeile geschwärzt)");
                    Add(admins, row);
                }
                data.Admins = admins;
            }
        }
        // Ein Profil mit unbekanntem VLAN fehlt hier: Dann nennt SetNetwork für das WLAN kein VLAN.
        var policies = parsed?.Policies.Where(p => p.Value.Vlan is not null).ToDictionary(p => p.Key, p => p.Value.Vlan!, StringComparer.Ordinal) ?? [];
        // Ist ein Profilname in einer Tag-Zeile selbst geschwärzt, ist keine Zuordnung sicher: dann gar keine statt einer falschen.
        var wlanPolicies = parsed is { TagsIncomplete: false } ? parsed.WlanPolicies : [];

        // WLANs: Reihenfolge und Zustand aus „show wlan summary“, Sicherheit aus der Konfiguration.
        var summary = WlanSummary(Out("wlans"));
        if (Reported(Out("wlans"), "Number of WLANs") is { } wlanCount && wlanCount != summary.Count)
            notes.Add($"„show wlan summary“ meldet {wlanCount} WLANs, erkannt wurden {summary.Count} (Ausgabeformat abweichend?).");
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var s in summary)
        {
            seen.Add(s.Profile);
            JsonObject row;
            if (parsed?.Wlans.GetValueOrDefault(s.Profile) is { } entry)
            {
                entry["apf-vap-id-data"]!["wlan-status"] = s.Up; // Betriebszustand des Geräts vor „shutdown“ in der Konfiguration
                entry["apf-vap-id-data"]!["ssid"] ??= s.Ssid; // nur wenn die Schwärzung sie in der Konfiguration gekürzt hat
                row = CiscoReader.Wlan(JsonSerializer.SerializeToElement(entry));
            }
            else
            {
                row = new JsonObject();
                SetText(row, "name", s.Ssid);
                SetBool(row, "enabled", s.Up);
                SetText(row, "security", s.Security);
            }
            CiscoReader.SetNetwork(row, s.Profile, wlanPolicies, policies);
            Add(data.Ssids, row);
        }
        foreach (var (profile, entry) in parsed?.Wlans ?? [])
            if (seen.Add(profile))
            {
                if (entry["apf-vap-id-data"]!["ssid"] is null) entry["apf-vap-id-data"]!["ssid"] = $"{profile} (Profil, SSID geschwärzt)";
                var row = CiscoReader.Wlan(JsonSerializer.SerializeToElement(entry));
                CiscoReader.SetNetwork(row, profile, wlanPolicies, policies);
                Add(data.Ssids, row);
            }
        if (parsed is { Redacted: true })
            notes.Add("Teile der WLAN-Konfiguration sind geschwärzt (Namen mit Wörtern wie „psk“ oder „key“ bzw. lange Zeichenfolgen): "
                + "SSIDs stammen dann aus „show wlan summary“, WLANs mit geschwärztem Profilnamen nur mit der Sicherheit als Text (ohne Bewertung), "
                + "nicht sicher zuordenbare VLANs, RADIUS-Server und Berechtigungsstufen fehlen.");
        if (parsed is null && summary.Count > 0)
            notes.Add("WLAN-Sicherheit nur als Text aus „show wlan summary“: Ohne lesbare Konfiguration keine Bewertung, keine VLANs und keine RADIUS-Server.");

        foreach (var list in data.Truncated())
            notes.Add($"{list}: mehr als {MaxRows} Einträge, nur die ersten übernommen (Hinweise gelten nur für diese)");
        var json = data.ToJson(platform.Id, platform.Vendor, platform.Family, Port);
        foreach (var note in notes) warnings.Add(note);
        if (notes.Count > 0) json["warnings"] = new JsonArray([.. notes.Select(n => (JsonNode)JsonValue.Create(n))]);
        return json;
    }

    // ---------- Show-Befehle ----------

    private const string MacPattern = @"[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}";

    /// <summary>Access Points aus „show ap summary“, Site-Tag aus „show ap tag summary“, Funkmodule aus den dot11-Übersichten.</summary>
    /// <remarks>
    /// Die Formate sind nicht an einem echten Gerät geprüft: Enthält eine Ausgabe Zeilen mit MAC-Adressen, von denen keine bzw.
    /// nicht alle erkannt werden, nennt ein Hinweis den Befehl, statt die Liste still leer zu lassen.
    /// </remarks>
    internal static void ReadAps(string aps, string tags, IReadOnlyList<(string Band, string Text)> radios, WlanData data, ICollection<string> notes)
    {
        void Check(string command, string text, Regex row)
        {
            var candidates = Lines(text).Count(l => MacLike().IsMatch(l));
            var matched = Lines(text).Count(l => row.IsMatch(l));
            if (matched < candidates) notes.Add($"„{command}“: {candidates - matched} von {candidates} Zeilen nicht erkannt (Ausgabeformat abweichend?).");
        }
        Check("show ap summary", aps, ApLine());
        Check("show ap tag summary", tags, TagLine());
        foreach (var (band, text) in radios)
            Check($"show ap dot11 {band switch { "2,4 GHz" => "24ghz", "5 GHz" => "5ghz", _ => "6ghz" }} summary", text, RadioLine());

        var sites = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var line in Lines(tags))
            if (TagLine().Match(line) is { Success: true } m) sites[m.Groups["name"].Value] = m.Groups["site"].Value;

        var radioTexts = new Dictionary<string, List<(long Slot, string Text)>>(StringComparer.Ordinal);
        var modes = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var (band, text) in radios)
            foreach (var line in Lines(text))
            {
                if (RadioLine().Match(line) is not { Success: true } m) continue;
                var name = m.Groups["name"].Value;
                // Kanal: letzte Angabe vor dem Modus, z. B. „(100)*“ (der Stern heißt: von RRM gesetzt). Mehrere Kanäle („(36,40)*“):
                // Welcher der primäre ist, ist nicht belegt, also keiner.
                var channel = Words(m.Groups["rest"].Value) is { Length: > 0 } w && !w[^1].Contains(',', StringComparison.Ordinal)
                    && LeadingNumber().Match(w[^1]) is { Success: true } c
                    ? long.Parse(c.Groups[1].Value, CultureInfo.InvariantCulture) : (long?)null;
                var radio = CiscoReader.RadioText(band, channel, long.Parse(m.Groups["width"].Value, CultureInfo.InvariantCulture),
                    m.Groups["admin"].Value.Equals("Disabled", StringComparison.OrdinalIgnoreCase), m.Groups["oper"].Value.Equals("Down", StringComparison.OrdinalIgnoreCase));
                if (!radioTexts.TryGetValue(name, out var parts)) radioTexts[name] = parts = [];
                parts.Add((BandOrder(band) * 100 + long.Parse(m.Groups["slot"].Value, CultureInfo.InvariantCulture), radio));
                modes.TryAdd(name, m.Groups["mode"].Value);
            }

        var siteNames = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var line in Lines(aps))
        {
            if (ApLine().Match(line) is not { Success: true } m) continue;
            var name = m.Groups["name"].Value;
            var row = new JsonObject();
            SetText(row, "site", sites.GetValueOrDefault(name));
            SetText(row, "name", name);
            SetText(row, "type", "Access Point" + (modes.GetValueOrDefault(name) is { } mode && Mode(mode) is { } text ? $" ({text})" : ""));
            SetText(row, "model", m.Groups["model"].Value);
            SetText(row, "ip", m.Groups["ip"].Value);
            SetText(row, "mac", Mac(m.Groups["emac"].Value));
            var state = m.Groups["state"].Value;
            SetText(row, "state", state.ToLowerInvariant() switch { "registered" => "verbunden", "downloading" => "lädt Software", _ => state });
            SetBool(row, "connected", state.ToLowerInvariant() switch { "registered" or "downloading" => true, _ => null });
            if (radioTexts.TryGetValue(name, out var parts)) SetText(row, "radios", string.Join("; ", parts.OrderBy(x => x.Slot).Select(x => x.Text)));
            Add(data.Devices, row);
            if (sites.GetValueOrDefault(name) is { } site) siteNames.Add(site);
        }
        foreach (var name in siteNames)
        {
            var site = new JsonObject();
            SetText(site, "name", name);
            SetText(site, "reference", "Site-Tag");
            Add(data.Sites, site);
        }
    }

    private static int BandOrder(string band) => band switch { "2,4 GHz" => 0, "5 GHz" => 1, _ => 2 };

    /// <summary>Modus wie beim RESTCONF-Leser benannt; „Local“ ist der Normalfall und steht nicht da, Unbekanntes wie gemeldet.</summary>
    private static string? Mode(string mode) => mode.ToLowerInvariant() switch
    {
        "local" => null,
        "flex" or "flexconnect" => "FlexConnect",
        "bridge" => "Mesh",
        _ => mode,
    };

    private static IEnumerable<string> Lines(string text) => NetCliParser.Lines(text).Where(l => l.Length <= MaxLineChars);

    /// <summary>„Number of APs: 3“ u. Ä.: die vom Gerät gemeldete Zahl.</summary>
    private static int? Reported(string text, string label)
    {
        foreach (var line in Lines(text))
            if (line.Trim() is var t && t.StartsWith(label + ":", StringComparison.OrdinalIgnoreCase)
                && int.TryParse(t[(label.Length + 1)..].Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var n))
                return n;
        return null;
    }

    internal sealed record SummaryWlan(string Profile, string Ssid, bool Up, string? Security);

    /// <summary>„show wlan summary“: ID, Profilname (ohne Leerzeichen), SSID (darf welche haben), UP/DOWN, Sicherheit als Text.</summary>
    internal static List<SummaryWlan> WlanSummary(string text)
    {
        var list = new List<SummaryWlan>();
        foreach (var line in Lines(text))
            if (WlanLine().Match(line) is { Success: true } m)
                list.Add(new(m.Groups["profile"].Value, m.Groups["ssid"].Value.Trim(), m.Groups["status"].Value.Equals("UP", StringComparison.OrdinalIgnoreCase),
                    m.Groups["sec"].Success && m.Groups["sec"].Value.Trim() is { Length: > 0 } sec ? sec : null));
        return list;
    }

    /// <summary>„0042.68a0.fc4a“ → „00:42:68:a0:fc:4a“ (wie die anderen Leser).</summary>
    internal static string Mac(string dotted)
    {
        var hex = dotted.Replace(".", "", StringComparison.Ordinal).ToLowerInvariant();
        return string.Join(':', Enumerable.Range(0, 6).Select(i => hex.Substring(i * 2, 2)));
    }

    private static string[] Words(string text) => text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);

    // „AP Name  Slots  AP Model  Ethernet MAC  Radio MAC  Location  Country  IP Address  State“; Location darf Leerzeichen haben
    // und leer sein, lange Namen verschieben die Spalten: an den MAC-Adressen verankert, rechts von hinten gelesen.
    [GeneratedRegex(@"^(?<name>\S+)\s+(?<slots>\d{1,3})\s+(?<model>\S+)\s+(?<emac>" + MacPattern + @")\s+(?<rmac>" + MacPattern + @")\s+(?:(?<loc>.*?)\s+)?(?<country>\S+)\s+(?<ip>[0-9a-fA-F:.]+)\s+(?<state>[A-Za-z][\w-]*)\s*$", RegexOptions.CultureInvariant)]
    private static partial Regex ApLine();

    // „AP Name  AP Mac  Site Tag Name  Policy Tag Name  RF Tag Name  Misconfigured  Tag Source“
    [GeneratedRegex(@"^(?<name>\S+)\s+" + MacPattern + @"\s+(?<site>\S+)\s+(?<policy>\S+)\s+(?<rf>\S+)\s+(?:Yes|No)\s+\S+\s*$", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)]
    private static partial Regex TagLine();

    // „AP Name  Mac Address  Slot  Admin State  Oper State  Width  Txpwr  Channel  Mode“; Txpwr wie „*2/8 (21 dBm)“.
    [GeneratedRegex(@"^(?<name>\S+)\s+" + MacPattern + @"\s+(?<slot>\d{1,3})\s+(?<admin>Enabled|Disabled)\s+(?<oper>Up|Down)\s+(?<width>\d{1,4})\s+(?<rest>.*?)\s+(?<mode>[A-Za-z][\w-]*)\s*$", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)]
    private static partial Regex RadioLine();

    [GeneratedRegex(MacPattern, RegexOptions.CultureInvariant)]
    private static partial Regex MacLike();

    [GeneratedRegex(@"^\(?(\d{1,4})(?!\d)", RegexOptions.CultureInvariant)]
    private static partial Regex LeadingNumber();

    // „ID  Profile Name  SSID  Status  Security“; die SSID darf „Up“ oder „Down“ enthalten: Der Zustand ist das letzte solche Wort.
    [GeneratedRegex(@"^(?<id>\d{1,9})\s+(?<profile>\S+)\s+(?<ssid>.+)\s+(?<status>UP|DOWN)(?:\s+(?<sec>[^\s].*?))?\s*$", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)]
    private static partial Regex WlanLine();

    // ---------- Konfiguration (geschwärzt) ----------

    internal sealed class Config
    {
        /// <summary>WLAN-Profil → Eintrag mit den YANG-Namen der Felder (für <see cref="CiscoReader.Wlan"/>).</summary>
        public Dictionary<string, JsonObject> Wlans { get; } = new(StringComparer.Ordinal);
        /// <summary>Policy-Profil → VLAN (null: Zeile geschwärzt) und aktiv.</summary>
        public SortedDictionary<string, (string? Vlan, bool Enabled)> Policies { get; } = new(StringComparer.Ordinal);
        public Dictionary<string, SortedSet<string>> WlanPolicies { get; } = new(StringComparer.Ordinal);
        public SortedDictionary<string, (string Ip, long? Auth, long? Acct)> RadiusServers { get; } = new(StringComparer.Ordinal);
        public Dictionary<string, HashSet<string>> RadiusGroups { get; } = new(StringComparer.Ordinal);
        /// <summary>Name, Stufe; Known = false, wenn die Schwärzung die Stufe abgeschnitten hat.</summary>
        public List<(string Name, long? Privilege, bool Known)> Users { get; } = [];
        /// <summary>Mindestens eine ausgewertete Zeile war geschwärzt (die Schwärzung kürzt hinter Wörtern wie „psk“, „key“).</summary>
        public bool Redacted { get; set; }
        /// <summary>Eine Tag-Zeile ohne erkennbares WLAN-Profil: keine Zuordnung WLAN → Policy-Profil ist vollständig.</summary>
        public bool TagsIncomplete { get; set; }
    }

    /// <summary>
    /// Blöcke der laufenden Konfiguration (Kopfzeile ohne Einrückung, Unterbefehle eingerückt). Nur diese Zeilen werden gelesen;
    /// Schlüsselzeilen sind schon geschwärzt und werden nur als „vorhanden“ gewertet (statischer WEP-Schlüssel). Die Schwärzung
    /// kürzt auch Zeilen, in denen ein Name ein solches Wort enthält („wlan Corp-PSK 2 …“ → „wlan Corp-PSK &lt;geschwärzt&gt;“):
    /// Was dann fehlt, wird nicht geraten.
    /// </summary>
    internal static Config Parse(string config)
    {
        var result = new Config();
        string? head = null;
        static bool Cut(string name) => name.Contains(ConfigRedactor.Mark, StringComparison.Ordinal);
        foreach (var raw in NetCliParser.Lines(config))
        {
            // Eine überlange Zeile wird nicht ausgewertet und beendet den Block, damit nichts dem falschen Kopf zugeordnet wird.
            if (raw.Length == 0 || raw[0] == '!' || raw.Length > MaxLineChars) { head = null; continue; }
            if (raw[0] != ' ')
            {
                head = raw.TrimEnd();
                if (WlanHead().Match(head) is { Success: true } w)
                {
                    var profile = w.Groups["profile"].Value;
                    var ssid = w.Groups["ssid"].Success ? w.Groups["ssid"].Value.Trim().Trim('"') : null;
                    if (Cut(profile))
                    {
                        // Profil unbekannt: Der Block lässt sich keinem WLAN zuordnen.
                        result.Redacted = true;
                        head = null;
                        continue;
                    }
                    if (ssid is null || Cut(ssid))
                    {
                        result.Redacted = true;
                        ssid = null;
                    }
                    result.Wlans[profile] = new JsonObject
                    {
                        ["profile-name"] = profile,
                        ["apf-vap-id-data"] = new JsonObject { ["ssid"] = ssid },
                    };
                }
                // Ganz ersetzte Namen (lange Zeichenfolgen) wären als Schlüssel gleich: Solche Blöcke zählen nicht, sonst fände ein
                // anderes geschwärztes Profil bzw. ein anderer Server deren VLAN bzw. Adresse.
                else if (new[] { PolicyHead(), RadiusHead(), GroupHead() }.Select(r => r.Match(head)).FirstOrDefault(m => m.Success) is { } block
                         && Cut(block.Groups[1].Value))
                {
                    result.Redacted = true;
                    head = null;
                }
                else if (PolicyHead().Match(head) is { Success: true } p) result.Policies[p.Groups[1].Value] = ("1", false); // YANG: VLAN 1, shutdown
                else if (RadiusHead().Match(head) is { Success: true } r) result.RadiusServers[r.Groups[1].Value] = ("", null, null);
                else if (GroupHead().Match(head) is { Success: true } g) result.RadiusGroups.TryAdd(g.Groups[1].Value, new HashSet<string>(StringComparer.Ordinal));
                else if (UserLine().Match(head) is { Success: true } u)
                {
                    // „username key <geschwärzt>“: Die Stufe stand hinter dem Namen und ist mit abgeschnitten.
                    var known = !UserCut().IsMatch(head);
                    if (!known) result.Redacted = true;
                    result.Users.Add((u.Groups[1].Value, u.Groups[2].Success ? long.Parse(u.Groups[2].Value, CultureInfo.InvariantCulture) : null, known));
                }
                continue;
            }
            if (head is null) continue;
            var line = raw.Trim();
            if (WlanHead().Match(head) is { Success: true } wh) WlanSetting(result.Wlans[wh.Groups["profile"].Value], line);
            else if (PolicyHead().Match(head) is { Success: true } ph)
            {
                var name = ph.Groups[1].Value;
                var (vlan, enabled) = result.Policies[name];
                if (line.StartsWith("vlan ", StringComparison.Ordinal))
                {
                    vlan = line[5..].Trim();
                    if (Cut(vlan))
                    {
                        result.Redacted = true;
                        vlan = null;
                    }
                }
                else if (line == "shutdown") enabled = false;
                else if (line == "no shutdown") enabled = true;
                result.Policies[name] = (vlan, enabled);
            }
            else if (TagHead().IsMatch(head) && line.StartsWith("wlan ", StringComparison.Ordinal) && Cut(line))
            {
                // „wlan Corp-PSK <geschwärzt>“: Das Policy-Profil fehlt; der Platzhalter sorgt dafür, dass kein VLAN genannt wird.
                result.Redacted = true;
                if (TagWlanCut().Match(line) is { Success: true } cut && !Cut(cut.Groups[1].Value))
                {
                    if (!result.WlanPolicies.TryGetValue(cut.Groups[1].Value, out var set))
                        result.WlanPolicies[cut.Groups[1].Value] = set = new SortedSet<string>(StringComparer.Ordinal);
                    set.Add(ConfigRedactor.Mark);
                }
                else result.TagsIncomplete = true;
            }
            else if (TagHead().Match(head) is { Success: true } th && TagWlan().Match(line) is { Success: true } tw)
            {
                if (!result.WlanPolicies.TryGetValue(tw.Groups[1].Value, out var set))
                    result.WlanPolicies[tw.Groups[1].Value] = set = new SortedSet<string>(StringComparer.Ordinal);
                set.Add(tw.Groups[2].Value);
            }
            else if (RadiusHead().Match(head) is { Success: true } rh && RadiusAddress().Match(line) is { Success: true } a)
                result.RadiusServers[rh.Groups[1].Value] = (a.Groups["ip"].Value,
                    a.Groups["auth"].Success ? long.Parse(a.Groups["auth"].Value, CultureInfo.InvariantCulture) : null,
                    a.Groups["acct"].Success ? long.Parse(a.Groups["acct"].Value, CultureInfo.InvariantCulture) : null);
            else if (GroupHead().Match(head) is { Success: true } gh && GroupServer().Match(line) is { Success: true } gs)
            {
                if (Cut(gs.Groups[1].Value)) result.Redacted = true;
                else result.RadiusGroups[gh.Groups[1].Value].Add(gs.Groups[1].Value);
            }
        }
        // Server ohne Adresszeile (z. B. nur über einen Namen erreichbar) tragen nichts bei.
        foreach (var name in result.RadiusServers.Where(s => s.Value.Ip.Length == 0).Select(s => s.Key).ToList()) result.RadiusServers.Remove(name);
        return result;
    }

    /// <summary>Unterbefehl eines WLAN-Blocks in die YANG-Namen; nur was vom Standard abweicht, steht in der Konfiguration.</summary>
    private static void WlanSetting(JsonObject entry, string line)
    {
        switch (line)
        {
            case "no security wpa":
                entry["wpa1-enabled"] = false;
                entry["wpa2-enabled"] = false;
                entry["wpa3-enabled"] = false;
                break;
            case "security wpa wpa1": entry["wpa1-enabled"] = true; break;
            case "security wpa wpa2": entry["wpa2-enabled"] = true; break;
            case "no security wpa wpa2": entry["wpa2-enabled"] = false; break;
            case "security wpa wpa3": entry["wpa3-enabled"] = true; break;
            case "no security wpa akm dot1x": entry["auth-key-mgmt-dot1x"] = false; break;
            case "security wpa akm psk": entry["auth-key-mgmt-psk"] = true; break;
            case "security wpa akm ft psk": entry["auth-key-mgmt-ft-psk"] = true; break;
            case "security wpa akm psk-sha256": entry["auth-key-mgmt-psk-sha256"] = true; break;
            case "security wpa akm sae": entry["auth-key-mgmt-sae"] = true; break;
            case "security wpa akm owe": entry["akm-owe"] = true; break;
            case "security wpa akm ft dot1x": entry["auth-key-mgmt-ft-dot1x"] = true; break;
            case "security wpa akm dot1x-sha256": entry["auth-key-mgmt-dot1x-sha256"] = true; break;
            case "no broadcast-ssid": entry["apf-vap-id-data"]!["broadcast-ssid"] = false; break;
            case "shutdown": entry["apf-vap-id-data"]!["wlan-status"] = false; break;
            case "no shutdown": entry["apf-vap-id-data"]!["wlan-status"] = true; break;
            default:
                // Die Schlüssel selbst sind geschwärzt; dass es einen statischen WEP-Schlüssel gibt, heißt: WEP an.
                if (line.StartsWith("security static-wep-key", StringComparison.Ordinal)) entry["wep-enabled"] = true;
                else if (line.StartsWith("security web-auth", StringComparison.Ordinal)) entry["webauth-enabled"] = true;
                break;
        }
    }

    // „wlan PROFIL ID SSID“, nach der Schwärzung auch „wlan PROFIL <geschwärzt>“.
    [GeneratedRegex(@"^wlan (?<profile>\S+) (?:(?<id>\d+) (?<ssid>.+)|" + ConfigRedactor.Mark + @".*)$", RegexOptions.CultureInvariant)]
    private static partial Regex WlanHead();

    [GeneratedRegex(@"^wireless profile policy (\S+)$", RegexOptions.CultureInvariant)]
    private static partial Regex PolicyHead();

    [GeneratedRegex(@"^wireless tag policy (\S+)$", RegexOptions.CultureInvariant)]
    private static partial Regex TagHead();

    [GeneratedRegex(@"^wlan (\S+) policy (\S+)$", RegexOptions.CultureInvariant)]
    private static partial Regex TagWlan();

    [GeneratedRegex(@"^wlan (\S+) ", RegexOptions.CultureInvariant)]
    private static partial Regex TagWlanCut();

    [GeneratedRegex(@"^radius server (\S+)$", RegexOptions.CultureInvariant)]
    private static partial Regex RadiusHead();

    [GeneratedRegex(@"^address ipv[46] (?<ip>[0-9a-fA-F:.]+)(?: auth-port (?<auth>\d{1,5}))?(?: acct-port (?<acct>\d{1,5}))?", RegexOptions.CultureInvariant)]
    private static partial Regex RadiusAddress();

    [GeneratedRegex(@"^aaa group server radius (\S+)$", RegexOptions.CultureInvariant)]
    private static partial Regex GroupHead();

    [GeneratedRegex(@"^server name (\S+)$", RegexOptions.CultureInvariant)]
    private static partial Regex GroupServer();

    // „username zzzqa privilege 15 secret …“ (der Rest ist geschwärzt); nur Name und Stufe.
    [GeneratedRegex(@"^username (\S+)(?: privilege (\d{1,9}))?", RegexOptions.CultureInvariant)]
    private static partial Regex UserLine();

    [GeneratedRegex(@"^username \S+ " + ConfigRedactor.Mark, RegexOptions.CultureInvariant)]
    private static partial Regex UserCut();
}
