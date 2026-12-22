using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using ItDoku.Collectors.NetCli;
using static ItDoku.Collectors.Wlan.WlanData;

namespace ItDoku.Collectors.Wlan;

/// <summary>
/// Cisco Catalyst 9800 via the SSH CLI into the common WLAN model. Access points, radios, site tags and the state of the WLANs
/// from show commands (which output no keys); WLAN security, policy profiles with VLAN, policy tags, RADIUS servers and
/// accounts from the already redacted configuration. Security is evaluated by the same rule as with RESTCONF (<see
/// cref="CiscoReader.Wlan"/>, defaults from the YANG model). Without a readable configuration, security only shows the text
/// from "show wlan summary", without assessment. Output formats per examples from Cisco documents; not verified on a real
/// controller.
/// </summary>
internal static partial class CiscoCliReader
{
    public const int Port = 22;

    /// <summary>No regular expression evaluates lines above this length (runtime with crafted output); real lines are far
    /// shorter.</summary>
    private const int MaxLineChars = 4096;

    /// <summary>
    /// Reads the WLAN model. The notes go to <paramref name="warnings"/> and are also stored in the model ("warnings") so that
    /// the WLAN chapter shows them next to the controller.
    /// </summary>
    public static JsonObject Read(IReadOnlyDictionary<string, string> outputs, string? config, JsonObject system, ICollection<string> warnings)
    {
        var notes = new List<string>();
        string Out(string key) => outputs.GetValueOrDefault(key) ?? "";
        var platform = NetPlatforms.Find(NetPlatforms.Cisco9800Cli)!;
        var data = new WlanData();
        var model = WlanJson.Text(system, "model");
        SetText(data.System, "controller", model is null ? "Catalyst 9800" : $"Catalyst 9800 ({model})");
        SetText(data.System, "api", config is null ? Tr("SSH CLI (show commands, configuration not readable)") : Tr("SSH CLI (show commands and redacted configuration)"));
        SetText(data.System, "version", WlanJson.Text(system, "version"));
        SetText(data.System, "hostname", WlanJson.Text(system, "hostname"));
        var controller = new JsonObject();
        SetText(controller, "name", WlanJson.Text(system, "hostname") ?? "Controller");
        SetText(controller, "type", "Controller");
        SetText(controller, "model", model);
        SetText(controller, "serial", WlanJson.Text(system, "serial"));
        SetText(controller, "firmware", WlanJson.Text(system, "version"));
        Add(data.Devices, controller);

        ReadAps(Out("aps"), Out("aptags"), [(Tr("2.4 GHz"), Out("radio24")), ("5 GHz", Out("radio5")), ("6 GHz", Out("radio6"))], data, notes);

        var parsed = config is null ? null : Parse(config);
        if (parsed is not null)
        {
            foreach (var (name, policy) in parsed.Policies) Add(data.Networks, CiscoReader.PolicyRow(name, policy.Vlan, policy.Enabled));
            // Members whose name is redacted are missing from their group (the others are correct); nothing is guessed.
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
                    if (!known) SetText(row, "role", Tr("unknown (line redacted)"));
                    Add(admins, row);
                }
                data.Admins = admins;
            }
        }
        // A profile with unknown VLAN is missing here: SetNetwork then names no VLAN for the WLAN.
        var policies = parsed?.Policies.Where(p => p.Value.Vlan is not null).ToDictionary(p => p.Key, p => p.Value.Vlan!, StringComparer.Ordinal) ?? [];
        // If a profile name in a tag line is itself redacted, no assignment is certain: then none at all instead of a wrong
        // one.
        var wlanPolicies = parsed is { TagsIncomplete: false } ? parsed.WlanPolicies : [];

        // WLANs: order and state from "show wlan summary", security from the configuration.
        var summary = WlanSummary(Out("wlans"));
        if (Reported(Out("wlans"), "Number of WLANs") is { } wlanCount && wlanCount != summary.Count)
            notes.Add(Tr($"\"show wlan summary\" reports {wlanCount} WLANs, {summary.Count} were recognized (different output "
                         + $"format?)."));
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var s in summary)
        {
            seen.Add(s.Profile);
            JsonObject row;
            if (parsed?.Wlans.GetValueOrDefault(s.Profile) is { } entry)
            {
                entry["apf-vap-id-data"]!["wlan-status"] = s.Up; // operating state of the device takes precedence over "shutdown" in the configuration
                entry["apf-vap-id-data"]!["ssid"] ??= s.Ssid; // only if redaction has truncated it in the configuration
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
                if (entry["apf-vap-id-data"]!["ssid"] is null) entry["apf-vap-id-data"]!["ssid"] = Tr($"{profile} (profile, SSID redacted)");
                var row = CiscoReader.Wlan(JsonSerializer.SerializeToElement(entry));
                CiscoReader.SetNetwork(row, profile, wlanPolicies, policies);
                Add(data.Ssids, row);
            }
        if (parsed is { Redacted: true })
            notes.Add(Tr("Parts of the WLAN configuration are redacted (names containing words such as \"psk\" or \"key\", or long "
                         + "character strings): SSIDs then come from \"show wlan summary\", WLANs with a redacted profile name only "
                         + "have the security as text (not assessed), and VLANs, RADIUS servers and privilege levels that cannot be "
                         + "assigned reliably are missing."));
        if (parsed is null && summary.Count > 0)
            notes.Add(Tr("WLAN security only as text from \"show wlan summary\": without a readable configuration there is no "
                         + "assessment, no VLANs and no RADIUS servers."));

        foreach (var list in data.Truncated())
            notes.Add(Tr($"{list}: more than {MaxRows} entries, only the first ones included (notes apply only to these)"));
        var json = data.ToJson(platform.Id, platform.Vendor, platform.Family, Port);
        foreach (var note in notes) warnings.Add(note);
        if (notes.Count > 0) json["warnings"] = new JsonArray([.. notes.Select(n => (JsonNode)JsonValue.Create(n))]);
        return json;
    }

    // ---------- Show commands ----------

    private const string MacPattern = @"[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}";

    /// <summary>Access points from "show ap summary", site tag from "show ap tag summary", radios from the dot11
    /// overviews.</summary>
    /// <remarks>
    /// The formats have not been verified on a real device: if an output contains lines with MAC addresses of which none or not
    /// all are recognized, a note names the command instead of silently leaving the list empty.
    /// </remarks>
    internal static void ReadAps(string aps, string tags, IReadOnlyList<(string Band, string Text)> radios, WlanData data, ICollection<string> notes)
    {
        void Check(string command, string text, Regex row)
        {
            var candidates = Lines(text).Count(l => MacLike().IsMatch(l));
            var matched = Lines(text).Count(l => row.IsMatch(l));
            if (matched < candidates) notes.Add(Tr($"\"{command}\": {candidates - matched} of {candidates} rows not recognized "
                                                   + $"(different output format?)."));
        }
        Check("show ap summary", aps, ApLine());
        Check("show ap tag summary", tags, TagLine());
        foreach (var (band, text) in radios)
            Check($"show ap dot11 {band switch { "5 GHz" => "5ghz", "6 GHz" => "6ghz", _ => "24ghz" }} summary", text, RadioLine());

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
                // Channel: last value before the mode, e.g. "(100)*" (the asterisk means: set by RRM). Several channels
                // ("(36,40)*"): which one is primary is not documented, so none.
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
            SetText(row, "state", state.ToLowerInvariant() switch { "registered" => Tr("connected"), "downloading" => Tr("downloading software"), _ => state });
            SetBool(row, "connected", state.ToLowerInvariant() switch { "registered" or "downloading" => true, _ => null });
            if (radioTexts.TryGetValue(name, out var parts)) SetText(row, "radios", string.Join("; ", parts.OrderBy(x => x.Slot).Select(x => x.Text)));
            Add(data.Devices, row);
            if (sites.GetValueOrDefault(name) is { } site) siteNames.Add(site);
        }
        foreach (var name in siteNames)
        {
            var site = new JsonObject();
            SetText(site, "name", name);
            SetText(site, "reference", Tr("Site tag"));
            Add(data.Sites, site);
        }
    }

    // The 2.4 GHz label has a decimal separator and thus depends on the language: it is the remaining case.
    private static int BandOrder(string band) => band switch { "5 GHz" => 1, "6 GHz" => 2, _ => 0 };

    /// <summary>Mode named as with the RESTCONF reader; "Local" is the normal case and is not shown, unknown values as
    /// reported.</summary>
    private static string? Mode(string mode) => mode.ToLowerInvariant() switch
    {
        "local" => null,
        "flex" or "flexconnect" => "FlexConnect",
        "bridge" => "Mesh",
        _ => mode,
    };

    private static IEnumerable<string> Lines(string text) => NetCliParser.Lines(text).Where(l => l.Length <= MaxLineChars);

    /// <summary>"Number of APs: 3" and the like: the number reported by the device.</summary>
    private static int? Reported(string text, string label)
    {
        foreach (var line in Lines(text))
            if (line.Trim() is var t && t.StartsWith(label + ":", StringComparison.OrdinalIgnoreCase)
                && int.TryParse(t[(label.Length + 1)..].Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var n))
                return n;
        return null;
    }

    internal sealed record SummaryWlan(string Profile, string Ssid, bool Up, string? Security);

    /// <summary>"show wlan summary": ID, profile name (without spaces), SSID (may have some), UP/DOWN, security as
    /// text.</summary>
    internal static List<SummaryWlan> WlanSummary(string text)
    {
        var list = new List<SummaryWlan>();
        foreach (var line in Lines(text))
            if (WlanLine().Match(line) is { Success: true } m)
                list.Add(new(m.Groups["profile"].Value, m.Groups["ssid"].Value.Trim(), m.Groups["status"].Value.Equals("UP", StringComparison.OrdinalIgnoreCase),
                    m.Groups["sec"].Success && m.Groups["sec"].Value.Trim() is { Length: > 0 } sec ? sec : null));
        return list;
    }

    /// <summary>"0042.68a0.fc4a" → "00:42:68:a0:fc:4a" (like the other readers).</summary>
    internal static string Mac(string dotted)
    {
        var hex = dotted.Replace(".", "", StringComparison.Ordinal).ToLowerInvariant();
        return string.Join(':', Enumerable.Range(0, 6).Select(i => hex.Substring(i * 2, 2)));
    }

    private static string[] Words(string text) => text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);

    // "AP Name  Slots  AP Model  Ethernet MAC  Radio MAC  Location  Country  IP Address  State"; Location may have spaces and
    // be empty, long names shift the columns: anchored at the MAC addresses, the right side read from the end.
    [GeneratedRegex(@"^(?<name>\S+)\s+(?<slots>\d{1,3})\s+(?<model>\S+)\s+(?<emac>" + MacPattern + @")\s+(?<rmac>" + MacPattern + @")\s+(?:(?<loc>.*?)\s+)?(?<country>\S+)\s+(?<ip>[0-9a-fA-F:.]+)\s+(?<state>[A-Za-z][\w-]*)\s*$", RegexOptions.CultureInvariant)]
    private static partial Regex ApLine();

    // "AP Name  AP Mac  Site Tag Name  Policy Tag Name  RF Tag Name  Misconfigured  Tag Source"
    [GeneratedRegex(@"^(?<name>\S+)\s+" + MacPattern + @"\s+(?<site>\S+)\s+(?<policy>\S+)\s+(?<rf>\S+)\s+(?:Yes|No)\s+\S+\s*$", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)]
    private static partial Regex TagLine();

    // "AP Name  Mac Address  Slot  Admin State  Oper State  Width  Txpwr  Channel  Mode"; Txpwr like "*2/8 (21 dBm)".
    [GeneratedRegex(@"^(?<name>\S+)\s+" + MacPattern + @"\s+(?<slot>\d{1,3})\s+(?<admin>Enabled|Disabled)\s+(?<oper>Up|Down)\s+(?<width>\d{1,4})\s+(?<rest>.*?)\s+(?<mode>[A-Za-z][\w-]*)\s*$", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)]
    private static partial Regex RadioLine();

    [GeneratedRegex(MacPattern, RegexOptions.CultureInvariant)]
    private static partial Regex MacLike();

    [GeneratedRegex(@"^\(?(\d{1,4})(?!\d)", RegexOptions.CultureInvariant)]
    private static partial Regex LeadingNumber();

    // "ID  Profile Name  SSID  Status  Security"; the SSID may contain "Up" or "Down": the state is the last such word.
    [GeneratedRegex(@"^(?<id>\d{1,9})\s+(?<profile>\S+)\s+(?<ssid>.+)\s+(?<status>UP|DOWN)(?:\s+(?<sec>[^\s].*?))?\s*$", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)]
    private static partial Regex WlanLine();

    // ---------- Configuration (redacted) ----------

    internal sealed class Config
    {
        /// <summary>WLAN profile → entry with the YANG names of the fields (for <see cref="CiscoReader.Wlan"/>).</summary>
        public Dictionary<string, JsonObject> Wlans { get; } = new(StringComparer.Ordinal);
        /// <summary>Policy profile → VLAN (null: line redacted) and enabled.</summary>
        public SortedDictionary<string, (string? Vlan, bool Enabled)> Policies { get; } = new(StringComparer.Ordinal);
        public Dictionary<string, SortedSet<string>> WlanPolicies { get; } = new(StringComparer.Ordinal);
        public SortedDictionary<string, (string Ip, long? Auth, long? Acct)> RadiusServers { get; } = new(StringComparer.Ordinal);
        public Dictionary<string, HashSet<string>> RadiusGroups { get; } = new(StringComparer.Ordinal);
        /// <summary>Name, level; Known = false if redaction has cut off the level.</summary>
        public List<(string Name, long? Privilege, bool Known)> Users { get; } = [];
        /// <summary>At least one evaluated line was redacted (redaction truncates after words such as "psk", "key").</summary>
        public bool Redacted { get; set; }
        /// <summary>A tag line without a recognizable WLAN profile: no WLAN → policy profile assignment is complete.</summary>
        public bool TagsIncomplete { get; set; }
    }

    /// <summary>
    /// Blocks of the running configuration (header line without indentation, subcommands indented). Only these lines are read;
    /// key lines are already redacted and are only evaluated as "present" (static WEP key). Redaction also truncates lines in
    /// which a name contains such a word ("wlan Corp-PSK 2 …" → "wlan Corp-PSK &lt;redacted&gt;"): what is then missing is not
    /// guessed.
    /// </summary>
    internal static Config Parse(string config)
    {
        var result = new Config();
        string? head = null;
        static bool Cut(string name) => name.Contains(ConfigRedactor.Mark, StringComparison.Ordinal);
        foreach (var raw in NetCliParser.Lines(config))
        {
            // An overlong line is not evaluated and ends the block, so that nothing is assigned to the wrong header.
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
                        // Profile unknown: the block cannot be assigned to any WLAN.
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
                // Completely replaced names (long strings) would be identical as keys: such blocks do not count, otherwise
                // another redacted profile or another server would find their VLAN or address.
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
                    // "username key <redacted>": the level followed the name and was cut off with it.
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
                // "wlan Corp-PSK <redacted>": the policy profile is missing; the placeholder ensures that no VLAN is named.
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
        // Servers without an address line (e.g. reachable only via a name) contribute nothing.
        foreach (var name in result.RadiusServers.Where(s => s.Value.Ip.Length == 0).Select(s => s.Key).ToList()) result.RadiusServers.Remove(name);
        return result;
    }

    /// <summary>Subcommand of a WLAN block into the YANG names; only what differs from the default appears in the
    /// configuration.</summary>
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
                // The keys themselves are redacted; that a static WEP key exists means: WEP on.
                if (line.StartsWith("security static-wep-key", StringComparison.Ordinal)) entry["wep-enabled"] = true;
                else if (line.StartsWith("security web-auth", StringComparison.Ordinal)) entry["webauth-enabled"] = true;
                break;
        }
    }

    // "wlan PROFILE ID SSID", after redaction also "wlan PROFILE <redacted>".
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

    // "username zzzqa privilege 15 secret …" (the rest is redacted); name and level only.
    [GeneratedRegex(@"^username (\S+)(?: privilege (\d{1,9}))?", RegexOptions.CultureInvariant)]
    private static partial Regex UserLine();

    [GeneratedRegex(@"^username \S+ " + ConfigRedactor.Mark, RegexOptions.CultureInvariant)]
    private static partial Regex UserCut();
}
