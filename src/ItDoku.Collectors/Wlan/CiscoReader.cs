using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using ItDoku.Collectors.Engine;
using ItDoku.Transports.Http;
using static ItDoku.Collectors.Wlan.WlanData;
using static ItDoku.Collectors.Wlan.WlanJson;

namespace ItDoku.Collectors.Wlan;

/// <summary>
/// Cisco Catalyst 9800 via RESTCONF into the common model: version and serial number, host name, access points with radios,
/// WLANs (only name, SSID, status and the security flags), policy profiles with VLAN, RADIUS servers from the operational data
/// and management accounts (name and privilege only). Only named fields are taken over: if the controller answers with the
/// whole WLAN entry despite fields, psk, wep-key and MPSK keys remain unread. Field names per the YANG models of IOS-XE
/// 17.15.1; nothing has been verified on a real controller.
/// </summary>
internal static partial class CiscoReader
{
    public static async Task ReadAsync(CollectContext ctx, SafeCiscoRestconfApi api, WlanData data, CancellationToken ct)
    {
        SetText(data.System, "controller", "Catalyst 9800");
        SetText(data.System, "api", Tr("RESTCONF (user and password, GET only)"));
        var missing = new List<string>();

        // First request outside a section: a rejection of the account should end the job, not end up as a note.
        ctx.Step(Tr("Read version (logon)"));
        var hardware = await api.GetAsync(WlanApiPolicy.CiscoHardware, ct).ConfigureAwait(false);
        // An empty or foreign response (204, {}) does not show that a 9800 has checked the account here: then do not read on.
        if (hardware is { } first && Top(first, "device-hardware") is null)
            throw new IOException(Tr("Cisco: response to the first request without device-hardware (not a Catalyst 9800 with "
                                     + "RESTCONF?)"));
        // At this point it is certain: data with device-hardware or 403 "access-denied" (404 and anything foreign is already
        // thrown by GetAsync).
        ctx.MarkLoginAccepted();
        if (hardware is null) missing.Add("Version");
        var chassis = hardware is { } hw ? Hardware(hw, data) : [];

        async Task<JsonElement?> Get(string request, string what)
        {
            // After a 401 no further request goes out; the abort is already recorded as a note, not once more per section.
            if (api.Stopped) return null;
            var result = await api.GetAsync(request, ct).ConfigureAwait(false);
            if (result is null) missing.Add(what);
            return result;
        }

        await ctx.SectionAsync(Tr("Read hostname"), async () =>
        {
            if (await Get(WlanApiPolicy.CiscoHostname, "Hostname").ConfigureAwait(false) is { } r && Top(r, "hostname") is { ValueKind: JsonValueKind.String } h)
                SetText(data.System, "hostname", h.GetString());
        }).ConfigureAwait(false);
        // The controller itself as the first device (host name only known now); an HA pair has two chassis. Without inventory
        // (NACM, virtual 9800-CL without chassis) still one row, just without model and serial number.
        var host = Text(data.System, "hostname") ?? "Controller";
        if (chassis.Count == 0)
        {
            var row = new JsonObject();
            SetText(row, "type", "Controller");
            SetText(row, "firmware", Text(data.System, "version"));
            chassis.Add(row);
        }
        for (var i = 0; i < chassis.Count; i++)
        {
            chassis[i]["name"] = chassis.Count == 1 ? host : $"{host} ({(i + 1).ToString(CultureInfo.InvariantCulture)})";
            Add(data.Devices, chassis[i]);
        }

        var radios = new Dictionary<string, List<(long Slot, string Text)>>(StringComparer.OrdinalIgnoreCase);
        await ctx.SectionAsync(Tr("Read radios"), async () =>
        {
            if (await Get(WlanApiPolicy.CiscoRadios, Tr("Radios")).ConfigureAwait(false) is not { } r) return;
            foreach (var radio in List(r, "radio-oper-data"))
                if (Text(radio, "wtp-mac") is { } mac && Radio(radio) is { } text)
                {
                    if (!radios.TryGetValue(mac, out var parts)) radios[mac] = parts = [];
                    parts.Add((Number(radio, "radio-slot-id") ?? long.MaxValue, text));
                }
        }).ConfigureAwait(false);

        await ctx.SectionAsync(Tr("Read access points"), async () =>
        {
            if (await Get(WlanApiPolicy.CiscoAps, "Access Points").ConfigureAwait(false) is not { } r) return;
            var sites = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var ap in List(r, "capwap-data"))
            {
                var row = Ap(ap);
                if (Text(ap, "wtp-mac") is { } mac && radios.TryGetValue(mac, out var parts))
                    SetText(row, "radios", string.Join("; ", parts.OrderBy(x => x.Slot).Select(x => x.Text)));
                Add(data.Devices, row);
                if (Text(row, "site") is { } site) sites.Add(site);
            }
            foreach (var name in sites)
            {
                var site = new JsonObject();
                SetText(site, "name", name);
                SetText(site, "reference", Tr("Site tag"));
                Add(data.Sites, site);
            }
        }).ConfigureAwait(false);

        // Policy profiles (VLAN) before the WLANs: the VLAN of a WLAN is in the profile that a policy tag assigns to it.
        var policies = new Dictionary<string, string>(StringComparer.Ordinal);
        await ctx.SectionAsync(Tr("Read policy profiles"), async () =>
        {
            if (await Get(WlanApiPolicy.CiscoPolicies, Tr("Policy profiles")).ConfigureAwait(false) is not { } r) return;
            foreach (var p in List(r, "wlan-policies", "wlan-policy"))
            {
                if (Text(p, "policy-profile-name") is not { } name) continue;
                // interface-name: VLAN number or name of a VLAN group; default per YANG "1".
                var vlan = Text(p, "interface-name") ?? "1";
                // status: default per YANG false (profile "shutdown").
                var enabled = Bool(p, "status") ?? false;
                policies[name] = vlan;
                Add(data.Networks, PolicyRow(name, vlan, enabled));
            }
        }).ConfigureAwait(false);

        var wlanPolicies = new Dictionary<string, SortedSet<string>>(StringComparer.Ordinal);
        await ctx.SectionAsync(Tr("Read policy tags"), async () =>
        {
            if (await Get(WlanApiPolicy.CiscoPolicyTags, Tr("Policy tags")).ConfigureAwait(false) is not { } r) return;
            foreach (var tag in List(r, "policy-list-entries", "policy-list-entry"))
                foreach (var map in Prop(tag, "wlan-policies") is { } wp ? Items(wp, "wlan-policy") : [])
                    if (Text(map, "wlan-profile-name") is { } wlan && Text(map, "policy-profile-name") is { } policy)
                    {
                        if (!wlanPolicies.TryGetValue(wlan, out var set)) wlanPolicies[wlan] = set = new SortedSet<string>(StringComparer.Ordinal);
                        set.Add(policy);
                    }
        }).ConfigureAwait(false);

        await ctx.SectionAsync(Tr("Read WLANs"), async () =>
        {
            if (await Get(WlanApiPolicy.CiscoWlans, "WLANs").ConfigureAwait(false) is not { } r) return;
            foreach (var w in List(r, "wlan-cfg-entries", "wlan-cfg-entry"))
            {
                var row = Wlan(w);
                SetNetwork(row, Text(w, "profile-name"), wlanPolicies, policies);
                Add(data.Ssids, row);
            }
        }).ConfigureAwait(false);

        await ctx.SectionAsync(Tr("Read RADIUS servers"), async () =>
        {
            if (await Get(WlanApiPolicy.CiscoRadius, Tr("RADIUS server")).ConfigureAwait(false) is not { } r) return;
            var groups = new RadiusGroups();
            foreach (var s in List(r, "aaa-radius-stats"))
                if (Text(s, "radius-server-ip") is { } ip)
                    groups.Add(Text(s, "group-name"), ip, Number(s, "auth-port"), Number(s, "acct-port"));
            groups.AddTo(data.Radius);
        }).ConfigureAwait(false);

        await ctx.SectionAsync(Tr("Read management accounts"), async () =>
        {
            if (await Get(WlanApiPolicy.CiscoUsers, Tr("Management accounts")).ConfigureAwait(false) is not { } r) return;
            var admins = new JsonArray();
            // Name and privilege only: password and secret are never read, even if the controller sends them along.
            foreach (var u in List(r, "username"))
            {
                if (Text(u, "name") is { Length: > 0 } name) Add(admins, AdminRow(name, Number(u, "privilege")));
            }
            // A 9800 always has at least one local account; an empty response rather means: NACM hides the list.
            if (admins.Count == 0) missing.Add(Tr("Management accounts"));
            else data.Admins = admins;
        }).ConfigureAwait(false);

        if (missing.Count > 0)
            ctx.Output.Warnings.Add(Tr($"Cisco: {string.Join(", ", missing)} not readable (account without read permission via NACM, "
                                       + $"or not present in this version)"));
    }

    // ---------- Shared with the SSH CLI (CiscoCliReader) ----------

    /// <summary>Policy profile as a network: name, VLAN (or VLAN group), enabled.</summary>
    internal static JsonObject PolicyRow(string name, string? vlan, bool enabled)
    {
        var row = new JsonObject();
        SetText(row, "name", name);
        SetVlan(row, vlan);
        SetText(row, "purpose", Tr("Policy profile"));
        SetBool(row, "enabled", enabled);
        return row;
    }

    /// <summary>
    /// Network and VLAN of a WLAN via the policy tags: all assigned policy profiles; if one of them is unknown (not readable),
    /// no VLAN is shown instead of a possibly wrong one.
    /// </summary>
    internal static void SetNetwork(JsonObject row, string? profile, IReadOnlyDictionary<string, SortedSet<string>> wlanPolicies,
        IReadOnlyDictionary<string, string> policies)
    {
        if (profile is null || !wlanPolicies.TryGetValue(profile, out var names)) return;
        SetText(row, "network", string.Join(", ", names));
        var all = names.Select(n => policies.GetValueOrDefault(n)).ToList();
        var vlans = all.OfType<string>().Distinct(StringComparer.Ordinal).ToList();
        if (all.Contains(null)) return;
        if (vlans.Count == 1) SetVlan(row, vlans[0]);
        else if (vlans.Count > 1) SetText(row, "vlan", string.Join(", ", vlans));
    }

    /// <summary>Management account: name and role only; without privilege level 1 applies.</summary>
    internal static JsonObject AdminRow(string name, long? privilege)
    {
        var row = new JsonObject();
        SetText(row, "name", name);
        SetText(row, "role", privilege is { } p ? $"Privilege {p.ToString(CultureInfo.InvariantCulture)}" : Tr("Privilege 1 (default)"));
        return row;
    }

    /// <summary>RADIUS servers per group ("address:port" for authentication and accounting); without a group "RADIUS".</summary>
    internal sealed class RadiusGroups
    {
        private readonly SortedDictionary<string, (List<string> Auth, List<string> Acct)> _groups = new(StringComparer.Ordinal);

        public void Add(string? group, string ip, long? authPort, long? acctPort)
        {
            var name = group is { Length: > 0 } ? group : "RADIUS";
            if (!_groups.TryGetValue(name, out var g)) _groups[name] = g = ([], []);
            if (authPort is > 0) g.Auth.Add(Server(ip, authPort.Value));
            if (acctPort is > 0) g.Acct.Add(Server(ip, acctPort.Value));
        }

        public void AddTo(JsonArray target)
        {
            foreach (var (name, (auth, acct)) in _groups)
            {
                var row = new JsonObject();
                SetText(row, "name", name);
                if (auth.Count > 0) row["servers"] = new JsonArray([.. auth.Distinct(StringComparer.Ordinal).Select(x => (JsonNode)JsonValue.Create(x))]);
                if (acct.Count > 0) row["accounting"] = new JsonArray([.. acct.Distinct(StringComparer.Ordinal).Select(x => (JsonNode)JsonValue.Create(x))]);
                WlanData.Add(target, row);
            }
        }
    }

    // ---------- Sections ----------

    /// <summary>Version into the system, the controller itself as a device: one entry per chassis in the inventory (two for an
    /// HA pair).</summary>
    internal static List<JsonObject> Hardware(JsonElement root, WlanData data)
    {
        if (Top(root, "device-hardware") is not { } hw) return [];
        if (Text(Prop(hw, "device-system-data"), "software-version") is { } sw)
            SetText(data.System, "version", VersionText().Match(sw) is { Success: true } m ? m.Groups[1].Value : sw);
        var rows = new List<JsonObject>();
        foreach (var chassis in Items(hw, "device-inventory").Where(i => Text(i, "hw-type") == "hw-type-chassis"))
        {
            var model = Text(chassis, "part-number");
            if (model is not null && rows.Count == 0) SetText(data.System, "controller", $"Catalyst 9800 ({Clean(model)})");
            var row = new JsonObject();
            SetText(row, "type", "Controller");
            SetText(row, "model", model ?? Text(chassis, "hw-description"));
            SetText(row, "serial", Text(chassis, "serial-number"));
            SetText(row, "firmware", Text(data.System, "version"));
            rows.Add(row);
        }
        return rows;
    }

    internal static JsonObject Ap(JsonElement ap)
    {
        var row = new JsonObject();
        var tags = Prop(ap, "tag-info");
        SetText(row, "site", Text(Prop(tags, "site-tag"), "site-tag-name"));
        SetText(row, "name", Text(ap, "name"));
        SetText(row, "type", "Access Point" + (Text(Prop(ap, "ap-mode-data"), "wtp-mode") is { } m && Mode(m) is { } text ? $" ({text})" : ""));
        var detail = Prop(ap, "device-detail");
        var info = Prop(detail, "static-info");
        var board = Prop(info, "board-data");
        SetText(row, "model", Text(Prop(info, "ap-models"), "model"));
        SetText(row, "ip", Text(ap, "ip-addr"));
        SetText(row, "mac", Text(board, "wtp-enet-mac") ?? Text(ap, "wtp-mac"));
        SetText(row, "serial", Text(board, "wtp-serial-num"));
        SetText(row, "firmware", Text(Prop(detail, "wtp-version"), "sw-version"));
        var state = Prop(ap, "ap-state");
        var oper = Text(state, "ap-operation-state");
        var disabled = Text(state, "ap-admin-state") == "adminstate-disabled";
        var operText = oper switch
        {
            "registered" or "ap-up" => Tr("connected"),
            "downloading" => Tr("downloading software"),
            "unregistered" or "ap-down" => Tr("not connected"),
            _ => oper,
        };
        SetText(row, "state", string.Join(", ", new[] { operText, disabled ? Tr("turned off") : null }.OfType<string>()));
        SetBool(row, "connected", oper switch { "registered" or "ap-up" or "downloading" => true, "unregistered" or "ap-down" => false, _ => null });
        return row;
    }

    /// <summary>"5 GHz channel 36 (40 MHz)"; a disabled radio with "off", an enabled one that is not transmitting with "out of
    /// service".</summary>
    internal static string? Radio(JsonElement radio)
    {
        var band = Text(radio, "current-active-band") switch
        {
            "dot11-2-dot-4-ghz-band" => Tr("2.4 GHz"),
            "dot11-5-ghz-band" => "5 GHz",
            "dot11-6-ghz-band" => "6 GHz",
            _ => Text(radio, "radio-type") switch
            {
                "radio-80211bg" => Tr("2.4 GHz"),
                "radio-80211a" => "5 GHz",
                "radio-80211-6ghz" => "6 GHz",
                _ => null,
            },
        };
        if (band is null) return null;
        var cfg = Prop(Prop(radio, "phy-ht-cfg"), "cfg-data");
        // per YANG curr-freq is the channel, chan-width the width without a documented unit: only values that clearly fit.
        return RadioText(band, Number(cfg, "curr-freq"), Number(cfg, "chan-width"),
            Text(radio, "admin-state") == "disabled", Text(radio, "oper-state") == "radio-down");
    }

    /// <summary>"5 GHz channel 36 (40 MHz)"; channel and width only if they clearly fit; "off" or "out of service".</summary>
    internal static string RadioText(string band, long? channel, long? width, bool adminDisabled, bool operDown) =>
        $"{band}{(channel is > 0 and <= 233 ? Tr($" channel {channel.Value.ToString(CultureInfo.InvariantCulture)}") : "")}"
        + $"{(width is 20 or 40 or 80 or 160 or 320 ? $" ({width.Value.ToString(CultureInfo.InvariantCulture)} MHz)" : "")}"
        + (adminDisabled ? Tr(" off") : operDown ? Tr(" out of service") : "");

    /// <summary>
    /// WLAN entry: only name, SSID, status, visibility and the security flags. If a flag is missing in the response, the
    /// default from the YANG model applies (WPA2 with AES and 802.1X, the rest off; SSID visible).
    /// </summary>
    internal static JsonObject Wlan(JsonElement w)
    {
        var row = new JsonObject();
        var vap = Prop(w, "apf-vap-id-data");
        SetText(row, "name", Text(vap, "ssid") ?? Text(w, "profile-name"));
        // wlan-status has no default in the YANG model: if it is missing, "enabled" stays open instead of guessed.
        SetBool(row, "enabled", vap is { } v ? Bool(v, "wlan-status") : null);
        SetBool(row, "hidden", vap is { } v2 && Bool(v2, "broadcast-ssid") == false);
        bool Flag(string name, bool fallback) => Bool(w, name) ?? fallback;
        var wep = Flag("wep-enabled", false);
        var wpa1 = Flag("wpa1-enabled", false);
        var wpa2 = Flag("wpa2-enabled", true);
        var wpa3 = Flag("wpa3-enabled", false);
        var owe = Flag("akm-owe", false);
        var psk = Flag("auth-key-mgmt-psk", false) || Flag("auth-key-mgmt-ft-psk", false) || Flag("auth-key-mgmt-psk-sha256", false);
        var sae = Flag("auth-key-mgmt-sae", false);
        var dot1x = Flag("auth-key-mgmt-dot1x", true) || Flag("auth-key-mgmt-ft-dot1x", false) || Flag("auth-key-mgmt-dot1x-sha256", false);
        var webauth = Flag("webauth-enabled", false);
        var (security, cls) = (wep, owe, wpa1 || wpa2 || wpa3) switch
        {
            (true, _, _) => ("WEP", "wep"),
            (_, true, _) => ("OWE (Enhanced Open)", "enhanced-open"),
            (_, _, false) => (webauth ? Tr("open with web logon") : Tr("open"), "open"),
            _ => (string.Join(" + ", new[] { wpa1 ? "WPA" : null, wpa2 ? "WPA2" : null, wpa3 ? "WPA3" : null }.OfType<string>())
                  + " " + string.Join("/", new[] { psk ? "PSK" : null, sae ? "SAE" : null, dot1x ? "802.1X" : null }.OfType<string>())
                  + (webauth ? Tr(", web logon") : ""),
                  psk || sae ? "personal" : dot1x ? "enterprise" : null),
        };
        SetText(row, "security", security.Trim());
        SetText(row, "securityClass", cls);
        // wpa1-tkip is the encryption of WPA1: without wpa1-enabled it has no meaning, so only the flag counts.
        if (cls is "personal" or "enterprise") SetBool(row, "legacyWpa", wpa1);
        return row;
    }

    private static string? Mode(string mode) => mode switch
    {
        "local-mode" => null,
        "mode-flex-connect" => "FlexConnect",
        "mode-monitor" => "Monitor",
        "mode-sniffer" => "Sniffer",
        "mode-bridge" => "Mesh",
        "mode-sensor" => "Sensor",
        "mode-se-connect" => "SE-Connect",
        _ => null,
    };

    // ---------- JSON ----------

    /// <summary>Value under the top-level name of the response ("module:name" or just "name").</summary>
    internal static JsonElement? Top(JsonElement root, string name)
    {
        if (root.ValueKind != JsonValueKind.Object) return null;
        foreach (var p in root.EnumerateObject())
            if (p.Name == name || p.Name.EndsWith(":" + name, StringComparison.Ordinal))
                return p.Value;
        return null;
    }

    /// <summary>Entries of a list: top-level name (list) or top-level container and the list inside it. Empty response (204):
    /// no entries.</summary>
    internal static IEnumerable<JsonElement> List(JsonElement root, string top, string? inner = null)
    {
        if (Top(root, top) is not { } value) return [];
        return inner is null ? Items(value) : Items(value, inner);
    }

    private static IEnumerable<JsonElement> Items(JsonElement value) =>
        value.ValueKind == JsonValueKind.Array ? value.EnumerateArray().Where(e => e.ValueKind == JsonValueKind.Object) : [];

    private static IEnumerable<JsonElement> Items(JsonElement container, string name) => Prop(container, name) is { } list ? Items(list) : [];

    private static JsonElement? Prop(JsonElement? e, string name) => e is { } x ? WlanJson.Prop(x, name) : null;

    internal static string Server(string ip, long port) =>
        (ip.Contains(':', StringComparison.Ordinal) ? $"[{ip}]" : ip) + ":" + port.ToString(CultureInfo.InvariantCulture);

    /// <summary>"… Version 17.12.3, RELEASE SOFTWARE …" → "17.12.3".</summary>
    [GeneratedRegex(@"Version ([0-9]+(?:\.[0-9A-Za-z]+){1,4})", RegexOptions.CultureInvariant)]
    private static partial Regex VersionText();
}
