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
/// Cisco Catalyst 9800 über RESTCONF ins gemeinsame Modell: Version und Seriennummer, Hostname, Access Points mit Funkmodulen,
/// WLANs (nur Name, SSID, Status und die Schalter der Sicherheit), Policy-Profile mit VLAN, RADIUS-Server aus den
/// Betriebsdaten und Verwaltungskonten (nur Name und Privilege). Übernommen werden nur benannte Felder: Antwortet der Controller
/// trotz fields mit dem ganzen WLAN-Eintrag, bleiben psk, wep-key und MPSK-Schlüssel ungelesen. Feldnamen nach den YANG-Modellen
/// von IOS-XE 17.15.1; an einem echten Controller ist nichts geprüft.
/// </summary>
internal static partial class CiscoReader
{
    public static async Task ReadAsync(CollectContext ctx, SafeCiscoRestconfApi api, WlanData data, CancellationToken ct)
    {
        SetText(data.System, "controller", "Catalyst 9800");
        SetText(data.System, "api", "RESTCONF (Benutzer und Kennwort, nur GET)");
        var missing = new List<string>();

        // Erste Anfrage außerhalb eines Abschnitts: Eine Ablehnung des Kontos soll den Auftrag beenden, nicht als Hinweis enden.
        ctx.Step("Version lesen (Anmeldung)");
        var hardware = await api.GetAsync(WlanApiPolicy.CiscoHardware, ct).ConfigureAwait(false);
        // Eine leere oder fremde Antwort (204, {}) zeigt nicht, dass hier ein 9800 das Konto geprüft hat: dann nicht weiterlesen.
        if (hardware is { } first && Top(first, "device-hardware") is null)
            throw new IOException("Cisco: Antwort auf die erste Anfrage ohne device-hardware (kein Catalyst 9800 mit RESTCONF?)");
        // Hier steht fest: Daten mit device-hardware oder 403 „access-denied“ (404 und Fremdes wirft schon GetAsync).
        ctx.MarkLoginAccepted();
        if (hardware is null) missing.Add("Version");
        var chassis = hardware is { } hw ? Hardware(hw, data) : [];

        async Task<JsonElement?> Get(string request, string what)
        {
            // Nach einem 401 geht keine Anfrage mehr hinaus; der Abbruch steht schon als Hinweis da, nicht noch einmal je Abschnitt.
            if (api.Stopped) return null;
            var result = await api.GetAsync(request, ct).ConfigureAwait(false);
            if (result is null) missing.Add(what);
            return result;
        }

        await ctx.SectionAsync("Hostname lesen", async () =>
        {
            if (await Get(WlanApiPolicy.CiscoHostname, "Hostname").ConfigureAwait(false) is { } r && Top(r, "hostname") is { ValueKind: JsonValueKind.String } h)
                SetText(data.System, "hostname", h.GetString());
        }).ConfigureAwait(false);
        // Der Controller selbst als erstes Gerät (Hostname erst jetzt bekannt); ein HA-Paar hat zwei Gehäuse. Ohne Inventar
        // (NACM, virtueller 9800-CL ohne Gehäuse) trotzdem eine Zeile, nur ohne Modell und Seriennummer.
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
        await ctx.SectionAsync("Funkmodule lesen", async () =>
        {
            if (await Get(WlanApiPolicy.CiscoRadios, "Funkmodule").ConfigureAwait(false) is not { } r) return;
            foreach (var radio in List(r, "radio-oper-data"))
                if (Text(radio, "wtp-mac") is { } mac && Radio(radio) is { } text)
                {
                    if (!radios.TryGetValue(mac, out var parts)) radios[mac] = parts = [];
                    parts.Add((Number(radio, "radio-slot-id") ?? long.MaxValue, text));
                }
        }).ConfigureAwait(false);

        await ctx.SectionAsync("Access Points lesen", async () =>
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
                SetText(site, "reference", "Site-Tag");
                Add(data.Sites, site);
            }
        }).ConfigureAwait(false);

        // Policy-Profile (VLAN) vor den WLANs: Das VLAN eines WLANs steht im Profil, das ihm ein Policy-Tag zuordnet.
        var policies = new Dictionary<string, string>(StringComparer.Ordinal);
        await ctx.SectionAsync("Policy-Profile lesen", async () =>
        {
            if (await Get(WlanApiPolicy.CiscoPolicies, "Policy-Profile").ConfigureAwait(false) is not { } r) return;
            foreach (var p in List(r, "wlan-policies", "wlan-policy"))
            {
                if (Text(p, "policy-profile-name") is not { } name) continue;
                // interface-name: VLAN-Nummer oder Name einer VLAN-Gruppe; laut YANG Standard „1“.
                var vlan = Text(p, "interface-name") ?? "1";
                // status: laut YANG Standard false (Profil „shutdown“).
                var enabled = Bool(p, "status") ?? false;
                policies[name] = vlan;
                Add(data.Networks, PolicyRow(name, vlan, enabled));
            }
        }).ConfigureAwait(false);

        var wlanPolicies = new Dictionary<string, SortedSet<string>>(StringComparer.Ordinal);
        await ctx.SectionAsync("Policy-Tags lesen", async () =>
        {
            if (await Get(WlanApiPolicy.CiscoPolicyTags, "Policy-Tags").ConfigureAwait(false) is not { } r) return;
            foreach (var tag in List(r, "policy-list-entries", "policy-list-entry"))
                foreach (var map in Prop(tag, "wlan-policies") is { } wp ? Items(wp, "wlan-policy") : [])
                    if (Text(map, "wlan-profile-name") is { } wlan && Text(map, "policy-profile-name") is { } policy)
                    {
                        if (!wlanPolicies.TryGetValue(wlan, out var set)) wlanPolicies[wlan] = set = new SortedSet<string>(StringComparer.Ordinal);
                        set.Add(policy);
                    }
        }).ConfigureAwait(false);

        await ctx.SectionAsync("WLANs lesen", async () =>
        {
            if (await Get(WlanApiPolicy.CiscoWlans, "WLANs").ConfigureAwait(false) is not { } r) return;
            foreach (var w in List(r, "wlan-cfg-entries", "wlan-cfg-entry"))
            {
                var row = Wlan(w);
                SetNetwork(row, Text(w, "profile-name"), wlanPolicies, policies);
                Add(data.Ssids, row);
            }
        }).ConfigureAwait(false);

        await ctx.SectionAsync("RADIUS-Server lesen", async () =>
        {
            if (await Get(WlanApiPolicy.CiscoRadius, "RADIUS-Server").ConfigureAwait(false) is not { } r) return;
            var groups = new RadiusGroups();
            foreach (var s in List(r, "aaa-radius-stats"))
                if (Text(s, "radius-server-ip") is { } ip)
                    groups.Add(Text(s, "group-name"), ip, Number(s, "auth-port"), Number(s, "acct-port"));
            groups.AddTo(data.Radius);
        }).ConfigureAwait(false);

        await ctx.SectionAsync("Verwaltungskonten lesen", async () =>
        {
            if (await Get(WlanApiPolicy.CiscoUsers, "Verwaltungskonten").ConfigureAwait(false) is not { } r) return;
            var admins = new JsonArray();
            // Nur name und privilege: password und secret werden nie gelesen, auch wenn der Controller sie mitschickt.
            foreach (var u in List(r, "username"))
            {
                if (Text(u, "name") is { Length: > 0 } name) Add(admins, AdminRow(name, Number(u, "privilege")));
            }
            // Ein 9800 hat immer mindestens ein lokales Konto; eine leere Antwort heißt eher: NACM verbirgt die Liste.
            if (admins.Count == 0) missing.Add("Verwaltungskonten");
            else data.Admins = admins;
        }).ConfigureAwait(false);

        if (missing.Count > 0)
            ctx.Output.Warnings.Add($"Cisco: {string.Join(", ", missing)} nicht lesbar (Konto ohne Leserecht über NACM oder in dieser Version nicht vorhanden)");
    }

    // ---------- Gemeinsam mit der SSH-CLI (CiscoCliReader) ----------

    /// <summary>Policy-Profil als Netz: Name, VLAN (bzw. VLAN-Gruppe), aktiv.</summary>
    internal static JsonObject PolicyRow(string name, string? vlan, bool enabled)
    {
        var row = new JsonObject();
        SetText(row, "name", name);
        SetVlan(row, vlan);
        SetText(row, "purpose", "Policy-Profil");
        SetBool(row, "enabled", enabled);
        return row;
    }

    /// <summary>
    /// Netz und VLAN eines WLANs über die Policy-Tags: alle zugeordneten Policy-Profile; ist eins davon unbekannt (nicht lesbar),
    /// steht kein VLAN da statt eines womöglich falschen.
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

    /// <summary>Verwaltungskonto: nur Name und Rolle; ohne privilege gilt Stufe 1.</summary>
    internal static JsonObject AdminRow(string name, long? privilege)
    {
        var row = new JsonObject();
        SetText(row, "name", name);
        SetText(row, "role", privilege is { } p ? $"Privilege {p.ToString(CultureInfo.InvariantCulture)}" : "Privilege 1 (Standard)");
        return row;
    }

    /// <summary>RADIUS-Server je Gruppe („Adresse:Port“ für Anmeldung und Accounting); ohne Gruppe „RADIUS“.</summary>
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

    // ---------- Abschnitte ----------

    /// <summary>Version ins System, der Controller selbst als Gerät: ein Eintrag je Gehäuse im Inventar (zwei bei einem HA-Paar).</summary>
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
            "registered" or "ap-up" => "verbunden",
            "downloading" => "lädt Software",
            "unregistered" or "ap-down" => "nicht verbunden",
            _ => oper,
        };
        SetText(row, "state", string.Join(", ", new[] { operText, disabled ? "abgeschaltet" : null }.OfType<string>()));
        SetBool(row, "connected", oper switch { "registered" or "ap-up" or "downloading" => true, "unregistered" or "ap-down" => false, _ => null });
        return row;
    }

    /// <summary>„5 GHz Kanal 36 (40 MHz)“; ein abgeschaltetes Funkmodul mit „aus“, ein eingeschaltetes, das nicht sendet, mit „außer Betrieb“.</summary>
    internal static string? Radio(JsonElement radio)
    {
        var band = Text(radio, "current-active-band") switch
        {
            "dot11-2-dot-4-ghz-band" => "2,4 GHz",
            "dot11-5-ghz-band" => "5 GHz",
            "dot11-6-ghz-band" => "6 GHz",
            _ => Text(radio, "radio-type") switch
            {
                "radio-80211bg" => "2,4 GHz",
                "radio-80211a" => "5 GHz",
                "radio-80211-6ghz" => "6 GHz",
                _ => null,
            },
        };
        if (band is null) return null;
        var cfg = Prop(Prop(radio, "phy-ht-cfg"), "cfg-data");
        // curr-freq ist laut YANG der Kanal, chan-width die Breite ohne belegte Einheit: nur Werte, die eindeutig passen.
        return RadioText(band, Number(cfg, "curr-freq"), Number(cfg, "chan-width"),
            Text(radio, "admin-state") == "disabled", Text(radio, "oper-state") == "radio-down");
    }

    /// <summary>„5 GHz Kanal 36 (40 MHz)“; Kanal und Breite nur, wenn sie eindeutig passen; „aus“ bzw. „außer Betrieb“.</summary>
    internal static string RadioText(string band, long? channel, long? width, bool adminDisabled, bool operDown) =>
        $"{band}{(channel is > 0 and <= 233 ? $" Kanal {channel.Value.ToString(CultureInfo.InvariantCulture)}" : "")}"
        + $"{(width is 20 or 40 or 80 or 160 or 320 ? $" ({width.Value.ToString(CultureInfo.InvariantCulture)} MHz)" : "")}"
        + (adminDisabled ? " aus" : operDown ? " außer Betrieb" : "");

    /// <summary>
    /// WLAN-Eintrag: nur Name, SSID, Status, Sichtbarkeit und die Schalter der Sicherheit. Fehlt ein Schalter in der Antwort,
    /// gilt der Standard aus dem YANG-Modell (WPA2 mit AES und 802.1X, Rest aus; SSID sichtbar).
    /// </summary>
    internal static JsonObject Wlan(JsonElement w)
    {
        var row = new JsonObject();
        var vap = Prop(w, "apf-vap-id-data");
        SetText(row, "name", Text(vap, "ssid") ?? Text(w, "profile-name"));
        // wlan-status hat im YANG-Modell keinen Standard: Fehlt er, bleibt „aktiv“ offen statt geraten.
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
            (_, _, false) => (webauth ? "offen mit Web-Anmeldung" : "offen", "open"),
            _ => (string.Join(" + ", new[] { wpa1 ? "WPA" : null, wpa2 ? "WPA2" : null, wpa3 ? "WPA3" : null }.OfType<string>())
                  + " " + string.Join("/", new[] { psk ? "PSK" : null, sae ? "SAE" : null, dot1x ? "802.1X" : null }.OfType<string>())
                  + (webauth ? ", Web-Anmeldung" : ""),
                  psk || sae ? "personal" : dot1x ? "enterprise" : null),
        };
        SetText(row, "security", security.Trim());
        SetText(row, "securityClass", cls);
        // wpa1-tkip ist die Verschlüsselung von WPA1: ohne wpa1-enabled ohne Bedeutung, deshalb zählt nur der Schalter.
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

    /// <summary>Wert unter dem obersten Namen der Antwort („Modul:Name“ oder nur „Name“).</summary>
    internal static JsonElement? Top(JsonElement root, string name)
    {
        if (root.ValueKind != JsonValueKind.Object) return null;
        foreach (var p in root.EnumerateObject())
            if (p.Name == name || p.Name.EndsWith(":" + name, StringComparison.Ordinal))
                return p.Value;
        return null;
    }

    /// <summary>Einträge einer Liste: oberster Name (Liste) bzw. oberster Container und darin die Liste. Leere Antwort (204): keine Einträge.</summary>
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

    /// <summary>„… Version 17.12.3, RELEASE SOFTWARE …“ → „17.12.3“.</summary>
    [GeneratedRegex(@"Version ([0-9]+(?:\.[0-9A-Za-z]+){1,4})", RegexOptions.CultureInvariant)]
    private static partial Regex VersionText();
}
