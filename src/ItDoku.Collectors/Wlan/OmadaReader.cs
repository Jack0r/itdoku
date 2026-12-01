using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using ItDoku.Collectors.Engine;
using ItDoku.Core;
using ItDoku.Transports.Http;
using static ItDoku.Collectors.Wlan.WlanData;
using static ItDoku.Collectors.Wlan.WlanJson;

namespace ItDoku.Collectors.Wlan;

/// <summary>
/// TP-Link Omada (Open API) ins gemeinsame Modell: Controller, Sites, Geräte, SSIDs (nur die Liste), LAN-Netze, RADIUS-Profile
/// und, wo die Open API sie herausgibt, Administratoren. Die RADIUS-Liste enthält die Secrets (radiusPwd, accountingServerPwd,
/// coaPassword, builtInServerSecret), die Benutzerliste E-Mail-Adressen: übernommen werden nur benannte Felder. Antwortformate
/// nach der Spezifikation „Omada Open API“ des Herstellers; an einem echten Controller ist nichts geprüft.
/// </summary>
internal static class OmadaReader
{
    public static async Task ReadAsync(CollectContext ctx, SafeOmadaApi api, WlanData data, CancellationToken ct)
    {
        ctx.Step("Omada-ID und Version lesen (ohne Zugangsdaten)");
        await api.DetectAsync(ct).ConfigureAwait(false);
        if (api.ProbedControllerId is { } probed && !string.Equals(probed, api.ControllerId, StringComparison.Ordinal))
            ctx.Output.Warnings.Add($"Omada: Die eingetragene Omada-ID {api.ControllerId} weicht von der des Controllers ({probed}) ab; "
                                    + "verwendet wird die eingetragene. Den Eintrag in der Geräteliste prüfen.");
        SetText(data.System, "controller", "Omada Controller");
        SetText(data.System, "version", api.Version);
        SetText(data.System, "api", api.UsesClientCredentials ? "Open API (Client-ID und Secret)" : "Open API (API-Schlüssel)");

        ctx.Step(api.UsesClientCredentials ? "Token anfordern" : "API-Schlüssel setzen");
        await api.AuthorizeAsync(ct).ConfigureAwait(false);

        // Erste Leseanfrage außerhalb eines Abschnitts: Eine Ablehnung beendet den Auftrag.
        ctx.Step("Sites lesen");
        // Ohne Siteliste lässt sich nichts lesen: Ein anderes Profil (z. B. mit mehr Rechten) darf es versuchen.
        var siteList = await List(api, "v1", "sites", "Sites", ctx, ct).ConfigureAwait(false)
                       ?? throw new ProfileNotSuitableException("Omada: Siteliste nicht lesbar (keine Rechte für Sites; Rolle bzw. Recht des API-Zugangs prüfen)");
        ctx.MarkLoginAccepted();
        var sites = new List<(string Id, string Name)>();
        foreach (var s in siteList)
        {
            if (Text(s, "siteId") is not { } id) continue;
            // Kennungen gehen in Pfade: eine andere Form als erwartet fällt sofort auf, statt still zu fehlen.
            if (!WlanApiPolicy.IsOmadaId(id)) throw new IOException($"Omada: Site-Kennung in unerwarteter Form ({Clean(id)})");
            var name = Clean(Text(s, "name")) ?? id;
            sites.Add((id, name));
            var row = new JsonObject();
            SetText(row, "name", name);
            SetText(row, "reference", Text(s, "scenario"));
            Add(data.Sites, row);
        }

        await ctx.SectionAsync("Controller lesen", async () =>
        {
            if (await api.GetAsync("v1", "system/setting/controller-status", ct).ConfigureAwait(false) is not { ValueKind: JsonValueKind.Object } c) return;
            SetText(data.System, "hostname", Text(c, "name"));
            SetText(data.System, "version", Text(c, "controllerVersion") ?? api.Version);
            SetText(data.System, "controller", ControllerKind(Number(c, "controllerType"), Text(c, "model")));
        }).ConfigureAwait(false);

        var missing = new List<string>();
        var unknownSecurity = new SortedSet<long>();
        foreach (var (siteId, site) in sites)
        {
            await ctx.SectionAsync($"Geräte lesen (Site {site})", async () =>
            {
                if (await List(api, "v1", $"sites/{siteId}/devices", "Geräte", ctx, ct).ConfigureAwait(false) is not { } list)
                {
                    missing.Add("Geräte");
                    return;
                }
                foreach (var d in list) Add(data.Devices, Device(site, d));
            }).ConfigureAwait(false);

            var vlanNames = new Dictionary<long, string>();
            await ctx.SectionAsync($"Netze lesen (Site {site})", async () =>
            {
                // v2 ab neueren Controllern, v1 (veraltet) für ältere.
                var list = await V2OrNull(() => List(api, "v2", $"sites/{siteId}/lan-networks", "Netze", ctx, ct)).ConfigureAwait(false)
                           ?? await List(api, "v1", $"sites/{siteId}/lan-networks", "Netze", ctx, ct).ConfigureAwait(false);
                if (list is null)
                {
                    missing.Add("Netze");
                    return;
                }
                foreach (var n in list)
                {
                    var row = Network(site, n);
                    if (Number(n, "vlan") is { } vlan && Clean(Text(n, "name")) is { } name) vlanNames.TryAdd(vlan, name);
                    Add(data.Networks, row);
                }
            }).ConfigureAwait(false);

            await ctx.SectionAsync($"RADIUS-Profile lesen (Site {site})", async () =>
            {
                var result = await api.GetAsync("v1", $"sites/{siteId}/profiles/radius", ct).ConfigureAwait(false);
                if (result is { ValueKind: JsonValueKind.Null }) return;
                if (result is not { ValueKind: JsonValueKind.Array } list)
                {
                    missing.Add("RADIUS-Profile");
                    return;
                }
                foreach (var r in list.EnumerateArray()) Add(data.Radius, Radius(site, r));
            }).ConfigureAwait(false);

            await ctx.SectionAsync($"SSIDs lesen (Site {site})", async () =>
            {
                // Nur Listen: Die Einzelansicht enthält das WLAN-Kennwort und steht nicht auf der Freigabeliste.
                var list = await V2OrNull(() => List(api, "v2", $"sites/{siteId}/wireless-network/ssids", "SSIDs", ctx, ct)).ConfigureAwait(false);
                if (list is null)
                {
                    var (legacy, complete) = await LegacySsids(api, siteId, ctx, ct).ConfigureAwait(false);
                    if (!complete) missing.Add("SSIDs");
                    list = legacy;
                }
                foreach (var w in list ?? [])
                {
                    Add(data.Ssids, Ssid(site, w, vlanNames));
                    if (Number(w, "security") is { } s && !KnownSecurity(s)) unknownSecurity.Add(s);
                }
            }).ConfigureAwait(false);
        }

        await ctx.SectionAsync("Administratoren lesen", async () =>
        {
            if (await List(api, "v1", "users", "Administratoren", ctx, ct).ConfigureAwait(false) is not { } users)
            {
                ctx.Output.Warnings.Add(api.UsesClientCredentials
                    ? "Administratoren: gibt die Open API mit diesem Zugang nicht heraus (laut Hersteller nur im Verfahren "
                      + "„Authorization Code“, nicht mit Client-ID und Secret)."
                    : "Administratoren: nicht lesbar (der API-Schlüssel hat keine Rechte für Administratoren).");
                return;
            }
            data.Admins = [];
            // Nur Name und Rolle: Die Liste enthält auch E-Mail-Adressen und Site-Rechte.
            foreach (var u in users)
            {
                var row = new JsonObject();
                SetText(row, "name", Text(u, "name"));
                SetText(row, "role", Text(u, "roleName"));
                Add(data.Admins, row);
            }
        }).ConfigureAwait(false);

        if (missing.Count > 0)
            ctx.Output.Warnings.Add($"{string.Join(", ", missing.Distinct())}: nicht lesbar (keine Rechte für diesen Bereich oder nicht vorhanden); "
                                    + "der API-Zugang braucht Leserechte für Geräte und Site-Einstellungen aller Sites.");
        if (unknownSecurity.Count > 0)
            ctx.Output.Warnings.Add($"SSIDs: unbekannte Sicherheitsart (Typ {string.Join(", ", unknownSecurity.Select(s => s.ToString(CultureInfo.InvariantCulture)))}); "
                                    + "möglicherweise veraltet (z. B. WEP), in der Oberfläche des Controllers prüfen.");
        if (data.Ssids.OfType<JsonObject>().Any(s => s["securityClass"]?.GetValue<string>() is "personal" or "enterprise"))
            ctx.Output.Warnings.Add("SSIDs: WPA-Version und Verschlüsselung (WPA/TKIP) nennt Omada nur in der Einzelansicht, die auch das WLAN-Kennwort enthält; "
                                    + "ITDoku liest sie nicht, ein Hinweis auf veraltetes WPA fehlt daher.");
    }

    private static async Task<IReadOnlyList<JsonElement>?> List(SafeOmadaApi api, string version, string path, string label, CollectContext ctx, CancellationToken ct)
    {
        if (await api.ListAsync(version, path, ct).ConfigureAwait(false) is not { } result) return null;
        if (result.Truncated)
            ctx.Output.Warnings.Add($"{label}: Liste nicht vollständig (mehr als {SafeOmadaApi.MaxPages * WlanApiPolicy.OmadaPageLimit} Einträge oder Folgeseite fehlt), "
                                    + $"nur die ersten {result.Items.Count} übernommen");
        return result.Items;
    }

    /// <summary>Höchstzahl der WLAN-Gruppen je Site (je Gruppe eine Anfrage).</summary>
    public const int MaxWlanGroups = 100;

    /// <summary>v2-Liste; null, wenn der Controller sie nicht kennt oder anders antwortet (dann v1).</summary>
    private static async Task<IReadOnlyList<JsonElement>?> V2OrNull(Func<Task<IReadOnlyList<JsonElement>?>> read)
    {
        try
        {
            return await read().ConfigureAwait(false);
        }
        catch (IOException)
        {
            return null;
        }
    }

    /// <summary>
    /// Ältere Controller: SSIDs je WLAN-Gruppe (heute „AP-Gruppe“). Complete ist false, wenn die Gruppen oder die SSIDs einer
    /// Gruppe nicht lesbar sind (mehr als <see cref="MaxWlanGroups"/> Gruppen: eigener Hinweis).
    /// </summary>
    private static async Task<(IReadOnlyList<JsonElement>? Items, bool Complete)> LegacySsids(SafeOmadaApi api, string siteId, CollectContext ctx, CancellationToken ct)
    {
        var groups = await api.GetAsync("v1", $"sites/{siteId}/wireless-network/wlans", ct).ConfigureAwait(false);
        if (groups is { ValueKind: JsonValueKind.Null }) return ([], true);
        if (groups is not { ValueKind: JsonValueKind.Array } array) return (null, false);
        var all = new List<JsonElement>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var wlanIds = new List<string>();
        foreach (var g in array.EnumerateArray())
        {
            if ((Text(g, "id") ?? Text(g, "wlanId")) is not { } wlanId) continue;
            if (!WlanApiPolicy.IsOmadaId(wlanId)) throw new IOException($"Omada: WLAN-Gruppen-Kennung in unerwarteter Form ({Clean(wlanId)})");
            if (!wlanIds.Contains(wlanId, StringComparer.Ordinal)) wlanIds.Add(wlanId);
        }
        var complete = true;
        if (wlanIds.Count > MaxWlanGroups)
            ctx.Output.Warnings.Add($"SSIDs: mehr als {MaxWlanGroups} WLAN-Gruppen, nur die ersten {MaxWlanGroups} gelesen");
        foreach (var wlanId in wlanIds.Take(MaxWlanGroups))
        {
            if (await List(api, "v1", $"sites/{siteId}/wireless-network/wlans/{wlanId}/ssids", "SSIDs", ctx, ct).ConfigureAwait(false) is not { } list)
            {
                complete = false;
                continue;
            }
            foreach (var s in list)
                if ((Text(s, "id") ?? Text(s, "ssidId")) is not { } id || seen.Add(id)) all.Add(s);
        }
        return (all, complete);
    }

    private static bool KnownSecurity(long security) => security is 0 or 2 or 3 or 4 or 5;

    private static string ControllerKind(long? type, string? model) => type switch
    {
        0 => "Omada Software-Controller (Windows)",
        1 => "Omada Software-Controller (Linux)",
        10 or 11 or 13 => $"Omada Hardware-Controller {Clean(model) ?? (type == 10 ? "OC200" : type == 11 ? "OC300" : "OC400")}",
        12 => "Omada-Controller im Router ER7212PC",
        20 => "Omada Cloud-Based Controller",
        _ => "Omada Controller" + (Clean(model) is { } m ? $" {m}" : ""),
    };

    private static JsonObject Device(string site, JsonElement d)
    {
        var row = new JsonObject();
        SetText(row, "site", site);
        SetText(row, "name", Text(d, "name"));
        SetText(row, "type", Text(d, "type") switch { "ap" => "Access Point", "switch" => "Switch", "gateway" => "Gateway", "olt" => "OLT", var t => t });
        SetText(row, "model", Text(d, "model") ?? Text(d, "modelName"));
        SetText(row, "mac", Text(d, "mac"));
        SetText(row, "ip", Text(d, "ip"));
        SetText(row, "firmware", Text(d, "firmwareVersion"));
        var status = Number(d, "status");
        SetText(row, "state", status switch
        {
            0 => "getrennt", 1 => "verbunden", 2 => "wartet auf Übernahme", 3 => "Heartbeat verpasst", 4 => "isoliert",
            { } s => $"Zustand {s.ToString(CultureInfo.InvariantCulture)}", null => null,
        });
        // „Wartet auf Übernahme“ und „isoliert“ sind kein Ausfall: dort kein Hinweis auf ein getrenntes Gerät.
        SetBool(row, "connected", status switch { 1 => true, 0 or 3 => false, _ => null });
        return row;
    }

    private static JsonObject Network(string site, JsonElement n)
    {
        var row = new JsonObject();
        SetText(row, "site", site);
        SetText(row, "name", Text(n, "name"));
        if (Number(n, "vlanType") == 1) SetText(row, "vlan", Text(n, "vlans"));
        else SetNumber(row, "vlan", Number(n, "vlan"));
        SetText(row, "subnet", Text(n, "gatewaySubnet"));
        SetText(row, "purpose", Number(n, "purpose") switch { 0 => "nur VLAN (ohne Gateway-Schnittstelle)", 1 => "Gateway-Schnittstelle", _ => null });
        if (Prop(n, "dhcpSettingsVO") is { } dhcp) SetBool(row, "dhcp", Bool(dhcp, "enable"));
        return row;
    }

    /// <summary>Name und je Server nur Adresse und Port; die Secrets stehen in denselben Objekten und werden nie übernommen.</summary>
    private static JsonObject Radius(string site, JsonElement r)
    {
        var row = new JsonObject();
        SetText(row, "site", site);
        SetText(row, "name", Text(r, "name"));
        if (Bool(r, "builtInServer") == true)
        {
            row["servers"] = new JsonArray(JsonValue.Create("eingebauter RADIUS-Server des Controllers"));
            return row;
        }
        static JsonArray? Servers(JsonElement r, string list, string ip, string port)
        {
            if (Prop(r, list) is not { ValueKind: JsonValueKind.Array } a) return null;
            var items = a.EnumerateArray()
                .Select(s => Clean(Text(s, ip)) is { } host ? Number(s, port) is { } p ? $"{host}:{p.ToString(CultureInfo.InvariantCulture)}" : host : null)
                .OfType<string>().Distinct().Select(x => (JsonNode)JsonValue.Create(x)!).ToArray();
            return items.Length == 0 ? null : new JsonArray(items);
        }
        if (Servers(r, "authServer", "radiusServerIp", "radiusPort") is { } auth) row["servers"] = auth;
        if (Bool(r, "radiusAccountingEnable") != false && Servers(r, "acctServer", "accountingServerIp", "accountingServerPort") is { } acct) row["accounting"] = acct;
        return row;
    }

    private static JsonObject Ssid(string site, JsonElement w, Dictionary<long, string> vlanNames)
    {
        var row = new JsonObject();
        SetText(row, "site", site);
        SetText(row, "name", Text(w, "name"));
        // Laut Spezifikation steht der Schalter der Liste in „description“ (Wahrheitswert); „ssidEnable“ heißt er sonst.
        SetBool(row, "enabled", Bool(w, "ssidEnable") ?? Bool(w, "description"));
        var security = Number(w, "security");
        SetText(row, "security", security switch
        {
            0 => "offen", 2 => "WPA-Enterprise", 3 => "WPA-Personal", 4 => "PPSK (ohne RADIUS)", 5 => "PPSK mit RADIUS",
            { } s => $"Typ {s.ToString(CultureInfo.InvariantCulture)}", null => null,
        });
        SetText(row, "securityClass", security switch { 0 => "open", 2 or 5 => "enterprise", 3 or 4 => "personal", _ => null });
        if (Bool(w, "vlanEnable") == true && Number(w, "vlanId") is { } vlan)
        {
            SetNumber(row, "vlan", vlan);
            SetText(row, "network", vlanNames.GetValueOrDefault(vlan));
        }
        if (Number(w, "band") is { } band)
        {
            var bands = new[] { (1L, "2,4 GHz"), (2L, "5 GHz"), (4L, "6 GHz") }.Where(b => (band & b.Item1) != 0).Select(b => (JsonNode)JsonValue.Create(b.Item2)!).ToArray();
            if (bands.Length > 0) row["bands"] = new JsonArray(bands);
        }
        if (Bool(w, "broadcast") is { } broadcast) SetBool(row, "hidden", !broadcast);
        SetBool(row, "guest", Bool(w, "guestNetEnable"));
        return row;
    }
}
