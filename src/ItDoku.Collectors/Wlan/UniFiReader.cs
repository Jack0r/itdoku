using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using ItDoku.Collectors.Engine;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Transports.Http;
using static ItDoku.Collectors.Wlan.WlanData;

namespace ItDoku.Collectors.Wlan;

/// <summary>
/// UniFi Network ins gemeinsame Modell. Mit API-Schlüssel über die Integration-API (Geräte ab Network 9, SSIDs, Netze und
/// RADIUS-Profile ab 10; Administratoren gar nicht), mit Benutzer und Kennwort über die alte Sitzungs-API (alle Versionen, auch
/// Administratoren). Die Antworten der Sitzungs-API enthalten Geheimnisse (x_passphrase, x_secret, x_authkey, PSK der VPNs);
/// übernommen werden nur benannte Felder. Antwortformate nach der aus dem Controller gezogenen OpenAPI-Beschreibung
/// (Integration) bzw. verbreiteten Clients (Sitzung); an einem echten Controller ist nichts geprüft.
/// </summary>
internal static class UniFiReader
{
    /// <summary>Höchstzahl der Einzelabfragen (Gerät, Netz) je Lauf: Details sind Zugabe, die Liste steht auch ohne sie.</summary>
    internal const int MaxDetails = 500;

    public static async Task ReadAsync(CollectContext ctx, SafeUniFiApi api, WlanData data, CancellationToken ct)
    {
        ctx.Step("Bauart erkennen (ohne Zugangsdaten)");
        await api.DetectAsync(ct).ConfigureAwait(false);
        SetText(data.System, "controller", api.Flavor == UniFiFlavor.UniFiOs ? "UniFi OS" : "UniFi Network Application (selbst betrieben)");
        SetText(data.System, "version", api.Version);
        if (ctx.Credential!.Kind == CredentialKind.ApiKey) await ReadIntegrationAsync(ctx, api, data, ct).ConfigureAwait(false);
        else await ReadSessionAsync(ctx, api, data, ct).ConfigureAwait(false);
    }

    // ---------- Integration-API ----------

    private static async Task ReadIntegrationAsync(CollectContext ctx, SafeUniFiApi api, WlanData data, CancellationToken ct)
    {
        SetText(data.System, "api", "Integration-API (API-Schlüssel)");
        // Erste Anfrage mit Schlüssel außerhalb eines Abschnitts: Eine Ablehnung beendet den Auftrag.
        ctx.Step("Anwendung lesen");
        var info = await api.IntegrationGetAsync("info", ct).ConfigureAwait(false)
                   // Kein Fehler des Schlüssels: Ein Profil mit Benutzer und Kennwort kann hier trotzdem lesen.
                   ?? throw new ProfileNotSuitableException("UniFi: Integration-API nicht gefunden (vor UniFi Network 9 gibt es sie nicht; dann Benutzer und Kennwort verwenden)");
        ctx.MarkLoginAccepted();
        if (Text(info, "applicationVersion") is { } version) SetText(data.System, "version", version);

        var sites = new List<(string Id, string Name)>();
        await ctx.SectionAsync("Sites lesen", async () =>
        {
            foreach (var s in await List(api, "sites", data, "Sites", ctx, ct).ConfigureAwait(false) ?? [])
            {
                if (Text(s, "id") is not { } id || !WlanApiPolicy.IsUuid(id)) continue;
                // Bereinigt, weil der Name auch in Fortschritt und Abschnittsmeldungen steht.
                var name = Clean(Text(s, "name")) ?? Clean(Text(s, "internalReference")) ?? id;
                sites.Add((id, name));
                var row = new JsonObject();
                SetText(row, "name", name);
                SetText(row, "reference", Text(s, "internalReference"));
                Add(data.Sites, row);
            }
        }).ConfigureAwait(false);

        var missing = new List<string>();
        var details = 0;
        var detailFailures = 0;
        var detailsCapped = false;
        // Einzelansicht als Zugabe: Fehlt sie (Grenze, Fehler), gilt der Listeneintrag; die übrigen Einträge werden weiter gelesen.
        async Task<JsonElement> Detail(string path, JsonElement fallback)
        {
            if (details++ >= MaxDetails)
            {
                detailsCapped = true;
                return fallback;
            }
            try
            {
                return await api.IntegrationGetAsync(path, ct).ConfigureAwait(false) ?? fallback;
            }
            catch (IOException)
            {
                detailFailures++;
                return fallback;
            }
        }
        foreach (var (siteId, site) in sites)
        {
            await ctx.SectionAsync($"Geräte lesen (Site {site})", async () =>
            {
                foreach (var d in await List(api, $"sites/{siteId}/devices", data, "Geräte", ctx, ct).ConfigureAwait(false) ?? [])
                {
                    var detail = Text(d, "id") is { } id && WlanApiPolicy.IsUuid(id) ? await Detail($"sites/{siteId}/devices/{id}", d).ConfigureAwait(false) : d;
                    Add(data.Devices, IntegrationDevice(site, d, detail));
                }
            }).ConfigureAwait(false);

            var networks = new Dictionary<string, (string? Name, long? Vlan)>(StringComparer.OrdinalIgnoreCase);
            await ctx.SectionAsync($"Netze lesen (Site {site})", async () =>
            {
                if (await List(api, $"sites/{siteId}/networks", data, "Netze", ctx, ct).ConfigureAwait(false) is not { } list)
                {
                    missing.Add("Netze");
                    return;
                }
                foreach (var n in list)
                {
                    var detail = Text(n, "id") is { } id && WlanApiPolicy.IsUuid(id) ? await Detail($"sites/{siteId}/networks/{id}", n).ConfigureAwait(false) : n;
                    if (Text(n, "id") is { } nid) networks[nid] = (Text(n, "name"), Number(n, "vlanId"));
                    var row = new JsonObject();
                    SetText(row, "site", site);
                    SetText(row, "name", Text(n, "name"));
                    SetNumber(row, "vlan", Number(n, "vlanId"));
                    SetText(row, "purpose", Text(n, "management") switch
                    {
                        "GATEWAY" => "vom Gateway verwaltet", "SWITCH" => "vom Switch verwaltet", "UNMANAGED" => "nicht verwaltet", var m => m,
                    });
                    SetBool(row, "enabled", Bool(n, "enabled"));
                    SetBool(row, "default", Bool(n, "default"));
                    if (Prop(detail, "ipv4Configuration") is { } ip && Text(ip, "hostIpAddress") is { } host && Number(ip, "prefixLength") is { } prefix)
                        SetText(row, "subnet", $"{host}/{prefix.ToString(CultureInfo.InvariantCulture)}");
                    Add(data.Networks, row);
                }
            }).ConfigureAwait(false);

            var radius = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            await ctx.SectionAsync($"RADIUS-Profile lesen (Site {site})", async () =>
            {
                if (await List(api, $"sites/{siteId}/radius/profiles", data, "RADIUS-Profile", ctx, ct).ConfigureAwait(false) is not { } list)
                {
                    missing.Add("RADIUS-Profile");
                    return;
                }
                foreach (var r in list)
                {
                    if (Text(r, "id") is { } id && Text(r, "name") is { } name) radius[id] = name;
                    Add(data.Radius, RadiusRow(site, Text(r, "name"), r));
                }
            }).ConfigureAwait(false);

            await ctx.SectionAsync($"SSIDs lesen (Site {site})", async () =>
            {
                // Nur die Liste: Die Einzelansicht enthält die Passphrase und steht nicht auf der Freigabeliste.
                if (await List(api, $"sites/{siteId}/wifi/broadcasts", data, "SSIDs", ctx, ct).ConfigureAwait(false) is not { } list)
                {
                    missing.Add("SSIDs");
                    return;
                }
                foreach (var w in list) Add(data.Ssids, IntegrationSsid(site, w, networks, radius));
            }).ConfigureAwait(false);
        }

        if (detailFailures > 0)
            ctx.Output.Warnings.Add($"Einzelansicht von {detailFailures} Gerät(en) bzw. Netz(en) nicht lesbar; dort fehlen Funkmodule bzw. Subnetz");
        if (detailsCapped)
            ctx.Output.Warnings.Add($"Mehr als {MaxDetails} Geräte und Netze: Funkmodule bzw. Subnetz nur für die ersten {MaxDetails} gelesen");
        if (missing.Count > 0)
            ctx.Output.Warnings.Add($"{string.Join(", ", missing.Distinct())}: liefert die Integration-API erst ab UniFi Network 10"
                                    + $"{(Text(data.System, "version") is { } v ? $" (hier {v})" : "")}. Für ältere Versionen ein lokales Lesekonto "
                                    + "(Benutzer und Kennwort, ohne Zwei-Faktor) mit dem Zweck „Nur WLAN-Controller (API)“ verwenden; gibt es das Profil "
                                    + "schon, es vor den API-Schlüssel stellen.");
        ctx.Output.Warnings.Add("Administratoren: liefert die Integration-API nicht; mit einem Lesekonto (Benutzer und Kennwort) liest ITDoku Namen und Rollen.");
    }

    private static async Task<IReadOnlyList<JsonElement>?> List(SafeUniFiApi api, string path, WlanData data, string label, CollectContext ctx, CancellationToken ct)
    {
        if (await api.IntegrationListAsync(path, ct).ConfigureAwait(false) is not { } result) return null;
        if (result.Truncated)
            ctx.Output.Warnings.Add($"{label}: Liste nicht vollständig (mehr als {SafeUniFiApi.MaxPages * WlanApiPolicy.UniFiPageLimit} Einträge oder Folgeseite fehlt), "
                                    + $"nur die ersten {result.Items.Count} übernommen");
        return result.Items;
    }

    private static JsonObject IntegrationDevice(string site, JsonElement list, JsonElement detail)
    {
        var row = new JsonObject();
        SetText(row, "site", site);
        SetText(row, "name", Text(detail, "name") ?? Text(list, "name"));
        SetText(row, "type", DeviceType(Features(detail).Concat(Features(list)).ToHashSet(StringComparer.OrdinalIgnoreCase)));
        SetText(row, "model", Text(detail, "model") ?? Text(list, "model"));
        SetText(row, "mac", Text(detail, "macAddress") ?? Text(list, "macAddress"));
        SetText(row, "ip", Text(detail, "ipAddress") ?? Text(list, "ipAddress"));
        SetText(row, "firmware", Text(detail, "firmwareVersion") ?? Text(list, "firmwareVersion"));
        var state = Text(detail, "state") ?? Text(list, "state");
        SetText(row, "state", state switch
        {
            "ONLINE" => "verbunden", "OFFLINE" => "getrennt", "PENDING_ADOPTION" => "wartet auf Übernahme", "UPDATING" => "Update läuft",
            "GETTING_READY" => "wird vorbereitet", "ADOPTING" => "wird übernommen", "DELETING" => "wird entfernt", "CONNECTION_INTERRUPTED" => "Verbindung unterbrochen",
            "ISOLATED" => "isoliert", var s => s,
        });
        SetBool(row, "connected", state switch { "ONLINE" or "UPDATING" or "GETTING_READY" => true, "OFFLINE" or "CONNECTION_INTERRUPTED" or "ISOLATED" => false, _ => null });
        SetBool(row, "updateAvailable", Bool(detail, "firmwareUpdatable") ?? Bool(list, "firmwareUpdatable"));
        if (Prop(detail, "interfaces") is { } ifaces && Prop(ifaces, "radios") is { ValueKind: JsonValueKind.Array } radios)
        {
            var parts = radios.EnumerateArray().Select(r =>
            {
                var band = Band(Prop(r, "frequencyGHz") ?? default);
                var channel = Number(r, "channel");
                var width = Number(r, "channelWidthMHz");
                return band is null ? null : $"{band}{(channel is { } c ? $" Kanal {c}" : "")}{(width is { } w ? $" ({w} MHz)" : "")}{(Text(r, "wlanStandard") is { } std ? $", {std}" : "")}";
            }).OfType<string>().ToList();
            if (parts.Count > 0) SetText(row, "radios", string.Join("; ", parts));
        }
        return row;
    }

    /// <summary>„features“ als Liste („accessPoint“) oder als Objekt mit diesen Schlüsseln (je nach Version).</summary>
    private static IEnumerable<string> Features(JsonElement e) => Prop(e, "features") switch
    {
        { ValueKind: JsonValueKind.Array } a => a.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.String).Select(x => x.GetString()!),
        { ValueKind: JsonValueKind.Object } o => o.EnumerateObject().Select(p => p.Name),
        _ => [],
    };

    private static string? DeviceType(HashSet<string> features)
    {
        var types = new List<string>();
        if (features.Contains("gateway")) types.Add("Gateway");
        if (features.Contains("switching")) types.Add("Switch");
        if (features.Contains("accessPoint")) types.Add("Access Point");
        return types.Count == 0 ? null : string.Join(", ", types);
    }

    private static JsonObject IntegrationSsid(string site, JsonElement w, Dictionary<string, (string? Name, long? Vlan)> networks, Dictionary<string, string> radius)
    {
        var row = new JsonObject();
        SetText(row, "site", site);
        SetText(row, "name", Text(w, "name"));
        SetBool(row, "enabled", Bool(w, "enabled"));
        var security = Prop(w, "securityConfiguration");
        var type = security is { } sc ? Text(sc, "type") : null;
        SetText(row, "security", type switch
        {
            "OPEN" => "offen", "WPA2_PERSONAL" => "WPA2-Personal", "WPA3_PERSONAL" => "WPA3-Personal", "WPA2_WPA3_PERSONAL" => "WPA2/WPA3-Personal",
            "WPA2_ENTERPRISE" => "WPA2-Enterprise", "WPA3_ENTERPRISE" => "WPA3-Enterprise", "WPA2_WPA3_ENTERPRISE" => "WPA2/WPA3-Enterprise", var t => t,
        });
        SetText(row, "securityClass", type switch
        {
            "OPEN" => "open", { } t when t.EndsWith("_PERSONAL", StringComparison.Ordinal) => "personal",
            { } t when t.EndsWith("_ENTERPRISE", StringComparison.Ordinal) => "enterprise", _ => null,
        });
        if (security is { } s2 && Prop(s2, "radiusConfiguration") is { } rc && Text(rc, "profileId") is { } profile)
            SetText(row, "radiusProfile", radius.GetValueOrDefault(profile) ?? "(Profil)");
        if (Prop(w, "network") is { } net)
        {
            if (Text(net, "type") == "NATIVE") SetText(row, "network", "Standardnetz");
            else if (Text(net, "networkId") is { } id && networks.TryGetValue(id, out var n))
            {
                SetText(row, "network", n.Name);
                SetNumber(row, "vlan", n.Vlan);
            }
        }
        if (Prop(w, "broadcastingFrequenciesGHz") is { ValueKind: JsonValueKind.Array } bands)
            row["bands"] = new JsonArray(bands.EnumerateArray().Select(Band).OfType<string>().Select(b => (JsonNode)JsonValue.Create(b)!).ToArray());
        SetBool(row, "hidden", Bool(w, "hideName"));
        SetBool(row, "isolation", Bool(w, "clientIsolationEnabled"));
        SetBool(row, "guest", Prop(w, "hotspotConfiguration") is { ValueKind: JsonValueKind.Object } ? true : null);
        return row;
    }

    // ---------- Sitzungs-API ----------

    private static async Task ReadSessionAsync(CollectContext ctx, SafeUniFiApi api, WlanData data, CancellationToken ct)
    {
        SetText(data.System, "api", "Sitzung (Benutzer und Kennwort)");
        ctx.Step("Anmelden");
        await api.LoginAsync(ct).ConfigureAwait(false);
        ctx.MarkLoginAccepted();
        try
        {
            ctx.Step("Sites lesen");
            var sites = new List<(string Key, string Name)>();
            foreach (var s in await api.SessionListAsync("self/sites", ct).ConfigureAwait(false)
                              ?? throw new IOException("UniFi: Sites nicht lesbar (Konto ohne Rechte?)"))
            {
                if (Text(s, "name") is not { } key || !WlanApiPolicy.IsSiteName(key)) continue;
                var name = Clean(Text(s, "desc")) ?? key;
                sites.Add((key, name));
                var row = new JsonObject();
                SetText(row, "name", name);
                SetText(row, "reference", key);
                Add(data.Sites, row);
            }

            foreach (var (key, site) in sites)
            {
                await ctx.SectionAsync($"Systeminfo lesen (Site {site})", async () =>
                {
                    if (data.System["hostname"] is not null) return;
                    var info = (await api.SessionListAsync($"s/{key}/stat/sysinfo", ct).ConfigureAwait(false))?.FirstOrDefault();
                    if (info is not { } i) return;
                    SetText(data.System, "version", Text(i, "version"));
                    SetText(data.System, "hostname", Text(i, "hostname") ?? Text(i, "name"));
                }).ConfigureAwait(false);

                await ctx.SectionAsync($"Geräte lesen (Site {site})", async () =>
                {
                    foreach (var d in await Need(api, $"s/{key}/stat/device", "Geräte", ct).ConfigureAwait(false))
                        Add(data.Devices, SessionDevice(site, d));
                }).ConfigureAwait(false);

                var networks = new Dictionary<string, (string? Name, long? Vlan)>(StringComparer.OrdinalIgnoreCase);
                await ctx.SectionAsync($"Netze lesen (Site {site})", async () =>
                {
                    foreach (var n in await Need(api, $"s/{key}/rest/networkconf", "Netze", ct).ConfigureAwait(false))
                    {
                        var vlan = Bool(n, "vlan_enabled") != false ? Number(n, "vlan") : null;
                        if (Text(n, "_id") is { } id) networks[id] = (Text(n, "name"), vlan);
                        var row = new JsonObject();
                        SetText(row, "site", site);
                        SetText(row, "name", Text(n, "name"));
                        SetNumber(row, "vlan", vlan);
                        SetText(row, "purpose", Text(n, "purpose") switch
                        {
                            "corporate" => "Firmennetz", "guest" => "Gastnetz", "wan" => "WAN", "vlan-only" => "nur VLAN", "remote-user-vpn" => "VPN (Benutzer)",
                            "site-vpn" => "VPN (Standorte)", var p => p,
                        });
                        SetText(row, "subnet", Text(n, "ip_subnet"));
                        SetBool(row, "enabled", Bool(n, "enabled"));
                        SetBool(row, "dhcp", Bool(n, "dhcpd_enabled"));
                        Add(data.Networks, row);
                    }
                }).ConfigureAwait(false);

                var radius = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                await ctx.SectionAsync($"RADIUS-Profile lesen (Site {site})", async () =>
                {
                    foreach (var r in await Need(api, $"s/{key}/rest/radiusprofile", "RADIUS-Profile", ct).ConfigureAwait(false))
                    {
                        if (Text(r, "_id") is { } id && Text(r, "name") is { } name) radius[id] = name;
                        Add(data.Radius, RadiusRow(site, Text(r, "name"), r));
                    }
                }).ConfigureAwait(false);

                await ctx.SectionAsync($"SSIDs lesen (Site {site})", async () =>
                {
                    foreach (var w in await Need(api, $"s/{key}/rest/wlanconf", "SSIDs", ct).ConfigureAwait(false))
                        Add(data.Ssids, SessionSsid(site, w, networks, radius));
                }).ConfigureAwait(false);
            }

            await ctx.SectionAsync("Administratoren lesen", async () =>
            {
                // Nur Super-Administratoren sehen die Liste; sonst ein Hinweis statt „keine Administratoren“.
                if (await api.SessionListAsync("stat/admin", ct).ConfigureAwait(false) is not { } admins)
                {
                    ctx.Output.Warnings.Add("Administratoren: nur mit einem Konto mit Super-Administrator-Rechten lesbar");
                    return;
                }
                data.Admins = [];
                foreach (var a in admins)
                {
                    var row = new JsonObject();
                    SetText(row, "name", Text(a, "name"));
                    SetText(row, "role", Bool(a, "is_super") == true ? "Super-Administrator" : Text(a, "role") switch
                    {
                        "admin" => "Administrator", "readonly" => "nur lesen", var r => r,
                    });
                    Add(data.Admins, row);
                }
            }).ConfigureAwait(false);
        }
        finally
        {
            await api.LogoutAsync(CancellationToken.None).ConfigureAwait(false);
        }
    }

    private static async Task<IReadOnlyList<JsonElement>> Need(SafeUniFiApi api, string path, string label, CancellationToken ct) =>
        await api.SessionListAsync(path, ct).ConfigureAwait(false) ?? throw new IOException($"{label}: keine Rechte oder in dieser Version nicht vorhanden");

    private static JsonObject SessionDevice(string site, JsonElement d)
    {
        var row = new JsonObject();
        SetText(row, "site", site);
        SetText(row, "name", Text(d, "name"));
        SetText(row, "type", Text(d, "type") switch
        {
            "uap" => "Access Point", "usw" => "Switch", "ugw" or "uxg" => "Gateway", "udm" => "Gateway, Switch, Access Point", var t => t,
        });
        SetText(row, "model", Text(d, "model"));
        SetText(row, "mac", Text(d, "mac"));
        SetText(row, "ip", Text(d, "ip"));
        SetText(row, "serial", Text(d, "serial"));
        SetText(row, "firmware", Text(d, "version"));
        var state = Number(d, "state");
        SetText(row, "state", state switch
        {
            0 => "getrennt", 1 => "verbunden", 2 => "wartet auf Übernahme", 4 => "Update läuft", 5 => "wird bereitgestellt", 6 => "Heartbeat verpasst",
            null => null, var s => $"Zustand {s}",
        });
        SetBool(row, "connected", state switch { 1 or 4 or 5 => true, 0 or 6 => false, _ => null });
        SetBool(row, "updateAvailable", Bool(d, "upgradable"));
        if (Prop(d, "radio_table") is { ValueKind: JsonValueKind.Array } radios)
        {
            var parts = radios.EnumerateArray().Select(r =>
            {
                var band = Text(r, "radio") switch { "ng" => "2,4 GHz", "na" => "5 GHz", "6e" => "6 GHz", _ => null };
                var channel = Text(r, "channel") ?? Number(r, "channel")?.ToString(CultureInfo.InvariantCulture);
                return band is null ? null : $"{band}{(channel is { } c ? $" Kanal {c}" : "")}{(Number(r, "ht") is { } ht ? $" ({ht} MHz)" : "")}";
            }).OfType<string>().ToList();
            if (parts.Count > 0) SetText(row, "radios", string.Join("; ", parts));
        }
        return row;
    }

    private static JsonObject SessionSsid(string site, JsonElement w, Dictionary<string, (string? Name, long? Vlan)> networks, Dictionary<string, string> radius)
    {
        var row = new JsonObject();
        SetText(row, "site", site);
        SetText(row, "name", Text(w, "name"));
        SetBool(row, "enabled", Bool(w, "enabled"));
        var security = Text(w, "security");
        var mode = Text(w, "wpa_mode");
        var wpa3 = Bool(w, "wpa3_support") == true;
        var transition = Bool(w, "wpa3_transition") == true;
        var version = wpa3 ? (transition ? "WPA2/WPA3" : "WPA3") : mode switch { "wpa1" => "WPA", "wpa2" => "WPA2", "auto" => "WPA/WPA2", _ => "WPA2" };
        SetText(row, "security", security switch
        {
            "open" => "offen", "wep" => "WEP", "wpapsk" => $"{version}-Personal", "wpaeap" => $"{version}-Enterprise", "osen" => "OSEN (Hotspot 2.0)", var s => s,
        });
        SetText(row, "securityClass", security switch { "open" => "open", "wep" => "wep", "wpapsk" => "personal", "wpaeap" => "enterprise", _ => null });
        SetBool(row, "legacyWpa", security is "wpapsk" or "wpaeap" ? !wpa3 && (mode is "wpa1" or "auto" || Text(w, "wpa_enc") is "tkip" or "auto") : null);
        if (Text(w, "networkconf_id") is { } nid && networks.TryGetValue(nid, out var n))
        {
            SetText(row, "network", n.Name);
            SetNumber(row, "vlan", n.Vlan);
        }
        else if (Bool(w, "vlan_enabled") == true) SetNumber(row, "vlan", Number(w, "vlan"));
        if (Text(w, "radiusprofile_id") is { } rid) SetText(row, "radiusProfile", radius.GetValueOrDefault(rid) ?? "(Profil)");
        var bands = Prop(w, "wlan_bands") is { ValueKind: JsonValueKind.Array } list
            ? list.EnumerateArray().Select(b => b.ValueKind == JsonValueKind.String ? b.GetString() : null).ToList()
            : Text(w, "wlan_band") switch { "both" => ["2g", "5g"], { } one => [one], null => [] };
        var bandNames = bands.Select(b => b switch { "2g" => "2,4 GHz", "5g" => "5 GHz", "6e" => "6 GHz", _ => null }).OfType<string>().ToList();
        if (bandNames.Count > 0) row["bands"] = new JsonArray(bandNames.Select(b => (JsonNode)JsonValue.Create(b)!).ToArray());
        SetBool(row, "hidden", Bool(w, "hide_ssid"));
        SetBool(row, "guest", Bool(w, "is_guest"));
        SetBool(row, "isolation", Bool(w, "l2_isolation"));
        return row;
    }

    // ---------- Gemeinsam ----------

    /// <summary>
    /// RADIUS-Profil: Name und je Server nur Adresse und Port (Integration-API: unbekannte Form, daher nur Felder mit diesen
    /// Namen in Listen, deren Name „server“ enthält). Das Secret steht in denselben Objekten und wird nie übernommen.
    /// </summary>
    private static JsonObject RadiusRow(string site, string? name, JsonElement r)
    {
        var row = new JsonObject();
        SetText(row, "site", site);
        SetText(row, "name", name);
        var auth = new List<string>();
        var acct = new List<string>();
        if (r.ValueKind == JsonValueKind.Object)
            foreach (var p in r.EnumerateObject().Where(p => p.Value.ValueKind == JsonValueKind.Array && p.Name.Contains("server", StringComparison.OrdinalIgnoreCase)))
            {
                var target = p.Name.Contains("acct", StringComparison.OrdinalIgnoreCase) || p.Name.Contains("accounting", StringComparison.OrdinalIgnoreCase) ? acct : auth;
                foreach (var s in p.Value.EnumerateArray())
                {
                    var host = Text(s, "ip") ?? Text(s, "ipAddress") ?? Text(s, "host") ?? Text(s, "hostname") ?? Text(s, "address");
                    if (NetCli.NetCliParser.Text(host) is not { } h) continue;
                    var port = Number(s, "port");
                    target.Add(port is { } pt ? $"{h}:{pt.ToString(CultureInfo.InvariantCulture)}" : h);
                }
            }
        if (auth.Count > 0) row["servers"] = new JsonArray(auth.Distinct().Select(x => (JsonNode)JsonValue.Create(x)!).ToArray());
        if (acct.Count > 0) row["accounting"] = new JsonArray(acct.Distinct().Select(x => (JsonNode)JsonValue.Create(x)!).ToArray());
        return row;
    }

    /// <summary>Frequenz als Zahl (11.x) oder Text (9.x/10.x): „2,4 GHz“.</summary>
    private static string? Band(JsonElement f)
    {
        double? ghz = f.ValueKind switch
        {
            JsonValueKind.Number => f.GetDouble(),
            JsonValueKind.String when double.TryParse(f.GetString(), NumberStyles.Float, CultureInfo.InvariantCulture, out var d) => d,
            _ => null,
        };
        return ghz is { } g ? g.ToString("0.#", CultureInfo.GetCultureInfo("de-DE")) + " GHz" : null;
    }

    private static JsonElement? Prop(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind is not (JsonValueKind.Null or JsonValueKind.Undefined) ? v : null;

    private static string? Clean(string? text) => NetCli.NetCliParser.Text(text);

    private static string? Text(JsonElement e, string name) => Prop(e, name) is { ValueKind: JsonValueKind.String } v ? v.GetString() : null;

    private static string? Text(JsonNode? o, string name) => o?[name] is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;

    private static bool? Bool(JsonElement e, string name) => Prop(e, name) switch
    {
        { ValueKind: JsonValueKind.True } => true,
        { ValueKind: JsonValueKind.False } => false,
        _ => null,
    };

    private static long? Number(JsonElement e, string name) => Prop(e, name) switch
    {
        { ValueKind: JsonValueKind.Number } n when n.TryGetInt64(out var l) => l,
        { ValueKind: JsonValueKind.String } s when long.TryParse(s.GetString(), NumberStyles.None, CultureInfo.InvariantCulture, out var l) => l,
        _ => null,
    };
}
