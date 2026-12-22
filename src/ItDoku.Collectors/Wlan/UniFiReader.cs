using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using ItDoku.Collectors.Engine;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Transports.Http;
using static ItDoku.Collectors.Wlan.WlanData;
using static ItDoku.Collectors.Wlan.WlanJson;

namespace ItDoku.Collectors.Wlan;

/// <summary>
/// UniFi Network into the common model. With an API key via the Integration API (devices from Network 9, SSIDs, networks and
/// RADIUS profiles from 10; administrators not at all), with user and password via the old session API (all versions, including
/// administrators). The responses of the session API contain secrets (x_passphrase, x_secret, x_authkey, PSK of the VPNs); only
/// named fields are taken over. Response formats per the OpenAPI description pulled from the controller (Integration) or common
/// clients (session); nothing has been verified on a real controller.
/// </summary>
internal static class UniFiReader
{
    /// <summary>Maximum number of single queries (device, network) per run: details are a bonus, the list exists without
    /// them.</summary>
    internal const int MaxDetails = 500;

    public static async Task ReadAsync(CollectContext ctx, SafeUniFiApi api, WlanData data, CancellationToken ct)
    {
        ctx.Step(Tr("Detect type (without credentials)"));
        await api.DetectAsync(ct).ConfigureAwait(false);
        SetText(data.System, "controller", api.Flavor == UniFiFlavor.UniFiOs ? "UniFi OS" : Tr("UniFi Network Application (self-hosted)"));
        SetText(data.System, "version", api.Version);
        if (ctx.Credential!.Kind == CredentialKind.ApiKey) await ReadIntegrationAsync(ctx, api, data, ct).ConfigureAwait(false);
        else await ReadSessionAsync(ctx, api, data, ct).ConfigureAwait(false);
    }

    // ---------- Integration API ----------

    private static async Task ReadIntegrationAsync(CollectContext ctx, SafeUniFiApi api, WlanData data, CancellationToken ct)
    {
        SetText(data.System, "api", Tr("Integration API (API key)"));
        // First request with the key outside a section: a rejection ends the job.
        ctx.Step(Tr("Read application"));
        var info = await api.IntegrationGetAsync("info", ct).ConfigureAwait(false)
                   // Not an error of the key: a profile with user and password may still be able to read here.
                   ?? throw new ProfileNotSuitableException(Tr("UniFi: Integration API not found (it does not exist before UniFi "
                                                               + "Network 9; use user and password then)"));
        ctx.MarkLoginAccepted();
        if (Text(info, "applicationVersion") is { } version) SetText(data.System, "version", version);

        var sites = new List<(string Id, string Name)>();
        await ctx.SectionAsync(Tr("Read Omada sites"), async () =>
        {
            foreach (var s in await List(api, "sites", data, "Sites", ctx, ct).ConfigureAwait(false) ?? [])
            {
                if (Text(s, "id") is not { } id || !WlanApiPolicy.IsUuid(id)) continue;
                // Sanitized because the name also appears in progress and section messages.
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
        // Single view as a bonus: if it is missing (limit, error), the list entry applies; the remaining entries are still
        // read.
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
            await ctx.SectionAsync(Tr($"Read devices (site {site})"), async () =>
            {
                foreach (var d in await List(api, $"sites/{siteId}/devices", data, Tr("Devices"), ctx, ct).ConfigureAwait(false) ?? [])
                {
                    var detail = Text(d, "id") is { } id && WlanApiPolicy.IsUuid(id) ? await Detail($"sites/{siteId}/devices/{id}", d).ConfigureAwait(false) : d;
                    Add(data.Devices, IntegrationDevice(site, d, detail));
                }
            }).ConfigureAwait(false);

            var networks = new Dictionary<string, (string? Name, long? Vlan)>(StringComparer.OrdinalIgnoreCase);
            await ctx.SectionAsync(Tr($"Read networks (site {site})"), async () =>
            {
                if (await List(api, $"sites/{siteId}/networks", data, Tr("Networks"), ctx, ct).ConfigureAwait(false) is not { } list)
                {
                    missing.Add(Tr("Networks"));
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
                        "GATEWAY" => Tr("managed by the gateway"), "SWITCH" => Tr("managed by the switch"), "UNMANAGED" => Tr("not managed"), var m => m,
                    });
                    SetBool(row, "enabled", Bool(n, "enabled"));
                    SetBool(row, "default", Bool(n, "default"));
                    if (Prop(detail, "ipv4Configuration") is { } ip && Text(ip, "hostIpAddress") is { } host && Number(ip, "prefixLength") is { } prefix)
                        SetText(row, "subnet", $"{host}/{prefix.ToString(CultureInfo.InvariantCulture)}");
                    Add(data.Networks, row);
                }
            }).ConfigureAwait(false);

            var radius = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            await ctx.SectionAsync(Tr($"Read RADIUS profiles (site {site})"), async () =>
            {
                if (await List(api, $"sites/{siteId}/radius/profiles", data, Tr("RADIUS profiles"), ctx, ct).ConfigureAwait(false) is not { } list)
                {
                    missing.Add(Tr("RADIUS profiles"));
                    return;
                }
                foreach (var r in list)
                {
                    if (Text(r, "id") is { } id && Text(r, "name") is { } name) radius[id] = name;
                    Add(data.Radius, RadiusRow(site, Text(r, "name"), r));
                }
            }).ConfigureAwait(false);

            await ctx.SectionAsync(Tr($"Read SSIDs (site {site})"), async () =>
            {
                // The list only: the single view contains the passphrase and is not on the allow list.
                if (await List(api, $"sites/{siteId}/wifi/broadcasts", data, "SSIDs", ctx, ct).ConfigureAwait(false) is not { } list)
                {
                    missing.Add("SSIDs");
                    return;
                }
                foreach (var w in list) Add(data.Ssids, IntegrationSsid(site, w, networks, radius));
            }).ConfigureAwait(false);
        }

        if (detailFailures > 0)
            ctx.Output.Warnings.Add(Tr($"Detail view of {detailFailures} device(s) or network(s) not readable; radios or subnet are "
                                       + $"missing there"));
        if (detailsCapped)
            ctx.Output.Warnings.Add(Tr($"More than {MaxDetails} devices and networks: radios or subnet read only for the first "
                                       + $"{MaxDetails}"));
        if (missing.Count > 0)
            ctx.Output.Warnings.Add(Tr($"{string.Join(", ", missing.Distinct())}: the Integration API provides this only from UniFi "
                                       + $"Network 10{(Text(data.System, "version") is { } v ? Tr($" (here {v})") : "")}. For older "
                                       + $"versions use a local read-only account (user and password, without two-factor) with the "
                                       + $"purpose \"WLAN controllers only (API)\"; if the profile already exists, put it before the "
                                       + $"API key."));
        ctx.Output.Warnings.Add(Tr("Administrators: the Integration API does not provide them; with a read-only account (user and "
                                   + "password) ITDoku reads names and roles."));
    }

    private static async Task<IReadOnlyList<JsonElement>?> List(SafeUniFiApi api, string path, WlanData data, string label, CollectContext ctx, CancellationToken ct)
    {
        if (await api.IntegrationListAsync(path, ct).ConfigureAwait(false) is not { } result) return null;
        if (result.Truncated)
            ctx.Output.Warnings.Add(Tr($"{label}: list not complete (more than {SafeUniFiApi.MaxPages * WlanApiPolicy.UniFiPageLimit} "
                                       + $"entries or next page missing), only the first {result.Items.Count} included"));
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
            "ONLINE" => Tr("connected"), "OFFLINE" => Tr("disconnected"), "PENDING_ADOPTION" => Tr("waiting for adoption"), "UPDATING" => Tr("update in progress"),
            "GETTING_READY" => Tr("getting ready"), "ADOPTING" => Tr("being adopted"), "DELETING" => Tr("being removed"), "CONNECTION_INTERRUPTED" => Tr("connection interrupted"),
            "ISOLATED" => Tr("isolated"), var s => s,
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
                return band is null ? null : $"{band}{(channel is { } c ? Tr($" channel {c}") : "")}{(width is { } w ? $" ({w} MHz)" : "")}{(Text(r, "wlanStandard") is { } std ? $", {std}" : "")}";
            }).OfType<string>().ToList();
            if (parts.Count > 0) SetText(row, "radios", string.Join("; ", parts));
        }
        return row;
    }

    /// <summary>"features" as a list ("accessPoint") or as an object with these keys (depending on the version).</summary>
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
            "OPEN" => Tr("open"), "WPA2_PERSONAL" => "WPA2-Personal", "WPA3_PERSONAL" => "WPA3-Personal", "WPA2_WPA3_PERSONAL" => "WPA2/WPA3-Personal",
            "WPA2_ENTERPRISE" => "WPA2-Enterprise", "WPA3_ENTERPRISE" => "WPA3-Enterprise", "WPA2_WPA3_ENTERPRISE" => "WPA2/WPA3-Enterprise", var t => t,
        });
        SetText(row, "securityClass", type switch
        {
            "OPEN" => "open", { } t when t.EndsWith("_PERSONAL", StringComparison.Ordinal) => "personal",
            { } t when t.EndsWith("_ENTERPRISE", StringComparison.Ordinal) => "enterprise", _ => null,
        });
        if (security is { } s2 && Prop(s2, "radiusConfiguration") is { } rc && Text(rc, "profileId") is { } profile)
            SetText(row, "radiusProfile", radius.GetValueOrDefault(profile) ?? Tr("(profile)"));
        if (Prop(w, "network") is { } net)
        {
            if (Text(net, "type") == "NATIVE") SetText(row, "network", Tr("Default network"));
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

    // ---------- Session API ----------

    private static async Task ReadSessionAsync(CollectContext ctx, SafeUniFiApi api, WlanData data, CancellationToken ct)
    {
        SetText(data.System, "api", Tr("Session (user and password)"));
        ctx.Step(Tr("Log on"));
        await api.LoginAsync(ct).ConfigureAwait(false);
        ctx.MarkLoginAccepted();
        try
        {
            ctx.Step(Tr("Read Omada sites"));
            var sites = new List<(string Key, string Name)>();
            foreach (var s in await api.SessionListAsync("self/sites", ct).ConfigureAwait(false)
                              ?? throw new IOException(Tr("UniFi: sites not readable (account without permissions?)")))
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
                await ctx.SectionAsync(Tr($"Read system info (site {site})"), async () =>
                {
                    if (data.System["hostname"] is not null) return;
                    var info = (await api.SessionListAsync($"s/{key}/stat/sysinfo", ct).ConfigureAwait(false))?.FirstOrDefault();
                    if (info is not { } i) return;
                    SetText(data.System, "version", Text(i, "version"));
                    SetText(data.System, "hostname", Text(i, "hostname") ?? Text(i, "name"));
                }).ConfigureAwait(false);

                await ctx.SectionAsync(Tr($"Read devices (site {site})"), async () =>
                {
                    foreach (var d in await Need(api, $"s/{key}/stat/device", Tr("Devices"), ct).ConfigureAwait(false))
                        Add(data.Devices, SessionDevice(site, d));
                }).ConfigureAwait(false);

                var networks = new Dictionary<string, (string? Name, long? Vlan)>(StringComparer.OrdinalIgnoreCase);
                await ctx.SectionAsync(Tr($"Read networks (site {site})"), async () =>
                {
                    foreach (var n in await Need(api, $"s/{key}/rest/networkconf", Tr("Networks"), ct).ConfigureAwait(false))
                    {
                        var vlan = Bool(n, "vlan_enabled") != false ? Number(n, "vlan") : null;
                        if (Text(n, "_id") is { } id) networks[id] = (Text(n, "name"), vlan);
                        var row = new JsonObject();
                        SetText(row, "site", site);
                        SetText(row, "name", Text(n, "name"));
                        SetNumber(row, "vlan", vlan);
                        SetText(row, "purpose", Text(n, "purpose") switch
                        {
                            "corporate" => Tr("Corporate network"), "guest" => Tr("guest network"), "wan" => "WAN", "vlan-only" => Tr("VLAN only"), "remote-user-vpn" => Tr("VPN (users)"),
                            "site-vpn" => Tr("VPN (sites)"), var p => p,
                        });
                        SetText(row, "subnet", Text(n, "ip_subnet"));
                        SetBool(row, "enabled", Bool(n, "enabled"));
                        SetBool(row, "dhcp", Bool(n, "dhcpd_enabled"));
                        Add(data.Networks, row);
                    }
                }).ConfigureAwait(false);

                var radius = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                await ctx.SectionAsync(Tr($"Read RADIUS profiles (site {site})"), async () =>
                {
                    foreach (var r in await Need(api, $"s/{key}/rest/radiusprofile", Tr("RADIUS profiles"), ct).ConfigureAwait(false))
                    {
                        if (Text(r, "_id") is { } id && Text(r, "name") is { } name) radius[id] = name;
                        Add(data.Radius, RadiusRow(site, Text(r, "name"), r));
                    }
                }).ConfigureAwait(false);

                await ctx.SectionAsync(Tr($"Read SSIDs (site {site})"), async () =>
                {
                    foreach (var w in await Need(api, $"s/{key}/rest/wlanconf", "SSIDs", ct).ConfigureAwait(false))
                        Add(data.Ssids, SessionSsid(site, w, networks, radius));
                }).ConfigureAwait(false);
            }

            await ctx.SectionAsync(Tr("Read administrators"), async () =>
            {
                // Only super administrators see the list; otherwise a note instead of "no administrators".
                if (await api.SessionListAsync("stat/admin", ct).ConfigureAwait(false) is not { } admins)
                {
                    ctx.Output.Warnings.Add(Tr("Administrators: readable only with an account with super administrator permissions"));
                    return;
                }
                data.Admins = [];
                foreach (var a in admins)
                {
                    var row = new JsonObject();
                    SetText(row, "name", Text(a, "name"));
                    SetText(row, "role", Bool(a, "is_super") == true ? Tr("Super administrator") : Text(a, "role") switch
                    {
                        "admin" => "Administrator", "readonly" => Tr("read access only"), var r => r,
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
        await api.SessionListAsync(path, ct).ConfigureAwait(false) ?? throw new IOException(Tr($"{label}: no permissions or not present in this version"));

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
            0 => Tr("disconnected"), 1 => Tr("connected"), 2 => Tr("waiting for adoption"), 4 => Tr("update in progress"), 5 => Tr("being provisioned"), 6 => Tr("missed heartbeat"),
            null => null, var s => Tr($"status {s}"),
        });
        SetBool(row, "connected", state switch { 1 or 4 or 5 => true, 0 or 6 => false, _ => null });
        SetBool(row, "updateAvailable", Bool(d, "upgradable"));
        if (Prop(d, "radio_table") is { ValueKind: JsonValueKind.Array } radios)
        {
            var parts = radios.EnumerateArray().Select(r =>
            {
                var band = Text(r, "radio") switch { "ng" => Tr("2.4 GHz"), "na" => "5 GHz", "6e" => "6 GHz", _ => null };
                var channel = Text(r, "channel") ?? Number(r, "channel")?.ToString(CultureInfo.InvariantCulture);
                return band is null ? null : $"{band}{(channel is { } c ? Tr($" channel {c}") : "")}{(Number(r, "ht") is { } ht ? $" ({ht} MHz)" : "")}";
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
            "open" => Tr("open"), "wep" => "WEP", "wpapsk" => $"{version}-Personal", "wpaeap" => $"{version}-Enterprise", "osen" => "OSEN (Hotspot 2.0)", var s => s,
        });
        SetText(row, "securityClass", security switch { "open" => "open", "wep" => "wep", "wpapsk" => "personal", "wpaeap" => "enterprise", _ => null });
        SetBool(row, "legacyWpa", security is "wpapsk" or "wpaeap" ? !wpa3 && (mode is "wpa1" or "auto" || Text(w, "wpa_enc") is "tkip" or "auto") : null);
        if (Text(w, "networkconf_id") is { } nid && networks.TryGetValue(nid, out var n))
        {
            SetText(row, "network", n.Name);
            SetNumber(row, "vlan", n.Vlan);
        }
        else if (Bool(w, "vlan_enabled") == true) SetNumber(row, "vlan", Number(w, "vlan"));
        if (Text(w, "radiusprofile_id") is { } rid) SetText(row, "radiusProfile", radius.GetValueOrDefault(rid) ?? Tr("(profile)"));
        var bands = Prop(w, "wlan_bands") is { ValueKind: JsonValueKind.Array } list
            ? list.EnumerateArray().Select(b => b.ValueKind == JsonValueKind.String ? b.GetString() : null).ToList()
            : Text(w, "wlan_band") switch { "both" => ["2g", "5g"], { } one => [one], null => [] };
        var bandNames = bands.Select(b => b switch { "2g" => Tr("2.4 GHz"), "5g" => "5 GHz", "6e" => "6 GHz", _ => null }).OfType<string>().ToList();
        if (bandNames.Count > 0) row["bands"] = new JsonArray(bandNames.Select(b => (JsonNode)JsonValue.Create(b)!).ToArray());
        SetBool(row, "hidden", Bool(w, "hide_ssid"));
        SetBool(row, "guest", Bool(w, "is_guest"));
        SetBool(row, "isolation", Bool(w, "l2_isolation"));
        return row;
    }

    // ---------- Common ----------

    /// <summary>
    /// RADIUS profile: name and per server only address and port (Integration API: unknown shape, therefore only fields with
    /// these names in lists whose name contains "server"). The secret is in the same objects and is never taken over.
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

    /// <summary>Frequency as a number (11.x) or text (9.x/10.x): "2.4 GHz".</summary>
    private static string? Band(JsonElement f)
    {
        double? ghz = f.ValueKind switch
        {
            JsonValueKind.Number => f.GetDouble(),
            JsonValueKind.String when double.TryParse(f.GetString(), NumberStyles.Float, CultureInfo.InvariantCulture, out var d) => d,
            _ => null,
        };
        return ghz is { } g ? g.ToString("0.#", Texts.Culture) + " GHz" : null;
    }
}
