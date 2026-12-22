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
/// TP-Link Omada (Open API) into the common model: controller, sites, devices, SSIDs (the list only), LAN networks, RADIUS
/// profiles and, where the Open API gives them out, administrators. The RADIUS list contains the secrets (radiusPwd,
/// accountingServerPwd, coaPassword, builtInServerSecret), the user list email addresses: only named fields are taken over.
/// Response formats per the vendor's "Omada Open API" specification; nothing has been verified on a real controller.
/// </summary>
internal static class OmadaReader
{
    public static async Task ReadAsync(CollectContext ctx, SafeOmadaApi api, WlanData data, CancellationToken ct)
    {
        ctx.Step(Tr("Read Omada ID and version (without credentials)"));
        await api.DetectAsync(ct).ConfigureAwait(false);
        if (api.ProbedControllerId is { } probed && !string.Equals(probed, api.ControllerId, StringComparison.Ordinal))
            ctx.Output.Warnings.Add(Tr($"Omada: the entered Omada ID {api.ControllerId} differs from that of the controller ({probed}); "
                                       + $"the entered one is used. Check the entry in the device list."));
        SetText(data.System, "controller", "Omada Controller");
        SetText(data.System, "version", api.Version);
        SetText(data.System, "api", api.UsesClientCredentials ? Tr("Open API (client ID and secret)") : Tr("Open API (API key)"));

        ctx.Step(api.UsesClientCredentials ? Tr("Request token") : Tr("Set API key"));
        await api.AuthorizeAsync(ct).ConfigureAwait(false);

        // First read request outside a section: a rejection ends the job.
        ctx.Step(Tr("Read Omada sites"));
        // Without the site list nothing can be read: another profile (e.g. with more permissions) may try.
        var siteList = await List(api, "v1", "sites", "Sites", ctx, ct).ConfigureAwait(false)
                       ?? throw new ProfileNotSuitableException(Tr("Omada: site list not readable (no permissions for sites; check "
                                                                   + "the role or permission of the API access)"));
        ctx.MarkLoginAccepted();
        var sites = new List<(string Id, string Name)>();
        foreach (var s in siteList)
        {
            if (Text(s, "siteId") is not { } id) continue;
            // IDs go into paths: a form other than expected is noticed immediately instead of silently missing.
            if (!WlanApiPolicy.IsOmadaId(id)) throw new IOException(Tr($"Omada: site identifier in unexpected form ({Clean(id)})"));
            var name = Clean(Text(s, "name")) ?? id;
            sites.Add((id, name));
            var row = new JsonObject();
            SetText(row, "name", name);
            SetText(row, "reference", Text(s, "scenario"));
            Add(data.Sites, row);
        }

        await ctx.SectionAsync(Tr("Read controller"), async () =>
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
            await ctx.SectionAsync(Tr($"Read devices (site {site})"), async () =>
            {
                if (await List(api, "v1", $"sites/{siteId}/devices", Tr("Devices"), ctx, ct).ConfigureAwait(false) is not { } list)
                {
                    missing.Add(Tr("Devices"));
                    return;
                }
                foreach (var d in list) Add(data.Devices, Device(site, d));
            }).ConfigureAwait(false);

            var vlanNames = new Dictionary<long, string>();
            await ctx.SectionAsync(Tr($"Read networks (site {site})"), async () =>
            {
                // v2 on newer controllers, v1 (deprecated) for older ones.
                var list = await V2OrNull(() => List(api, "v2", $"sites/{siteId}/lan-networks", Tr("Networks"), ctx, ct)).ConfigureAwait(false)
                           ?? await List(api, "v1", $"sites/{siteId}/lan-networks", Tr("Networks"), ctx, ct).ConfigureAwait(false);
                if (list is null)
                {
                    missing.Add(Tr("Networks"));
                    return;
                }
                foreach (var n in list)
                {
                    var row = Network(site, n);
                    if (Number(n, "vlan") is { } vlan && Clean(Text(n, "name")) is { } name) vlanNames.TryAdd(vlan, name);
                    Add(data.Networks, row);
                }
            }).ConfigureAwait(false);

            await ctx.SectionAsync(Tr($"Read RADIUS profiles (site {site})"), async () =>
            {
                var result = await api.GetAsync("v1", $"sites/{siteId}/profiles/radius", ct).ConfigureAwait(false);
                if (result is { ValueKind: JsonValueKind.Null }) return;
                if (result is not { ValueKind: JsonValueKind.Array } list)
                {
                    missing.Add(Tr("RADIUS profiles"));
                    return;
                }
                foreach (var r in list.EnumerateArray()) Add(data.Radius, Radius(site, r));
            }).ConfigureAwait(false);

            await ctx.SectionAsync(Tr($"Read SSIDs (site {site})"), async () =>
            {
                // Lists only: the single view contains the WLAN password and is not on the allow list.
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

        await ctx.SectionAsync(Tr("Read administrators"), async () =>
        {
            if (await List(api, "v1", "users", Tr("Administrators"), ctx, ct).ConfigureAwait(false) is not { } users)
            {
                ctx.Output.Warnings.Add(api.UsesClientCredentials
                    ? Tr("Administrators: the Open API does not provide them with this access (according to the vendor only in the "
                         + "\"Authorization Code\" flow, not with client ID and secret).")
                    : Tr("Administrators: not readable (the API key has no permissions for administrators)."));
                return;
            }
            data.Admins = [];
            // Name and role only: the list also contains email addresses and site permissions.
            foreach (var u in users)
            {
                var row = new JsonObject();
                SetText(row, "name", Text(u, "name"));
                SetText(row, "role", Text(u, "roleName"));
                Add(data.Admins, row);
            }
        }).ConfigureAwait(false);

        if (missing.Count > 0)
            ctx.Output.Warnings.Add(Tr($"{string.Join(", ", missing.Distinct())}: not readable (no permissions for this area or not "
                                       + $"present); the API access needs read permissions for devices and site settings of all sites."));
        if (unknownSecurity.Count > 0)
            ctx.Output.Warnings.Add(Tr($"SSIDs: unknown security type (type "
                                       + $"{string.Join(", ", unknownSecurity.Select(s => s.ToString(CultureInfo.InvariantCulture)))}); "
                                       + $"possibly outdated (e.g. WEP), check in the controller's interface."));
        if (data.Ssids.OfType<JsonObject>().Any(s => s["securityClass"]?.GetValue<string>() is "personal" or "enterprise"))
            ctx.Output.Warnings.Add(Tr("SSIDs: Omada gives the WPA version and encryption (WPA/TKIP) only in the detail view, which "
                                       + "also contains the WLAN password; ITDoku does not read it, so there is no note about outdated "
                                       + "WPA."));
    }

    private static async Task<IReadOnlyList<JsonElement>?> List(SafeOmadaApi api, string version, string path, string label, CollectContext ctx, CancellationToken ct)
    {
        if (await api.ListAsync(version, path, ct).ConfigureAwait(false) is not { } result) return null;
        if (result.Truncated)
            ctx.Output.Warnings.Add(Tr($"{label}: list not complete (more than {SafeOmadaApi.MaxPages * WlanApiPolicy.OmadaPageLimit} "
                                       + $"entries or next page missing), only the first {result.Items.Count} included"));
        return result.Items;
    }

    /// <summary>Maximum number of WLAN groups per site (one request per group).</summary>
    public const int MaxWlanGroups = 100;

    /// <summary>v2 list; null if the controller does not know it or answers differently (then v1).</summary>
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
    /// Older controllers: SSIDs per WLAN group (today "AP group"). Complete is false if the groups or the SSIDs of a group are
    /// not readable (more than <see cref="MaxWlanGroups"/> groups: separate note).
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
            if (!WlanApiPolicy.IsOmadaId(wlanId)) throw new IOException(Tr($"Omada: WLAN group identifier in unexpected form ({Clean(wlanId)})"));
            if (!wlanIds.Contains(wlanId, StringComparer.Ordinal)) wlanIds.Add(wlanId);
        }
        var complete = true;
        if (wlanIds.Count > MaxWlanGroups)
            ctx.Output.Warnings.Add(Tr($"SSIDs: more than {MaxWlanGroups} WLAN groups, only the first {MaxWlanGroups} read"));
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
        0 => Tr("Omada software controller (Windows)"),
        1 => Tr("Omada software controller (Linux)"),
        10 or 11 or 13 => $"{Tr("Omada hardware controller")} {Clean(model) ?? (type == 10 ? "OC200" : type == 11 ? "OC300" : "OC400")}",
        12 => Tr("Omada controller in the ER7212PC router"),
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
            0 => Tr("disconnected"), 1 => Tr("connected"), 2 => Tr("waiting for adoption"), 3 => Tr("missed heartbeat"), 4 => Tr("isolated"),
            { } s => Tr($"status {s.ToString(CultureInfo.InvariantCulture)}"), null => null,
        });
        // "Pending adoption" and "isolated" are not an outage: no note about a disconnected device there.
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
        SetText(row, "purpose", Number(n, "purpose") switch { 0 => Tr("VLAN only (without gateway interface)"), 1 => Tr("Gateway interface"), _ => null });
        if (Prop(n, "dhcpSettingsVO") is { } dhcp) SetBool(row, "dhcp", Bool(dhcp, "enable"));
        return row;
    }

    /// <summary>Name and per server only address and port; the secrets are in the same objects and are never taken
    /// over.</summary>
    private static JsonObject Radius(string site, JsonElement r)
    {
        var row = new JsonObject();
        SetText(row, "site", site);
        SetText(row, "name", Text(r, "name"));
        if (Bool(r, "builtInServer") == true)
        {
            row["servers"] = new JsonArray(JsonValue.Create(Tr("built-in RADIUS server of the controller")));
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
        // Per the specification the list's flag is in "description" (boolean); otherwise it is called "ssidEnable".
        SetBool(row, "enabled", Bool(w, "ssidEnable") ?? Bool(w, "description"));
        var security = Number(w, "security");
        SetText(row, "security", security switch
        {
            0 => Tr("open"), 2 => "WPA-Enterprise", 3 => "WPA-Personal", 4 => Tr("PPSK (without RADIUS)"), 5 => Tr("PPSK with RADIUS"),
            { } s => Tr($"Type {s.ToString(CultureInfo.InvariantCulture)}"), null => null,
        });
        SetText(row, "securityClass", security switch { 0 => "open", 2 or 5 => "enterprise", 3 or 4 => "personal", _ => null });
        if (Bool(w, "vlanEnable") == true && Number(w, "vlanId") is { } vlan)
        {
            SetNumber(row, "vlan", vlan);
            SetText(row, "network", vlanNames.GetValueOrDefault(vlan));
        }
        if (Number(w, "band") is { } band)
        {
            var bands = new[] { (1L, Tr("2.4 GHz")), (2L, "5 GHz"), (4L, "6 GHz") }.Where(b => (band & b.Item1) != 0).Select(b => (JsonNode)JsonValue.Create(b.Item2)!).ToArray();
            if (bands.Length > 0) row["bands"] = new JsonArray(bands);
        }
        if (Bool(w, "broadcast") is { } broadcast) SetBool(row, "hidden", !broadcast);
        SetBool(row, "guest", Bool(w, "guestNetEnable"));
        return row;
    }
}
