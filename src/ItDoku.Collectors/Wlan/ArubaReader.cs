using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using ItDoku.Collectors.Engine;
using ItDoku.Transports.Http;
using static ItDoku.Collectors.Wlan.WlanData;

namespace ItDoku.Collectors.Wlan;

/// <summary>
/// HPE Aruba into the common model, only via show commands of the allow list. AOS 8 (Mobility Conductor or controller):
/// version, controllers, APs from the AP database, SSIDs, VLANs, RADIUS servers and management accounts (name and role only).
/// Instant (virtual controller): version, APs and networks (SSIDs); the Instant REST API only gives out RADIUS servers, VLANs
/// and accounts together with the configuration, which ITDoku does not read. Only named columns are taken over (password and
/// key columns never). Column names per the manuals and common clients; nothing has been verified on a real device.
/// </summary>
internal static partial class ArubaReader
{
    // ---------- AOS 8 ----------

    public static async Task ReadAos8Async(CollectContext ctx, SafeArubaOs8Api api, WlanData data, CancellationToken ct)
    {
        SetText(data.System, "controller", "ArubaOS 8 (Mobility Controller)");
        SetText(data.System, "api", Tr("REST API (user and password, show commands only)"));
        ctx.Step(Tr("Log on"));
        await api.LoginAsync(ct).ConfigureAwait(false);
        ctx.MarkLoginAccepted();
        try
        {
            var missing = new List<string>();
            async Task<JsonElement?> Show(string command, string what)
            {
                var result = await api.ShowAsync(command, ct).ConfigureAwait(false);
                if (result is null) missing.Add(what);
                return result;
            }

            await ctx.SectionAsync(Tr("Read version"), async () =>
            {
                if (await Show("show version", "Version").ConfigureAwait(false) is not { } r) return;
                var (version, model) = Version(ArubaTables.Aos8Lines(r));
                SetText(data.System, "version", version);
                if (model is not null) SetText(data.System, "controller", $"ArubaOS 8 (Mobility Controller {model})");
            }).ConfigureAwait(false);

            await ctx.SectionAsync(Tr("Read hostname"), async () =>
            {
                if (await Show("show hostname", "Hostname").ConfigureAwait(false) is not { } r) return;
                SetText(data.System, "hostname", ArubaTables.Aos8Lines(r).Select(l => HostnameLine().Match(l)).FirstOrDefault(m => m.Success)?.Groups[1].Value);
            }).ConfigureAwait(false);

            await ctx.SectionAsync(Tr("Read controller"), async () =>
            {
                if (await Show("show switches", "Controller").ConfigureAwait(false) is not { } r) return;
                foreach (var s in Need(r, "show switches", "IP Address", "Name"))
                {
                    var row = new JsonObject();
                    SetText(row, "name", s["Name"]);
                    SetText(row, "type", s["Type"] is { } type ? $"Controller ({type})" : "Controller");
                    SetText(row, "model", s["Model"]);
                    SetText(row, "ip", s["IP Address"]);
                    SetText(row, "firmware", s["Version"]);
                    var status = s["Status"];
                    SetText(row, "state", status);
                    SetBool(row, "connected", status?.ToLowerInvariant() switch { "up" => true, "down" => false, _ => null });
                    Add(data.Devices, row);
                }
            }).ConfigureAwait(false);

            await ctx.SectionAsync(Tr("Read access points"), async () =>
            {
                if (await Show("show ap database long", "Access Points").ConfigureAwait(false) is not { } r) return;
                var groups = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (var a in Need(r, "show ap database long", "Name", "Status"))
                {
                    var row = new JsonObject();
                    SetText(row, "site", a["Group"]);
                    SetText(row, "name", a["Name"]);
                    SetText(row, "type", "Access Point");
                    SetText(row, "model", a["AP Type"]);
                    SetText(row, "ip", a["IP Address"]);
                    SetText(row, "mac", a["Wired MAC Address"]);
                    SetText(row, "serial", a["Serial #|Serial"]);
                    var status = a["Status"];
                    SetText(row, "state", status);
                    // "Up 3d:4h:5m:6s" or "Down"
                    SetBool(row, "connected", status?.Split(' ')[0].ToLowerInvariant() switch { "up" => true, "down" => false, _ => null });
                    Add(data.Devices, row);
                    if (a["Group"] is { } g) groups.Add(g);
                }
                foreach (var g in groups)
                {
                    var site = new JsonObject();
                    SetText(site, "name", g);
                    SetText(site, "reference", Tr("AP group"));
                    Add(data.Sites, site);
                }
            }).ConfigureAwait(false);

            await ctx.SectionAsync(Tr("Read SSIDs"), async () =>
            {
                if (await Show("show ap essid", "SSIDs").ConfigureAwait(false) is not { } r) return;
                foreach (var e in Need(r, "show ap essid", "ESSID"))
                {
                    var row = new JsonObject();
                    SetText(row, "name", e["ESSID"]);
                    SetVlan(row, e["VLAN(s)|VLAN"]);
                    var encryption = e["Encryption"];
                    SetText(row, "security", encryption);
                    var (cls, legacy) = Security(encryption);
                    SetText(row, "securityClass", cls);
                    SetBool(row, "legacyWpa", legacy);
                    Add(data.Ssids, row);
                }
            }).ConfigureAwait(false);

            await ctx.SectionAsync(Tr("Read VLANs"), async () =>
            {
                if (await Show("show vlan", "VLANs").ConfigureAwait(false) is not { } r) return;
                foreach (var v in Need(r, "show vlan", "VLAN|VLAN ID"))
                {
                    var row = new JsonObject();
                    var id = v["VLAN|VLAN ID"];
                    SetText(row, "name", v["Description|Name"] ?? (id is null ? null : $"VLAN {id}"));
                    SetVlan(row, id);
                    Add(data.Networks, row);
                }
            }).ConfigureAwait(false);

            await ctx.SectionAsync(Tr("Read RADIUS servers"), async () =>
            {
                if (await Show("show aaa authentication-server radius", Tr("RADIUS server")).ConfigureAwait(false) is not { } r) return;
                foreach (var s in Need(r, "show aaa authentication-server radius", "Name"))
                {
                    var row = new JsonObject();
                    SetText(row, "name", s["Name"]);
                    var host = s["IP address|IP Address|Host"] ?? s["FQDN"];
                    if (Server(host, s["AuthPort|Auth Port"]) is { } auth) row["servers"] = new JsonArray(JsonValue.Create(auth));
                    if (Server(host, s["AcctPort|Acct Port"]) is { } acct) row["accounting"] = new JsonArray(JsonValue.Create(acct));
                    Add(data.Radius, row);
                }
            }).ConfigureAwait(false);

            await ctx.SectionAsync(Tr("Read management accounts"), async () =>
            {
                if (await Show("show mgmt-user", Tr("Management accounts")).ConfigureAwait(false) is not { } r) return;
                var admins = new JsonArray();
                // Name and role only: the password column (PASSWD) is never read.
                foreach (var u in Need(r, "show mgmt-user", "USER|Username", "ROLE"))
                {
                    var row = new JsonObject();
                    SetText(row, "name", u["USER|Username"]);
                    SetText(row, "role", u["ROLE"]);
                    Add(admins, row);
                }
                data.Admins = admins;
            }).ConfigureAwait(false);

            if (missing.Count > 0)
                ctx.Output.Warnings.Add(Tr($"Aruba: {string.Join(", ", missing)} not readable (account without permissions for these "
                                           + $"show commands?)"));
        }
        finally
        {
            await api.LogoutAsync(CancellationToken.None).ConfigureAwait(false);
        }
    }

    /// <summary>Table with these columns; if it is missing, the format is unknown (message in the section instead of a silent
    /// gap).</summary>
    private static List<ArubaTables.Row> Need(JsonElement root, string command, params string[] columns) =>
        ArubaTables.Aos8(root, columns) ?? throw new IOException(Tr($"Aruba: {command}: no table with the columns "
                                                                    + $"{string.Join(", ", columns)} (unknown format)"));

    // ---------- Instant ----------

    public static async Task ReadInstantAsync(CollectContext ctx, SafeArubaInstantApi api, WlanData data, CancellationToken ct)
    {
        SetText(data.System, "controller", Tr("Aruba Instant (virtual controller)"));
        SetText(data.System, "api", Tr("REST API (user and password, show commands only)"));
        ctx.Step(Tr("Detect REST API (without credentials)"));
        await api.DetectAsync(ct).ConfigureAwait(false);
        ctx.Step(Tr("Log on"));
        await api.LoginAsync(ct).ConfigureAwait(false);
        ctx.MarkLoginAccepted();
        try
        {
            var missing = new List<string>();
            var unreadable = 0;
            async Task<List<ArubaTables.Row>?> Table(string command, string what, params string[] columns)
            {
                if (await api.ShowAsync(command, ct).ConfigureAwait(false) is not { } output)
                {
                    missing.Add(what);
                    return null;
                }
                var (rows, bad) = ArubaTables.Instant(output, columns)
                                  ?? throw new IOException(Tr($"Aruba Instant: {command}: no table with the columns "
                                                              + $"{string.Join(", ", columns)} (unknown format)"));
                unreadable += bad;
                return rows;
            }

            await ctx.SectionAsync(Tr("Read version"), async () =>
            {
                if (await api.ShowAsync("show version", ct).ConfigureAwait(false) is not { } output)
                {
                    missing.Add("Version");
                    return;
                }
                var (version, model) = Version(output.Split('\n'));
                SetText(data.System, "version", version);
                if (model is not null) SetText(data.System, "controller", Tr($"Aruba Instant (virtual controller, AP {model})"));
            }).ConfigureAwait(false);

            await ctx.SectionAsync(Tr("Read access points"), async () =>
            {
                foreach (var a in await Table("show aps", "Access Points", "Name", "IP Address").ConfigureAwait(false) ?? [])
                {
                    var row = new JsonObject();
                    SetText(row, "name", a["Name"]);
                    var ip = a["IP Address"];
                    // An asterisk after the address marks the conductor AP (virtual controller).
                    var conductor = ip?.EndsWith('*') == true;
                    SetText(row, "ip", ip?.TrimEnd('*'));
                    SetText(row, "type", conductor ? "Access Point (Conductor)" : "Access Point");
                    SetText(row, "model", a["Type"] is { } type ? ModelSuffix().Replace(type, "") : null);
                    SetText(row, "serial", a["Serial #|Serial"]);
                    SetText(row, "state", a["Mode"]);
                    Add(data.Devices, row);
                }
            }).ConfigureAwait(false);

            await ctx.SectionAsync(Tr("Read networks (SSIDs)"), async () =>
            {
                foreach (var n in await Table("show network", Tr("Networks (SSIDs)"), "ESSID").ConfigureAwait(false) ?? [])
                {
                    var row = new JsonObject();
                    SetText(row, "name", n["ESSID"]);
                    SetText(row, "network", n["Profile Name|Name"]);
                    var status = n["Status|Active"]?.ToLowerInvariant();
                    SetBool(row, "enabled", status switch { "enabled" or "enable" or "yes" => true, "disabled" or "disable" or "no" => false, _ => null });
                    SetBool(row, "guest", n["Type"]?.Equals("guest", StringComparison.OrdinalIgnoreCase) is true ? true : null);
                    var keys = n["Key Management"];
                    var auth = n["Authentication Method"];
                    SetText(row, "security", string.Join(" / ", new[] { keys, auth }.OfType<string>()) is { Length: > 0 } s ? s : null);
                    var (cls, legacy) = Security(keys, auth);
                    SetText(row, "securityClass", cls);
                    SetBool(row, "legacyWpa", legacy);
                    if (n["Band"] is { } band) row["bands"] = new JsonArray(JsonValue.Create(band));
                    Add(data.Ssids, row);
                }
            }).ConfigureAwait(false);

            if (missing.Count > 0) ctx.Output.Warnings.Add(Tr($"Aruba Instant: {string.Join(", ", missing)} not readable (command "
                                                              + $"unknown on the controller or account without permissions)"));
            if (unreadable > 0)
                ctx.Output.Warnings.Add(Tr($"Aruba Instant: {unreadable.ToString(CultureInfo.InvariantCulture)} table row(s) not "
                                           + $"readable (columns shifted), not included"));
        }
        finally
        {
            await api.LogoutAsync(CancellationToken.None).ConfigureAwait(false);
        }
    }

    // ---------- common ----------

    /// <summary>Version and model from show version ("ArubaOS (MODEL: 7010), Version 8.10.0.7").</summary>
    internal static (string? Version, string? Model) Version(IEnumerable<string> lines)
    {
        string? version = null, model = null;
        foreach (var line in lines)
        {
            if (version is null && VersionLine().Match(line) is { Success: true } v) version = v.Groups[1].Value;
            if (model is null && ModelLine().Match(line) is { Success: true } m) model = m.Groups[1].Value;
        }
        return (version, model);
    }

    /// <summary>
    /// Classification of the encryption from the CLI's details (e.g. "wpa2-psk-aes", "wpa3-sae-aes", "opensystem",
    /// "static-wep", "enhanced-open", "wpa2-aes" with 802.1X). WPA (version 1) or TKIP counts as deprecated; anything not
    /// recognized stays unclassified.
    /// </summary>
    internal static (string? Class, bool? LegacyWpa) Security(params string?[] parts)
    {
        var items = parts.OfType<string>().Select(p => p.Trim().ToLowerInvariant()).Where(p => p.Length > 0).ToList();
        if (items.Count == 0) return (null, null);
        var text = string.Join(" ", items);
        if (text.Contains("wep", StringComparison.Ordinal)) return ("wep", null);
        if (text.Contains("enhanced-open", StringComparison.Ordinal) || OweWord().IsMatch(text)) return ("enhanced-open", null);
        string? cls = null;
        if (PersonalWord().IsMatch(text)) cls = "personal";
        else if (EnterpriseWord().IsMatch(text)) cls = "enterprise";
        else if (items.All(i => i is "opensystem" or "open" or "none")) return ("open", null);
        if (cls is null) return (null, null);
        return (cls, text.Contains("tkip", StringComparison.Ordinal) || text.Contains("mixed", StringComparison.Ordinal) || WpaOne().IsMatch(text));
    }

    private static string? Server(string? host, string? port) =>
        host is null ? null : port is not null && int.TryParse(port, NumberStyles.None, CultureInfo.InvariantCulture, out var p) && p > 0 ? $"{host}:{p.ToString(CultureInfo.InvariantCulture)}" : host;

    [GeneratedRegex(@"\bVersion ([0-9]+(?:\.[0-9]+)+(?:[-_][0-9A-Za-z.]+){0,4})", RegexOptions.CultureInvariant)]
    private static partial Regex VersionLine();

    [GeneratedRegex(@"MODEL: ?([A-Za-z0-9._-]{1,40})", RegexOptions.CultureInvariant)]
    private static partial Regex ModelLine();

    [GeneratedRegex(@"^\s*Hostname is (\S{1,64})\s*$", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)]
    private static partial Regex HostnameLine();

    /// <summary>"225(indoor)" → "225".</summary>
    [GeneratedRegex(@"\s*\([^)]*\)\s*$", RegexOptions.CultureInvariant)]
    private static partial Regex ModelSuffix();

    [GeneratedRegex(@"(?:^|[^a-z0-9])owe(?:$|[^a-z0-9])", RegexOptions.CultureInvariant)]
    private static partial Regex OweWord();

    [GeneratedRegex(@"psk|sae|mpsk", RegexOptions.CultureInvariant)]
    private static partial Regex PersonalWord();

    [GeneratedRegex(@"wpa|802\.1x|dot1x|eap", RegexOptions.CultureInvariant)]
    private static partial Regex EnterpriseWord();

    /// <summary>"wpa-…" without a digit (WPA version 1), not "wpa2-"/"wpa3-".</summary>
    [GeneratedRegex(@"(?:^|[^a-z0-9])wpa-", RegexOptions.CultureInvariant)]
    private static partial Regex WpaOne();
}
