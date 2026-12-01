using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using ItDoku.Collectors.Engine;
using ItDoku.Transports.Http;
using static ItDoku.Collectors.Wlan.WlanData;

namespace ItDoku.Collectors.Wlan;

/// <summary>
/// HPE Aruba ins gemeinsame Modell, nur über Show-Befehle der Freigabeliste. AOS 8 (Mobility Conductor bzw. Controller):
/// Version, Controller, APs aus der AP-Datenbank, SSIDs, VLANs, RADIUS-Server und Verwaltungskonten (nur Name und Rolle).
/// Instant (virtueller Controller): Version, APs und Netze (SSIDs); RADIUS-Server, VLANs und Konten gibt die REST-API von
/// Instant nur mit der Konfiguration heraus, die ITDoku nicht liest. Übernommen werden nur benannte Spalten (Kennwort- und
/// Schlüsselspalten nie). Spaltennamen nach den Handbüchern und verbreiteten Clients; an einem echten Gerät ist nichts geprüft.
/// </summary>
internal static partial class ArubaReader
{
    // ---------- AOS 8 ----------

    public static async Task ReadAos8Async(CollectContext ctx, SafeArubaOs8Api api, WlanData data, CancellationToken ct)
    {
        SetText(data.System, "controller", "ArubaOS 8 (Mobility Controller)");
        SetText(data.System, "api", "REST-API (Benutzer und Kennwort, nur Show-Befehle)");
        ctx.Step("Anmelden");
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

            await ctx.SectionAsync("Version lesen", async () =>
            {
                if (await Show("show version", "Version").ConfigureAwait(false) is not { } r) return;
                var (version, model) = Version(ArubaTables.Aos8Lines(r));
                SetText(data.System, "version", version);
                if (model is not null) SetText(data.System, "controller", $"ArubaOS 8 (Mobility Controller {model})");
            }).ConfigureAwait(false);

            await ctx.SectionAsync("Hostname lesen", async () =>
            {
                if (await Show("show hostname", "Hostname").ConfigureAwait(false) is not { } r) return;
                SetText(data.System, "hostname", ArubaTables.Aos8Lines(r).Select(l => HostnameLine().Match(l)).FirstOrDefault(m => m.Success)?.Groups[1].Value);
            }).ConfigureAwait(false);

            await ctx.SectionAsync("Controller lesen", async () =>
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

            await ctx.SectionAsync("Access Points lesen", async () =>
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
                    // „Up 3d:4h:5m:6s“ bzw. „Down“
                    SetBool(row, "connected", status?.Split(' ')[0].ToLowerInvariant() switch { "up" => true, "down" => false, _ => null });
                    Add(data.Devices, row);
                    if (a["Group"] is { } g) groups.Add(g);
                }
                foreach (var g in groups)
                {
                    var site = new JsonObject();
                    SetText(site, "name", g);
                    SetText(site, "reference", "AP-Gruppe");
                    Add(data.Sites, site);
                }
            }).ConfigureAwait(false);

            await ctx.SectionAsync("SSIDs lesen", async () =>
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

            await ctx.SectionAsync("VLANs lesen", async () =>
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

            await ctx.SectionAsync("RADIUS-Server lesen", async () =>
            {
                if (await Show("show aaa authentication-server radius", "RADIUS-Server").ConfigureAwait(false) is not { } r) return;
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

            await ctx.SectionAsync("Verwaltungskonten lesen", async () =>
            {
                if (await Show("show mgmt-user", "Verwaltungskonten").ConfigureAwait(false) is not { } r) return;
                var admins = new JsonArray();
                // Nur Name und Rolle: die Kennwortspalte (PASSWD) wird nie gelesen.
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
                ctx.Output.Warnings.Add($"Aruba: {string.Join(", ", missing)} nicht lesbar (Konto ohne Rechte für diese Show-Befehle?)");
        }
        finally
        {
            await api.LogoutAsync(CancellationToken.None).ConfigureAwait(false);
        }
    }

    /// <summary>Tabelle mit diesen Spalten; fehlt sie, ist das Format unbekannt (Meldung im Abschnitt statt stiller Lücke).</summary>
    private static List<ArubaTables.Row> Need(JsonElement root, string command, params string[] columns) =>
        ArubaTables.Aos8(root, columns) ?? throw new IOException($"Aruba: {command}: keine Tabelle mit den Spalten {string.Join(", ", columns)} (unbekanntes Format)");

    // ---------- Instant ----------

    public static async Task ReadInstantAsync(CollectContext ctx, SafeArubaInstantApi api, WlanData data, CancellationToken ct)
    {
        SetText(data.System, "controller", "Aruba Instant (virtueller Controller)");
        SetText(data.System, "api", "REST-API (Benutzer und Kennwort, nur Show-Befehle)");
        ctx.Step("REST-API erkennen (ohne Zugangsdaten)");
        await api.DetectAsync(ct).ConfigureAwait(false);
        ctx.Step("Anmelden");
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
                                  ?? throw new IOException($"Aruba Instant: {command}: keine Tabelle mit den Spalten {string.Join(", ", columns)} (unbekanntes Format)");
                unreadable += bad;
                return rows;
            }

            await ctx.SectionAsync("Version lesen", async () =>
            {
                if (await api.ShowAsync("show version", ct).ConfigureAwait(false) is not { } output)
                {
                    missing.Add("Version");
                    return;
                }
                var (version, model) = Version(output.Split('\n'));
                SetText(data.System, "version", version);
                if (model is not null) SetText(data.System, "controller", $"Aruba Instant (virtueller Controller, AP {model})");
            }).ConfigureAwait(false);

            await ctx.SectionAsync("Access Points lesen", async () =>
            {
                foreach (var a in await Table("show aps", "Access Points", "Name", "IP Address").ConfigureAwait(false) ?? [])
                {
                    var row = new JsonObject();
                    SetText(row, "name", a["Name"]);
                    var ip = a["IP Address"];
                    // Ein Stern hinter der Adresse kennzeichnet den Conductor-AP (virtueller Controller).
                    var conductor = ip?.EndsWith('*') == true;
                    SetText(row, "ip", ip?.TrimEnd('*'));
                    SetText(row, "type", conductor ? "Access Point (Conductor)" : "Access Point");
                    SetText(row, "model", a["Type"] is { } type ? ModelSuffix().Replace(type, "") : null);
                    SetText(row, "serial", a["Serial #|Serial"]);
                    SetText(row, "state", a["Mode"]);
                    Add(data.Devices, row);
                }
            }).ConfigureAwait(false);

            await ctx.SectionAsync("Netze (SSIDs) lesen", async () =>
            {
                foreach (var n in await Table("show network", "Netze (SSIDs)", "ESSID").ConfigureAwait(false) ?? [])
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

            if (missing.Count > 0) ctx.Output.Warnings.Add($"Aruba Instant: {string.Join(", ", missing)} nicht lesbar (Befehl am Controller unbekannt oder Konto ohne Rechte)");
            if (unreadable > 0)
                ctx.Output.Warnings.Add($"Aruba Instant: {unreadable.ToString(CultureInfo.InvariantCulture)} Tabellenzeile(n) nicht lesbar (Spalten verschoben), nicht übernommen");
        }
        finally
        {
            await api.LogoutAsync(CancellationToken.None).ConfigureAwait(false);
        }
    }

    // ---------- gemeinsam ----------

    /// <summary>Version und Modell aus show version („ArubaOS (MODEL: 7010), Version 8.10.0.7“).</summary>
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
    /// Einordnung der Verschlüsselung aus den Angaben der CLI (z. B. „wpa2-psk-aes“, „wpa3-sae-aes“, „opensystem“, „static-wep“,
    /// „enhanced-open“, „wpa2-aes“ mit 802.1X). WPA (Version 1) bzw. TKIP gilt als veraltet; nicht Erkanntes bleibt ohne Einordnung.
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

    private static void SetVlan(JsonObject row, string? vlan)
    {
        if (vlan is null) return;
        if (long.TryParse(vlan, NumberStyles.None, CultureInfo.InvariantCulture, out var n)) SetNumber(row, "vlan", n);
        else SetText(row, "vlan", vlan);
    }

    private static string? Server(string? host, string? port) =>
        host is null ? null : port is not null && int.TryParse(port, NumberStyles.None, CultureInfo.InvariantCulture, out var p) && p > 0 ? $"{host}:{p.ToString(CultureInfo.InvariantCulture)}" : host;

    [GeneratedRegex(@"\bVersion ([0-9]+(?:\.[0-9]+)+(?:[-_][0-9A-Za-z.]+){0,4})", RegexOptions.CultureInvariant)]
    private static partial Regex VersionLine();

    [GeneratedRegex(@"MODEL: ?([A-Za-z0-9._-]{1,40})", RegexOptions.CultureInvariant)]
    private static partial Regex ModelLine();

    [GeneratedRegex(@"^\s*Hostname is (\S{1,64})\s*$", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)]
    private static partial Regex HostnameLine();

    /// <summary>„225(indoor)“ → „225“.</summary>
    [GeneratedRegex(@"\s*\([^)]*\)\s*$", RegexOptions.CultureInvariant)]
    private static partial Regex ModelSuffix();

    [GeneratedRegex(@"(?:^|[^a-z0-9])owe(?:$|[^a-z0-9])", RegexOptions.CultureInvariant)]
    private static partial Regex OweWord();

    [GeneratedRegex(@"psk|sae|mpsk", RegexOptions.CultureInvariant)]
    private static partial Regex PersonalWord();

    [GeneratedRegex(@"wpa|802\.1x|dot1x|eap", RegexOptions.CultureInvariant)]
    private static partial Regex EnterpriseWord();

    /// <summary>„wpa-…“ ohne Ziffer (WPA Version 1), nicht „wpa2-“/„wpa3-“.</summary>
    [GeneratedRegex(@"(?:^|[^a-z0-9])wpa-", RegexOptions.CultureInvariant)]
    private static partial Regex WpaOne();
}
