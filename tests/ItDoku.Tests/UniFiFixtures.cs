using System.Collections.Concurrent;
using System.Text.RegularExpressions;
using ItDoku.Tests.Support;

namespace ItDoku.Tests;

/// <summary>
/// Nachgebauter UniFi-Controller für die Tests: UniFi OS (Pfade unter /proxy/network, Anmeldung /api/auth/login) oder selbst
/// betriebene Network Application (/status, /api/login), Integration-API mit Schlüssel und alte Sitzungs-API. Antworten nach der
/// aus dem Controller gezogenen OpenAPI-Beschreibung (Integration) bzw. verbreiteten Clients (Sitzung), anonymisiert. Die
/// Antworten enthalten bewusst Geheimnisse (Passphrasen, RADIUS-Secrets, Geräteschlüssel, E-Mail, Hash), damit die Tests
/// zeigen, dass keins davon übernommen wird.
/// </summary>
internal sealed partial class UniFiFake(bool unifiOs, string? version = "10.0.162")
{
    public const string Key = "zzzqa-unifi-key-0123456789";
    public const string User = "zzzqa-leser";
    public const string Password = "zzzqa \"Pw\" ö<&>";
    public const string Site = "11111111-2222-4333-8444-555555555555";
    public const string Ap = "aaaaaaaa-0000-4000-8000-000000000001";
    public const string Gw = "aaaaaaaa-0000-4000-8000-000000000002";
    public const string NetLan = "bbbbbbbb-0000-4000-8000-000000000001";
    public const string NetGuest = "bbbbbbbb-0000-4000-8000-000000000002";
    public const string Radius = "cccccccc-0000-4000-8000-000000000001";
    private const string Cookie = "zzzqa.Sitzung-123";
    private const string Csrf = "zzzqa-csrf-456";

    /// <summary>Alle Geheimnisse in den Antworten; keins darf in Daten, Hinweisen oder Audit auftauchen.</summary>
    public static readonly string[] Secrets =
    [
        "ZZZQA-geheim-Integration", "ZZZQA-geheim-WLAN", "ZZZQA-geheim-alt", "ZZZQA-radius-geheim", "zzzqa-authkey", "ZZZQA-wan-geheim",
        "zzzqa@example.invalid", "$6$zzzqahash", "ZZZQA-psk-geheim",
    ];

    public ConcurrentQueue<(string Method, string Path, string Raw)> Requests { get; } = new();

    /// <summary>Pfade (ohne Vorsatz), die mit 404 antworten, z. B. Netze und SSIDs vor Network 10.</summary>
    public HashSet<string> Missing { get; } = new(StringComparer.Ordinal);

    /// <summary>Antwort auf die Anmeldung statt der normalen (z. B. falsches Kennwort).</summary>
    public string? LoginResponse { get; set; }

    /// <summary>Statusseiten antworten nicht wie UniFi (anderes Gerät auf dem Port).</summary>
    public bool NotUniFi { get; set; }

    /// <summary>Gesamtzahl der Geräteliste falsch (zu groß), um endloses Blättern auszuschließen.</summary>
    public bool LyingTotal { get; set; }

    /// <summary>Eigene Antwort je Pfad (ohne Vorsatz, z. B. „stat/admin“) und Abfrage; null heißt die normale Antwort.</summary>
    public Func<string, string, string?>? Override { get; set; }

    private string Prefix => unifiOs ? "/proxy/network" : "";

    public string Respond(string raw)
    {
        var line = raw.Split("\r\n", 2)[0].Split(' ');
        var (method, target) = (line[0], line[1]);
        var path = target.Split('?', 2)[0];
        var query = target.Contains('?') ? target.Split('?', 2)[1] : "";
        Requests.Enqueue((method, path, raw));
        var head = raw.Split("\r\n\r\n", 2)[0];
        bool Header(string name, string value) => head.Split("\r\n").Any(h => h.StartsWith(name + ":", StringComparison.OrdinalIgnoreCase) && h.Contains(value, StringComparison.Ordinal));

        if (NotUniFi) return TestHttpServer.Response(404, "<html>nicht hier</html>", "X: y");
        var status = """{"meta":{"rc":"ok","up":true""" + (version is null ? "" : $",\"server_version\":\"{version}\"") + """},"data":[]}""";
        if (method == "GET" && path == "/status") return unifiOs ? TestHttpServer.Response(404, "<html/>") : TestHttpServer.Response(200, status);
        if (method == "GET" && path == "/proxy/network/status") return unifiOs ? TestHttpServer.Response(200, status) : TestHttpServer.Response(404, "<html/>");

        if (!path.StartsWith(Prefix + "/", StringComparison.Ordinal) && Prefix.Length > 0 && !path.StartsWith("/api/", StringComparison.Ordinal))
            return TestHttpServer.Response(404, "<html/>");
        var rest = Prefix.Length > 0 && path.StartsWith(Prefix, StringComparison.Ordinal) ? path[Prefix.Length..] : path;

        // ---------- Integration ----------
        if (rest.StartsWith("/integration/v1/", StringComparison.Ordinal))
        {
            if (!Header("X-API-KEY", Key))
                return TestHttpServer.Response(401, """{"statusCode":401,"statusName":"UNAUTHORIZED","message":"Missing credentials"}""");
            var p = rest["/integration/v1/".Length..];
            if (Missing.Contains(p)) return TestHttpServer.Response(404, """{"statusCode":404,"statusName":"NOT_FOUND","message":"Not found"}""");
            if (Override?.Invoke(p, query) is { } own) return own;
            return p switch
            {
                "info" => TestHttpServer.Response(200, R("""{"applicationVersion":"@version@"}""")),
                "sites" => Page("""{"id":"11111111-2222-4333-8444-555555555555","internalReference":"default","name":"ZZZQA Zentrale"}"""),
                $"sites/{Site}/devices" => DevicesPage(query),
                $"sites/{Site}/devices/{Ap}" => TestHttpServer.Response(200, R("""
                    {"id":"@Ap@","name":"ZZZQA AP Flur","model":"U7 Pro","macAddress":"02:00:00:00:00:01","ipAddress":"192.0.2.21","state":"ONLINE",
                     "firmwareVersion":"7.0.83","firmwareUpdatable":true,"features":["accessPoint"],
                     "interfaces":{"ports":[],"radios":[{"wlanStandard":"802.11be","frequencyGHz":"2.4","channelWidthMHz":20,"channel":6},
                                                      {"wlanStandard":"802.11be","frequencyGHz":5,"channelWidthMHz":80,"channel":36}]}}
                    """)),
                $"sites/{Site}/devices/{Gw}" => TestHttpServer.Response(200, R("""
                    {"id":"@Gw@","name":"ZZZQA Gateway","model":"UCG Ultra","macAddress":"02:00:00:00:00:02","ipAddress":"192.0.2.1","state":"OFFLINE",
                     "firmwareVersion":"4.1.13","firmwareUpdatable":false,"features":{"switching":{},"gateway":{}}}
                    """)),
                $"sites/{Site}/networks" => Page(
                    R("""{"management":"GATEWAY","id":"@NetLan@","name":"ZZZQA LAN","enabled":true,"vlanId":1,"default":true}"""),
                    R("""{"management":"GATEWAY","id":"@NetGuest@","name":"ZZZQA Gast","enabled":true,"vlanId":30,"default":false}""")),
                $"sites/{Site}/networks/{NetLan}" => TestHttpServer.Response(200, R("""{"id":"@NetLan@","name":"ZZZQA LAN","ipv4Configuration":{"hostIpAddress":"192.0.2.1","prefixLength":24}}""")),
                $"sites/{Site}/networks/{NetGuest}" => TestHttpServer.Response(200, R("""{"id":"@NetGuest@","name":"ZZZQA Gast","ipv4Configuration":{"hostIpAddress":"198.51.100.1","prefixLength":24}}""")),
                $"sites/{Site}/radius/profiles" => Page(R("""{"id":"@Radius@","name":"ZZZQA NPS","authServers":[{"ip":"192.0.2.10","port":1812,"secret":"ZZZQA-radius-geheim"}]}""")),
                $"sites/{Site}/wifi/broadcasts" => Page(
                    // Die Liste enthält laut Spezifikation keine Passphrase; hier trotzdem, um die Feldauswahl zu prüfen.
                    """{"type":"STANDARD","id":"dddddddd-0000-4000-8000-000000000001","name":"ZZZQA Büro","enabled":true,"network":{"type":"NATIVE"},"securityConfiguration":{"type":"WPA2_PERSONAL","passphrase":"ZZZQA-geheim-Integration","presharedKeys":[{"passphrase":"ZZZQA-psk-geheim"}]},"broadcastingFrequenciesGHz":[2.4,5],"hideName":false,"clientIsolationEnabled":false}""",
                    R("""{"type":"STANDARD","id":"dddddddd-0000-4000-8000-000000000002","name":"ZZZQA Gast","enabled":true,"network":{"type":"SPECIFIC","networkId":"@NetGuest@"},"securityConfiguration":{"type":"OPEN"},"broadcastingFrequenciesGHz":["5"],"hotspotConfiguration":{"type":"CAPTIVE_PORTAL"},"clientIsolationEnabled":true}"""),
                    R("""{"type":"STANDARD","id":"dddddddd-0000-4000-8000-000000000003","name":"ZZZQA Radius","enabled":true,"network":{"type":"SPECIFIC","networkId":"@NetLan@"},"securityConfiguration":{"type":"WPA2_ENTERPRISE","radiusConfiguration":{"profileId":"@Radius@"}},"hideName":true}""")),
                _ => TestHttpServer.Response(404, """{"statusCode":404,"message":"Not found"}"""),
            };
        }

        // ---------- Sitzung ----------
        if (method == "POST" && path == (unifiOs ? "/api/auth/login" : "/api/login"))
        {
            if (LoginResponse is not null) return LoginResponse;
            var body = raw.Split("\r\n\r\n", 2)[1];
            using var doc = System.Text.Json.JsonDocument.Parse(body);
            if (doc.RootElement.GetProperty("username").GetString() != User || doc.RootElement.GetProperty("password").GetString() != Password)
                return unifiOs
                    ? TestHttpServer.Response(401, """{"code":"AUTHENTICATION_FAILED_INVALID_CREDENTIALS","message":"Invalid username or password"}""")
                    : TestHttpServer.Response(400, """{"meta":{"rc":"error","msg":"api.err.Invalid"},"data":[]}""");
            return unifiOs
                ? TestHttpServer.Response(200, """{"username":"zzzqa-leser"}""", $"Set-Cookie: TOKEN={Cookie}; path=/; samesite=strict; secure; httponly", $"X-CSRF-Token: {Csrf}")
                : TestHttpServer.Response(200, """{"meta":{"rc":"ok"},"data":[]}""", $"Set-Cookie: unifises={Cookie}; Path=/; Secure; HttpOnly", $"Set-Cookie: csrf_token={Csrf}; Path=/; Secure");
        }
        if (method == "POST" && path == (unifiOs ? "/api/auth/logout" : "/api/logout"))
            return Header("X-CSRF-Token", Csrf) ? TestHttpServer.Response(200, "{}") : TestHttpServer.Response(403, "{}");
        if (method == "GET" && rest.StartsWith("/api/", StringComparison.Ordinal))
        {
            if (!Header("Cookie", Cookie)) return TestHttpServer.Response(401, """{"meta":{"rc":"error","msg":"api.err.LoginRequired"},"data":[]}""");
            var p = rest["/api/".Length..];
            if (Missing.Contains(p)) return TestHttpServer.Response(404, "<html/>");
            if (Override?.Invoke(p, query) is { } own) return own;
            return p switch
            {
                "self/sites" => Data("""{"_id":"zzzqa1","name":"default","desc":"ZZZQA Zentrale","role":"readonly"}"""),
                "s/default/stat/sysinfo" => Data("""{"version":"8.6.9","hostname":"zzzqa-unifi"}""".Replace("8.6.9", version ?? "8.6.9")),
                "s/default/stat/device" => Data(
                    """{"name":"ZZZQA AP Flur","model":"U7PG2","type":"uap","mac":"02:00:00:00:00:01","ip":"192.0.2.21","version":"6.6.77","serial":"ZZZQA0001","state":1,"upgradable":true,"x_authkey":"zzzqa-authkey","radio_table":[{"radio":"ng","channel":6,"ht":"20"},{"radio":"na","channel":"36","ht":80}]}""",
                    """{"name":"ZZZQA Switch","model":"US8P60","type":"usw","mac":"02:00:00:00:00:03","ip":"192.0.2.22","version":"7.1.26","state":0,"upgradable":false}"""),
                "s/default/rest/networkconf" => Data(
                    """{"_id":"n1","name":"ZZZQA LAN","purpose":"corporate","ip_subnet":"192.0.2.1/24","vlan_enabled":false,"enabled":true,"dhcpd_enabled":true}""",
                    """{"_id":"n2","name":"ZZZQA Gast","purpose":"guest","ip_subnet":"198.51.100.1/24","vlan_enabled":true,"vlan":"30","enabled":true,"dhcpd_enabled":true}""",
                    """{"_id":"n3","name":"WAN","purpose":"wan","x_wan_password":"ZZZQA-wan-geheim","enabled":true}"""),
                "s/default/rest/radiusprofile" => Data(
                    """{"_id":"r1","name":"ZZZQA NPS","auth_servers":[{"ip":"192.0.2.10","port":1812,"x_secret":"ZZZQA-radius-geheim"}],"acct_servers":[{"ip":"192.0.2.10","port":1813,"x_secret":"ZZZQA-radius-geheim"}]}"""),
                "s/default/rest/wlanconf" => Data(
                    """{"name":"ZZZQA Büro","security":"wpapsk","wpa_mode":"wpa2","wpa_enc":"ccmp","x_passphrase":"ZZZQA-geheim-WLAN","networkconf_id":"n1","enabled":true,"wlan_bands":["2g","5g"]}""",
                    """{"name":"ZZZQA Gast","security":"open","is_guest":true,"networkconf_id":"n2","enabled":true,"wlan_band":"both"}""",
                    """{"name":"ZZZQA Alt","security":"wpapsk","wpa_mode":"auto","wpa_enc":"tkip","x_passphrase":"ZZZQA-geheim-alt","enabled":true}""",
                    """{"name":"ZZZQA Radius","security":"wpaeap","wpa_mode":"wpa2","radiusprofile_id":"r1","enabled":false,"hide_ssid":true}"""),
                "stat/admin" => Data("""{"name":"zzzqa-admin","email":"zzzqa@example.invalid","is_super":true,"x_shadow":"$6$zzzqahash"}"""),
                _ => TestHttpServer.Response(404, "<html/>"),
            };
        }
        return TestHttpServer.Response(404, "<html/>");
    }


    /// <summary>Platzhalter @Name@ in den Antworten (statt Interpolation: JSON hat zu viele geschweifte Klammern).</summary>
    private string R(string json) => json
        .Replace("@Ap@", Ap).Replace("@Gw@", Gw).Replace("@Site@", Site).Replace("@NetLan@", NetLan).Replace("@NetGuest@", NetGuest)
        .Replace("@Radius@", Radius).Replace("@version@", version);

    private static string Page(params string[] items) =>
        TestHttpServer.Response(200, $"{{\"offset\":0,\"limit\":200,\"count\":{items.Length},\"totalCount\":{items.Length},\"data\":[{string.Join(",", items)}]}}");

    private string DevicesPage(string query)
    {
        var offset = int.Parse(OffsetValue().Match(query).Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture);
        string[] all =
        [
            R("""{"id":"@Ap@","name":"ZZZQA AP Flur","model":"U7 Pro","macAddress":"02:00:00:00:00:01","ipAddress":"192.0.2.21","state":"ONLINE","features":["accessPoint"]}"""),
            R("""{"id":"@Gw@","name":"ZZZQA Gateway","model":"UCG Ultra","macAddress":"02:00:00:00:00:02","ipAddress":"192.0.2.1","state":"OFFLINE","features":{"switching":{},"gateway":{}}}"""),
        ];
        // Mit falscher Gesamtzahl liefert jede Seite ein Gerät, danach leere Seiten.
        var items = LyingTotal ? all.Skip(offset).Take(1).ToArray() : all;
        return TestHttpServer.Response(200, $"{{\"offset\":{offset},\"limit\":200,\"count\":{items.Length},\"totalCount\":{(LyingTotal ? 999 : all.Length)},\"data\":[{string.Join(",", items)}]}}");
    }

    private static string Data(params string[] items) => TestHttpServer.Response(200, "{\"meta\":{\"rc\":\"ok\"},\"data\":[" + string.Join(",", items) + "]}");

    [GeneratedRegex(@"offset=(\d+)")]
    private static partial Regex OffsetValue();
}
