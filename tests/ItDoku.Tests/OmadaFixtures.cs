using System.Collections.Concurrent;
using System.Text.Json;
using System.Text.RegularExpressions;
using ItDoku.Tests.Support;

namespace ItDoku.Tests;

/// <summary>
/// Nachgebauter Omada-Controller für die Tests: /api/info ohne Anmeldung, Token für Client-ID und Secret, API-Schlüssel als
/// „Bearer“ und die Lesepfade der Open API. Antworten nach der Spezifikation „Omada Open API“ des Herstellers, anonymisiert.
/// Die Antworten enthalten bewusst Geheimnisse (RADIUS-Secrets, WLAN-Kennwort, E-Mail), damit die Tests zeigen, dass keins
/// davon übernommen wird.
/// </summary>
internal sealed partial class OmadaFake(string? version = "6.4.0.12")
{
    public const string Id = "0a1b2c3d4e5f60718293a4b5c6d7e8f9";
    public const string Key = "AK-zzzqa0123456789abcdef";
    public const string ClientId = "zzzqaclient0001";
    public const string ClientSecret = "zzzqa-Secret\"/+:x";
    public const string Site = "aaaaaaaaaaaaaaaaaaaaaaa1";
    public const string WlanGroup = "bbbbbbbbbbbbbbbbbbbbbbb1";

    /// <summary>Alle Geheimnisse in den Antworten; keins darf in Daten, Hinweisen, Dokument oder Audit auftauchen.</summary>
    public static readonly string[] Secrets =
    [
        "ZZZQA-radius-geheim", "ZZZQA-acct-geheim", "ZZZQA-coa-geheim", "ZZZQA-builtin-geheim", "ZZZQA-geheim-WLAN", "zzzqa@example.invalid",
    ];

    public ConcurrentQueue<(string Method, string Path, string Query, string Raw)> Requests { get; } = new();

    /// <summary>/api/info antwortet nicht wie Omada (anderes Gerät oder ein Controller, der sie nicht beantwortet).</summary>
    public bool NoInfo { get; set; }

    /// <summary>Älterer Controller: Pfade unter /openapi/v2 gibt es nicht.</summary>
    public bool NoV2 { get; set; }

    /// <summary>Antwort auf jeden Pfad unter /openapi/v2 (anderes Fehlerbild als 404); null heißt die normale Antwort.</summary>
    public string? V2Response { get; set; }

    /// <summary>Gesamtzahl der Geräteliste falsch (zu groß): Jede Seite liefert ein Gerät, danach leere Seiten.</summary>
    public bool LyingTotal { get; set; }

    /// <summary>Die nächste Anfrage mit Token bzw. Schlüssel nach der Siteliste meldet „Token abgelaufen“.</summary>
    public bool ExpireOnce { get; set; }

    /// <summary>Eigene Antwort je Pfad (nach der Omada-ID, z. B. „sites“) und Abfrage; null heißt die normale Antwort.</summary>
    public Func<string, string, string?>? Override { get; set; }

    private int _tokens;
    private string Token => $"AT-zzzqa-token-{_tokens}";

    /// <summary>Alle Antworten dieses Laufs (Gegenprobe: Die Geheimnisse waren wirklich darin).</summary>
    public ConcurrentQueue<string> Responses { get; } = new();

    public string Respond(string raw)
    {
        var response = RespondCore(raw);
        Responses.Enqueue(response);
        return response;
    }

    private string RespondCore(string raw)
    {
        var line = raw.Split("\r\n", 2)[0].Split(' ');
        var (method, target) = (line[0], line[1]);
        var path = target.Split('?', 2)[0];
        var query = target.Contains('?') ? target.Split('?', 2)[1] : "";
        Requests.Enqueue((method, path, query, raw));
        var head = raw.Split("\r\n\r\n", 2)[0];
        string? Auth() => head.Split("\r\n").FirstOrDefault(h => h.StartsWith("Authorization:", StringComparison.OrdinalIgnoreCase))?["Authorization:".Length..].Trim();

        if (method == "GET" && path == "/api/info")
            return NoInfo
                ? TestHttpServer.Response(404, "<html>nicht hier</html>")
                : Ok("""{"controllerVer":@ver@,"apiVer":"3","configured":true,"type":1,"supportApp":true,"omadacId":"@Id@","registeredRoot":true}"""
                    .Replace("@ver@", version is null ? "null" : $"\"{version}\""));

        if (method == "POST" && path == "/openapi/authorize/token")
        {
            using var doc = JsonDocument.Parse(raw.Split("\r\n\r\n", 2)[1]);
            var r = doc.RootElement;
            if (r.GetProperty("omadacId").GetString() != Id) return TestHttpServer.Response(200, """{"errorCode":-7131,"msg":"Controller ID not exist."}""");
            if (r.GetProperty("client_id").GetString() != ClientId || r.GetProperty("client_secret").GetString() != ClientSecret)
                return TestHttpServer.Response(200, """{"errorCode":-44106,"msg":"The client id or client secret is invalid."}""");
            _tokens++;
            return Ok($$"""{"accessToken":"{{Token}}","tokenType":"bearer","expiresIn":7200,"refreshToken":"RT-zzzqa-refresh"}""");
        }

        if (method != "GET" || !path.StartsWith("/openapi/", StringComparison.Ordinal)) return TestHttpServer.Response(404, "{}");
        var auth = Auth();
        var keyAuth = auth == "Bearer " + Key;
        if (!keyAuth && auth != "AccessToken=" + Token)
            return TestHttpServer.Response(200, """{"errorCode":-44113,"msg":"The access token is Invalid."}""");
        var parts = path.Split('/', 5); // "", "openapi", "v1", id, rest
        if (parts.Length < 5) return TestHttpServer.Response(404, "{}");
        var (api, id, rest) = (parts[2], parts[3], parts[4]);
        if (id != Id) return TestHttpServer.Response(200, """{"errorCode":-7131,"msg":"Controller ID not exist."}""");
        if (api == "v2" && NoV2) return TestHttpServer.Response(404, """{"errorCode":-1,"msg":"Not Found"}""");
        if (api == "v2" && V2Response is { } v2) return v2;
        if (rest != "sites" && ExpireOnce)
        {
            ExpireOnce = false;
            return TestHttpServer.Response(200, """{"errorCode":-44112,"msg":"The access token has expired."}""");
        }
        if (Override?.Invoke(rest, query) is { } own) return own;
        return (api, rest) switch
        {
            ("v1", "sites") => Page("""{"siteId":"@Site@","name":"ZZZQA Zentrale","region":"Germany","timeZone":"UTC","scenario":"Office","type":0,"primary":true}"""),
            ("v1", "system/setting/controller-status") => Ok("""
                {"name":"zzzqa-omada","macAddress":"02-00-00-00-00-10","controllerVersion":"6.4.0.12","category":"local","model":"OC200",
                 "firmwareVersion":"2.18.1","sn":"ZZZQA-SN-0001","controllerType":10}
                """),
            ("v1", $"sites/{Site}/devices") => DevicesPage(query),
            ("v2" or "v1", $"sites/{Site}/lan-networks") => Page(
                """{"id":"n1","name":"ZZZQA LAN","purpose":1,"vlanType":0,"vlan":1,"gatewaySubnet":"192.0.2.1/24","dhcpSettingsVO":{"enable":true,"priDns":"192.0.2.53"}}""",
                """{"id":"n2","name":"ZZZQA Gast","purpose":1,"vlanType":0,"vlan":30,"gatewaySubnet":"198.51.100.1/24","dhcpSettingsVO":{"enable":true}}""",
                """{"id":"n3","name":"ZZZQA Kameras","purpose":0,"vlanType":1,"vlans":"40-41"}"""),
            ("v1", $"sites/{Site}/profiles/radius") => Ok("""
                [{"radiusProfileId":"r1","name":"ZZZQA NPS","authServer":[{"radiusServerIp":"192.0.2.10","radiusPort":1812,"radiusPwd":"ZZZQA-radius-geheim"}],
                  "radiusAccountingEnable":true,"acctServer":[{"accountingServerIp":"192.0.2.10","accountingServerPort":1813,"accountingServerPwd":"ZZZQA-acct-geheim"}],
                  "coaEnable":true,"coaPassword":"ZZZQA-coa-geheim","builtInServer":false},
                 {"radiusProfileId":"r2","name":"ZZZQA Intern","builtInServer":true,"serverEnable":true,"builtInServerSecret":"ZZZQA-builtin-geheim"}]
                """),
            ("v2", $"sites/{Site}/wireless-network/ssids") => Page(Ssids),
            ("v1", $"sites/{Site}/wireless-network/wlans") => Ok("""[{"wlanId":"@Wlan@","id":"@Wlan@","name":"Default","primary":true,"site":"@Site@"}]"""),
            ("v1", $"sites/{Site}/wireless-network/wlans/{WlanGroup}/ssids") => Page(Ssids),
            // Laut Spezifikation nur im Verfahren „Authorization Code“, nicht mit Client-ID und Secret.
            ("v1", "users") => keyAuth
                ? Page("""{"id":"u1","type":0,"roleId":"r1","roleName":"Master Administrator","name":"zzzqa-admin","email":"zzzqa@example.invalid","allSite":true}""")
                : TestHttpServer.Response(200, """{"errorCode":-44118,"msg":"This interface only supports the authorization code mode, not the client mode."}"""),
            _ => TestHttpServer.Response(404, """{"errorCode":-1,"msg":"Not Found"}"""),
        };
    }

    // Die Liste enthält laut Spezifikation kein Kennwort; hier trotzdem, um die Feldauswahl zu prüfen.
    private static readonly string[] Ssids =
    [
        """{"id":"s1","ssidId":"s1","name":"ZZZQA Büro","description":true,"band":3,"guestNetEnable":false,"security":3,"broadcast":true,"vlanEnable":false,"pskSetting":{"securityKey":"ZZZQA-geheim-WLAN","versionPsk":2}}""",
        """{"id":"s2","ssidId":"s2","name":"ZZZQA Gast","description":true,"band":2,"guestNetEnable":true,"security":0,"broadcast":true,"vlanEnable":true,"vlanId":30}""",
        """{"id":"s3","ssidId":"s3","name":"ZZZQA Radius","description":false,"band":7,"guestNetEnable":false,"security":2,"broadcast":false,"vlanEnable":false}""",
    ];

    internal static string Ok(string result) =>
        TestHttpServer.Response(200, $"{{\"errorCode\":0,\"msg\":\"Success.\",\"result\":{R(result)}}}");

    private static string Page(params string[] items) =>
        Ok($"{{\"totalRows\":{items.Length},\"currentPage\":1,\"currentSize\":1000,\"data\":[{string.Join(",", items)}]}}");

    /// <summary>Platzhalter @Name@ in den Antworten (statt Interpolation: JSON hat zu viele geschweifte Klammern).</summary>
    private static string R(string json) => json.Replace("@Id@", Id).Replace("@Site@", Site).Replace("@Wlan@", WlanGroup);

    private string DevicesPage(string query)
    {
        var page = int.Parse(PageValue().Match(query).Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture);
        string[] all =
        [
            """{"mac":"02-00-00-00-00-01","name":"ZZZQA AP Flur","type":"ap","model":"EAP245(EU) v3.0","ip":"192.0.2.21","status":1,"detailStatus":14,"firmwareVersion":"5.1.0","sn":"ZZZQA0001"}""",
            """{"mac":"02-00-00-00-00-02","name":"ZZZQA Switch","type":"switch","model":"TL-SG2210P v3.20","ip":"192.0.2.22","status":0,"detailStatus":0,"firmwareVersion":"3.20.1"}""",
            """{"mac":"02-00-00-00-00-03","name":"ZZZQA Router","type":"gateway","model":"ER605 v2.0","ip":"192.0.2.1","status":2,"detailStatus":20}""",
        ];
        var items = LyingTotal ? all.Skip(page - 1).Take(1).ToArray() : all;
        return Ok($"{{\"totalRows\":{(LyingTotal ? 9999 : all.Length)},\"currentPage\":{page},\"currentSize\":1000,\"data\":[{string.Join(",", items)}]}}");
    }

    [GeneratedRegex(@"(?:^|&)page=(\d+)")]
    private static partial Regex PageValue();
}
