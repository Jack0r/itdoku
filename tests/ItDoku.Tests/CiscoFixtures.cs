using System.Collections.Concurrent;
using System.Text;
using ItDoku.Tests.Support;

namespace ItDoku.Tests;

/// <summary>
/// Nachgebauter Cisco Catalyst 9800 (RESTCONF an 443): Basic bei jeder Anfrage, Antworten als YANG-JSON (RFC 7951) nach den
/// Modellen von IOS-XE 17.15.1; anonymisiert. Er beachtet „fields“ bewusst nicht und schickt PSK, WEP-Schlüssel, MPSK und
/// Kennwort-Hashes mit, damit die Tests zeigen, dass der Leser nur benannte Felder übernimmt.
/// </summary>
internal sealed class CiscoFake
{
    public const string User = "zzzqa-ro";
    public const string Password = "ZZZQA-Cisco:\"Kennwort&";

    public static readonly string[] Secrets = ["ZZZQA-psk-geheim", "ZZZQA-wep-geheim", "ZZZQA-mpsk-geheim", "ZZZQA-hash-geheim", "ZZZQA-secret-geheim"];

    public ConcurrentQueue<(string Method, string Path, string Query, string Raw)> Requests { get; } = new();
    public ConcurrentQueue<string> Responses { get; } = new();

    /// <summary>Eigene Antwort je letztem Pfadstück (z. B. „capwap-data“); null heißt die normale Antwort.</summary>
    public Func<string, string?>? Override { get; set; }

    /// <summary>Ab der wievielten Anfrage (1 = erste) das Konto mit 401 abgelehnt wird; 0 = nie.</summary>
    public int RejectFrom { get; set; }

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
        string? Header(string name) => head.Split("\r\n").FirstOrDefault(h => h.StartsWith(name + ":", StringComparison.OrdinalIgnoreCase))?[(name.Length + 1)..].Trim();

        var basic = "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes($"{User}:{Password}"));
        if (Header("Authorization") != basic || (RejectFrom > 0 && Requests.Count >= RejectFrom))
            return Json(401, """{"ietf-restconf:errors":{"error":[{"error-type":"protocol","error-tag":"access-denied"}]}}""");
        if (method != "GET" || !path.StartsWith("/restconf/data/", StringComparison.Ordinal)) return TestHttpServer.Response(404, "<html>nicht hier</html>");
        var last = path.Split('/')[^1];
        if (Override?.Invoke(last) is { } own) return own;
        return last switch
        {
            "device-hardware" => Json(200, """
                {"Cisco-IOS-XE-device-hardware-oper:device-hardware":{
                  "device-inventory":[
                    {"hw-type":"hw-type-chassis","hw-dev-index":0,"version":"V02","part-number":"C9800-40-K9","serial-number":"ZZZQA9800SN",
                     "hw-description":"Cisco Catalyst 9800-40 Wireless Controller","dev-name":"Chassis","hw-class":"hw-class-chassis"},
                    {"hw-type":"hw-type-pem","hw-dev-index":0,"part-number":"C9800-AC-750W","serial-number":"ZZZQAPEM1","hw-description":"AC Power Supply"}],
                  "device-system-data":{"boot-time":"2026-11-01T08:00:00+00:00",
                    "software-version":"Cisco IOS Software [Dublin], C9800 Software (C9800_IOSXE-K9), Version 17.12.3, RELEASE SOFTWARE (fc7)\nTechnical Support: http://www.cisco.com/techsupport",
                    "rommon-version":"17.3(1r)","last-reboot-reason":"reload"}}}
                """),
            "hostname" => Json(200, """{"Cisco-IOS-XE-native:hostname":"zzzqa-wlc01"}"""),
            "username" => Json(200, """
                {"Cisco-IOS-XE-native:username":[
                  {"name":"zzzqa-admin","privilege":15,"secret":{"encryption":"9","secret":"ZZZQA-secret-geheim"}},
                  {"name":"zzzqa-ro","password":{"encryption":"0","password":"ZZZQA-hash-geheim"}}]}
                """),
            "radio-oper-data" => Json(200, """
                {"Cisco-IOS-XE-wireless-access-point-oper:radio-oper-data":[
                  {"wtp-mac":"02:00:00:00:10:01","radio-slot-id":1,"slot-id":1,"radio-type":"radio-80211a","admin-state":"enabled","oper-state":"radio-up",
                   "current-active-band":"dot11-5-ghz-band","phy-ht-cfg":{"cfg-data":{"curr-freq":36,"chan-width":40}}},
                  {"wtp-mac":"02:00:00:00:10:01","radio-slot-id":0,"slot-id":0,"radio-type":"radio-80211bg","admin-state":"enabled","oper-state":"radio-up",
                   "current-active-band":"dot11-2-dot-4-ghz-band","phy-ht-cfg":{"cfg-data":{"curr-freq":6,"chan-width":20}}},
                  {"wtp-mac":"02:00:00:00:10:0A","radio-slot-id":0,"radio-type":"radio-80211bg","admin-state":"disabled","oper-state":"radio-down",
                   "phy-ht-cfg":{"cfg-data":{"curr-freq":1,"chan-width":7}}}]}
                """),
            "capwap-data" => Json(200, """
                {"Cisco-IOS-XE-wireless-access-point-oper:capwap-data":[
                  {"wtp-mac":"02:00:00:00:10:01","ip-addr":"192.0.2.31","name":"zzzqa-ap-flur",
                   "device-detail":{"static-info":{"board-data":{"wtp-serial-num":"ZZZQAAP0031","wtp-enet-mac":"02:00:00:00:00:31"},"ap-models":{"model":"C9120AXI-E"}},
                                    "wtp-version":{"sw-version":"17.12.3.0"}},
                   "ap-state":{"ap-admin-state":"adminstate-enabled","ap-operation-state":"registered"},
                   "ap-mode-data":{"wtp-mode":"local-mode"},
                   "tag-info":{"site-tag":{"site-tag-name":"ZZZQA-Zentrale","ap-profile":"default-ap-profile"},"policy-tag-info":{"policy-tag-name":"ZZZQA-PT"}},
                   "ap-security-data":{"lsc-cert":"ZZZQA-secret-geheim"}},
                  {"wtp-mac":"02:00:00:00:10:0a","ip-addr":"192.0.2.32","name":"zzzqa-ap-lager",
                   "device-detail":{"static-info":{"board-data":{"wtp-serial-num":"ZZZQAAP0032"},"ap-models":{"model":"AIR-AP1852I-E"}},"wtp-version":{"sw-version":"17.12.3.0"}},
                   "ap-state":{"ap-admin-state":"adminstate-disabled","ap-operation-state":"downloading"},
                   "ap-mode-data":{"wtp-mode":"mode-flex-connect"},
                   "tag-info":{"site-tag":{"site-tag-name":"ZZZQA-Lager"}}}]}
                """),
            "wlan-policies" => Json(200, """
                {"Cisco-IOS-XE-wireless-wlan-cfg:wlan-policies":{"wlan-policy":[
                  {"policy-profile-name":"ZZZQA-PP-Buero","status":true,"interface-name":"10"},
                  {"policy-profile-name":"ZZZQA-PP-Gast","status":true,"interface-name":"ZZZQA-GAST"},
                  {"policy-profile-name":"ZZZQA-PP-Aus"}]}}
                """),
            "policy-list-entries" => Json(200, """
                {"Cisco-IOS-XE-wireless-wlan-cfg:policy-list-entries":{"policy-list-entry":[
                  {"tag-name":"ZZZQA-PT","wlan-policies":{"wlan-policy":[
                    {"wlan-profile-name":"ZZZQA-Corp","policy-profile-name":"ZZZQA-PP-Buero"},
                    {"wlan-profile-name":"ZZZQA-Gast","policy-profile-name":"ZZZQA-PP-Gast"},
                    {"wlan-profile-name":"ZZZQA-Psk","policy-profile-name":"ZZZQA-PP-Buero"}]}},
                  {"tag-name":"ZZZQA-PT2","wlan-policies":{"wlan-policy":[
                    {"wlan-profile-name":"ZZZQA-Psk","policy-profile-name":"ZZZQA-PP-Gast"}]}}]}}
                """),
            // WLANs: Schalter, die dem YANG-Standard entsprechen, fehlen wie bei einer echten Antwort.
            "wlan-cfg-entries" => Json(200, """
                {"Cisco-IOS-XE-wireless-wlan-cfg:wlan-cfg-entries":{"wlan-cfg-entry":[
                  {"profile-name":"ZZZQA-Corp","wlan-id":1,"apf-vap-id-data":{"ssid":"ZZZQA Büro","wlan-status":true}},
                  {"profile-name":"ZZZQA-Psk","wlan-id":2,"apf-vap-id-data":{"ssid":"ZZZQA Lager","wlan-status":true},
                   "wpa1-enabled":true,"wpa1-tkip":true,"auth-key-mgmt-psk":true,"auth-key-mgmt-dot1x":false,"psk":"ZZZQA-psk-geheim","psk-key-type":"aes",
                   "mpsk-enable":true,"mpsk-key":[{"priority":0,"passphrase":"ZZZQA-mpsk-geheim"}]},
                  {"profile-name":"ZZZQA-Gast","wlan-id":3,"apf-vap-id-data":{"ssid":"ZZZQA Gast","wlan-status":true,"broadcast-ssid":false},
                   "wpa2-enabled":false,"auth-key-mgmt-dot1x":false,"webauth-enabled":true},
                  {"profile-name":"ZZZQA-Wep","wlan-id":4,"apf-vap-id-data":{"ssid":"ZZZQA Alt","wlan-status":false},
                   "wep-enabled":true,"wep-key":"ZZZQA-wep-geheim","wpa2-enabled":false},
                  {"profile-name":"ZZZQA-Sae","wlan-id":5,"apf-vap-id-data":{"ssid":"ZZZQA Neu"},
                   "wpa2-enabled":false,"wpa3-enabled":true,"auth-key-mgmt-dot1x":false,"auth-key-mgmt-sae":true,"psk":"ZZZQA-psk-geheim"}]}}
                """),
            "aaa-radius-stats" => Json(200, """
                {"Cisco-IOS-XE-aaa-oper:aaa-radius-stats":[
                  {"group-name":"ZZZQA-ISE","radius-server-ip":"192.0.2.10","auth-port":1812,"acct-port":1813,"authen-access-accepts":42},
                  {"group-name":"ZZZQA-ISE","radius-server-ip":"192.0.2.11","auth-port":1812,"acct-port":0}]}
                """),
            _ => Json(404, """{"ietf-restconf:errors":{"error":[{"error-type":"application","error-tag":"invalid-value","error-message":"uri keypath not found"}]}}"""),
        };
    }

    public static string Json(int status, string body) => TestHttpServer.Response(status, body);
}
