using System.Collections.Concurrent;
using System.Text;
using ItDoku.Tests.Support;

namespace ItDoku.Tests;

/// <summary>
/// Nachgebautes Dell Unity (REST an 443): basicSystemInfo ohne Anmeldung, Anmelden per GET loginSessionInfo mit Basic, danach nur
/// das Cookie „mod_sec_emc“ (Wert mit &amp; und %, wie in Dells Beispiel); Abmelden per POST mit festem Inhalt, Cookie und CSRF-Token.
/// Ohne „X-EMC-REST-CLIENT: true“ antwortet es mit 302. Antworten nach dem Reference Guide 5.4, anonymisiert. Es beachtet „fields“
/// bewusst nicht und schickt Lockvögel mit (SNMP-Community, CHAP-Kennwort, Kennwort-Hash, Texte in health, Kennwort in einer
/// Beschreibung), damit die Tests zeigen, dass der Leser nur benannte Felder übernimmt.
/// </summary>
internal sealed class UnityFake
{
    public const string User = "zzzqa-operator";
    public const string Password = "ZZZQA-Unity:\"Kennwort&";
    public const string Cookie = "value3&1&value1&ZZZQA%2Bsitzung%0A&value2&0123abcd";
    public const string Csrf = "ZZZQAcsrf+Token/0123=";
    public const string Serial = "CKMZZZQA0001";

    public static readonly string[] Secrets = ["ZZZQA-community-geheim", "ZZZQA-chap-geheim", "ZZZQA-hash-geheim", "ZZZQA-health-geheim",
        "ZZZQA-kommentar-geheim", "ZZZQA-echo-geheim"];

    public ConcurrentQueue<(string Method, string Path, string Query, string Raw)> Requests { get; } = new();
    public ConcurrentQueue<string> Responses { get; } = new();

    /// <summary>Eigene Antwort je Typ (z. B. „lun“, auch „basicSystemInfo“, „loginSessionInfo“ und „logout“); null heißt die normale Antwort.</summary>
    public Func<string, string?>? Override { get; set; }

    /// <summary>Ab der wievielten Anfrage (1 = Erkennung) die Sitzung mit 401 abgelehnt wird; 0 = nie.</summary>
    public int RejectFrom { get; set; }

    /// <summary>
    /// Beachtet „fields“ wie ein echtes Unity: nur angefragte Felder (erste Stufe eines Punkt-Pfads) kommen zurück. Zeigt, dass der
    /// Leser kein Feld liest, das er nicht anfragt (sonst bleibt bei einem echten Gerät die Spalte leer).
    /// </summary>
    public bool StrictFields { get; set; }

    /// <summary>Cookie-Wert, den das System ab jetzt erwartet (für erneuerte Cookies).</summary>
    public string Expected { get; set; } = Cookie;

    public string Respond(string raw)
    {
        var response = RespondCore(raw);
        if (StrictFields) response = OnlyRequestedFields(raw, response);
        Responses.Enqueue(response);
        return response;
    }

    private static string OnlyRequestedFields(string raw, string response)
    {
        var target = raw.Split("\r\n", 2)[0].Split(' ')[1];
        var query = target.Contains('?') ? target.Split('?', 2)[1] : "";
        var fields = query.Split('&').FirstOrDefault(p => p.StartsWith("fields=", StringComparison.Ordinal))?["fields=".Length..];
        if (fields is null || !response.StartsWith("HTTP/1.1 200", StringComparison.Ordinal)) return response;
        var top = fields.Split(',').Select(f => f.Split('.')[0]).ToHashSet(StringComparer.Ordinal);
        var root = System.Text.Json.Nodes.JsonNode.Parse(response.Split("\r\n\r\n", 2)[1])!.AsObject();
        if (root["entries"] is not System.Text.Json.Nodes.JsonArray entries) return response;
        foreach (var content in entries.Select(e => e?["content"]).OfType<System.Text.Json.Nodes.JsonObject>())
            foreach (var key in content.Select(p => p.Key).Where(k => !top.Contains(k)).ToList())
                content.Remove(key);
        var head = response.Split("\r\n\r\n", 2)[0].Split("\r\n").Where(h => h.StartsWith("Set-Cookie:", StringComparison.OrdinalIgnoreCase)
            || h.StartsWith("EMC-CSRF-TOKEN:", StringComparison.OrdinalIgnoreCase)).ToArray();
        return TestHttpServer.Response(200, root.ToJsonString(), head);
    }

    private string RespondCore(string raw)
    {
        var line = raw.Split("\r\n", 2)[0].Split(' ');
        var (method, target) = (line[0], line[1]);
        var path = target.Split('?', 2)[0];
        var query = target.Contains('?') ? target.Split('?', 2)[1] : "";
        Requests.Enqueue((method, path, query, raw));
        var parts = raw.Split("\r\n\r\n", 2);
        var head = parts[0];
        var body = parts.Length > 1 ? parts[1] : "";
        string? Header(string name) => head.Split("\r\n").FirstOrDefault(h => h.StartsWith(name + ":", StringComparison.OrdinalIgnoreCase))?[(name.Length + 1)..].Trim();
        if (Header("X-EMC-REST-CLIENT") != "true") return TestHttpServer.Response(302, "", "Location: /index.html");
        var basic = "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes($"{User}:{Password}"));
        var session = Header("Cookie") == "mod_sec_emc=" + Expected;
        if (RejectFrom > 0 && Requests.Count >= RejectFrom) return Error(401, 131149829);

        if (path == "/api/types/basicSystemInfo/instances" && method == "GET")
            return Override?.Invoke("basicSystemInfo") ?? List("""{"id":"0","model":"Unity 480F","name":"zzzqa-unity01","softwareVersion":"5.4.0","apiVersion":"14.0"}""");
        if (path == "/api/types/loginSessionInfo/instances" && method == "GET")
        {
            if (Header("Authorization") != basic) return Error(401, 131149829);
            if (Override?.Invoke("loginSessionInfo") is { } own) return own;
            return TestHttpServer.Response(200, """{"entries":[{"content":{"id":"zzzqa-session-1"}}]}""",
                "Content-Type: application/json", $"EMC-CSRF-TOKEN: {Csrf}", $"Set-Cookie: mod_sec_emc={Cookie}; path=/; secure; HttpOnly");
        }
        if (path == "/api/types/loginSessionInfo/action/logout" && method == "POST")
        {
            if (Override?.Invoke("logout") is { } bye) return bye;
            return session && Header("EMC-CSRF-TOKEN") == Csrf && body == """{"localCleanupOnly":"true"}"""
                ? TestHttpServer.Response(200, "{}", "Content-Type: application/json")
                : Error(401, 131149829);
        }
        if (!session) return Error(401, 131149829);
        if (method != "GET" || !path.StartsWith("/api/types/", StringComparison.Ordinal) || !path.EndsWith("/instances", StringComparison.Ordinal))
            return TestHttpServer.Response(404, "<html>nicht hier</html>");
        var key = path["/api/types/".Length..^"/instances".Length];
        if (Override?.Invoke(key) is { } answer) return answer;
        const string ok = """{"value":5,"descriptionIds":["ALRT_COMPONENT_OK"],"descriptions":["ZZZQA-health-geheim"]}""";
        const string bad = """{"value":20,"descriptionIds":["ALRT_X"],"descriptions":["ZZZQA-health-geheim"]}""";
        return key switch
        {
            "system" => List($$"""
                {"id":"0","name":"zzzqa-unity01","model":"Unity 480F","serialNumber":"{{Serial}}","platform":"Platform2",
                "isAllFlash":true,"health":{{ok}},"snmpCommunity":"ZZZQA-community-geheim"}
                """),
            "installedSoftwareVersion" => List("""{"id":"0","version":"5.4.0","fullVersion":"5.4.0.0.5.094","releaseDate":"2024-01-01T00:00:00.000Z"}"""),
            "storageProcessor" => List($$"""
                {"id":"spa","name":"SP A","model":"ZZZQA-SP","emcSerialNumber":"ZZZQASPA","memorySize":131072,"needsReplacement":false,"health":{{ok}}},
                {"id":"spb","name":"SP B","model":"ZZZQA-SP","emcSerialNumber":"ZZZQASPB","memorySize":131072,"needsReplacement":true,"health":{{bad}}}
                """),
            "dpe" => List($$"""{"id":"dpe","name":"DPE","model":"ZZZQA-DPE","emcSerialNumber":"ZZZQADPE","emcPartNumber":"PN-DPE","health":{{ok}}}"""),
            "dae" => List($$"""{"id":"dae_0_1","name":"DAE 0 1","model":"ZZZQA-DAE","emcSerialNumber":"ZZZQADAE","emcPartNumber":"PN-DAE","health":{{ok}}}"""),
            "disk" => List($$"""
                {"id":"dpe_disk_0","name":"DPE Disk 0","model":"ZZZQA-SSD","size":3840755982336,"tierType":10,"rpm":0,"version":"ZZ01",
                "emcSerialNumber":"ZZZQADISK0","pool":{"id":"pool_1","name":"zzzqa-pool"},"health":{{ok}}}
                """),
            "powerSupply" => List($$"""{"id":"ps_a","name":"SP A Power Supply","model":"ZZZQA-PSU","emcSerialNumber":"ZZZQAPSU","health":{{ok}}}"""),
            "fan" => List($$"""{"id":"fan_a","name":"Cooling Module A0","model":"ZZZQA-FAN","health":{{ok}}}"""),
            "battery" => List($$"""{"id":"bat_a","name":"SP A Battery","model":"ZZZQA-BBU","health":{{ok}}}"""),
            "ioModule" => List($$"""{"id":"iom_a","name":"SP A I/O Module 0","model":"ZZZQA-IOM","health":{{ok}}}"""),
            "pool" => List($$"""
                {"id":"pool_1","name":"zzzqa-pool","raidType":10,"sizeTotal":10995116277760,"sizeUsed":2748779069440,
                "sizeFree":8246337208320,"sizeSubscribed":13194139533312,"health":{{ok}}}
                """),
            "lun" => List($$"""
                {"id":"sv_1","name":"zzzqa-vmfs01","sizeTotal":2199023255552,"sizeAllocated":549755813888,"pool":{"id":"pool_1","name":"zzzqa-pool"},
                "wwn":"60:06:01:60:ZZ:ZZ:QA:01","isThinEnabled":true,"isReplicationDestination":false,"snapSchedule":{"id":"s1","name":"zzzqa-taeglich"},"health":{{ok}}}
                """),
            "host" => List($$"""{"id":"Host_1","name":"zzzqa-esx01","osType":"VMware ESXi 8.0","health":{{ok}}}"""),
            "hostInitiator" => List("""
                {"id":"HostInitiator_1","initiatorId":"iqn.1998-01.com.vmware:zzzqa-esx01","parentHost":{"id":"Host_1","name":"anderer-name"},
                "chapUserName":"zzzqa","chapSecret":"ZZZQA-chap-geheim"}
                """),
            "hostLUN" => List("""{"id":"Host_1_sv_1","hlu":1,"host":{"id":"Host_1","name":"zzzqa-esx01"},"lun":{"id":"sv_1","name":"zzzqa-vmfs01"}}"""),
            "nasServer" => List($$"""
                {"id":"nas_1","name":"zzzqa-nas01","homeSP":{"id":"spa","name":"SP A"},"pool":{"id":"pool_1","name":"zzzqa-pool"},
                "isReplicationDestination":false,"health":{{ok}}}
                """),
            "filesystem" => List($$"""
                {"id":"fs_1","name":"zzzqa-daten","sizeTotal":1099511627776,"sizeUsed":274877906944,"nasServer":{"id":"nas_1","name":"zzzqa-nas01"},
                "pool":{"id":"pool_1","name":"zzzqa-pool"},"health":{{ok}}}
                """),
            "cifsShare" => List("""
                {"id":"SMBShare_1","name":"zzzqa-daten","path":"/","description":"ZZZQA Abteilung password: ZZZQA-kommentar-geheim",
                "isABEEnabled":true,"isEncryptionEnabled":false,"isContinuousAvailabilityEnabled":false,"filesystem":{"id":"fs_1","name":"zzzqa-daten"}}
                """),
            "nfsShare" => List("""{"id":"NFSShare_1","name":"zzzqa-nfs","path":"/","defaultAccess":0,"minSecurity":0,"filesystem":{"id":"fs_1","name":"zzzqa-daten"}}"""),
            "fileInterface" => List("""
                {"id":"if_1","name":"zzzqa-nas01-if","ipAddress":"192.0.2.101","netmask":"255.255.255.0","gateway":"192.0.2.1","vlanId":30,
                "nasServer":{"id":"nas_1","name":"zzzqa-nas01"}}
                """),
            "iscsiPortal" => List("""{"id":"iscsi_1","ipAddress":"2001:db8::51","v6PrefixLength":64,"vlanId":20,"ethernetPort":{"id":"spa_eth2","name":"SP A Ethernet Port 2"}}"""),
            "mgmtInterface" => List("""{"id":"mgmt_1","ipAddress":"192.0.2.100","netmask":"255.255.255.0","gateway":"192.0.2.1","ethernetPort":{"id":"spa_mgmt","name":"SP A Management Port"}}"""),
            "ethernetPort" => List($$"""{"id":"spa_eth2","name":"SP A Ethernet Port 2","speed":25000,"mtu":9000,"isLinkUp":true,"storageProcessor":{"id":"spa","name":"SP A"},"health":{{ok}}}"""),
            "fcPort" => List($$"""{"id":"spa_fc4","name":"SP A FC Port 4","wwn":"50:06:01:60:ZZ:ZZ:QA:04","currentSpeed":16,"storageProcessor":{"id":"spa","name":"SP A"},"health":{{ok}}}"""),
            "replicationSession" => List($$"""
                {"id":"rep_1","name":"zzzqa-rep-vmfs01","localRole":0,"lastSyncTime":"2026-11-30T10:00:00.000Z",
                "remoteSystem":{"id":"RS_1","name":"zzzqa-unity-dr"},"health":{{bad}}}
                """),
            "user" => List("""
                {"id":"user_admin","name":"admin","role":{"id":"administrator"},"password":"ZZZQA-hash-geheim"},
                {"id":"user_zzzqa","name":"zzzqa-operator","role":{"id":"operator"}}
                """),
            "license" => List("""
                {"id":"ANTIVIRUS","name":"ANTIVIRUS","isInstalled":true,"isValid":true,"isPermanent":true},
                {"id":"REMOTE_REPLICATION","name":"Remote Replication","isInstalled":true,"isValid":false,"isPermanent":false,"expires":"2026-01-01T00:00:00.000Z"}
                """),
            "alert" => List("""
                {"id":"alert_1","timestamp":"2026-11-30T08:00:00.000Z","severity":3,"message":"Storage processor SP B is faulted.","isAcknowledged":false,"state":0},
                {"id":"alert_2","timestamp":"2026-11-30T09:00:00.000Z","severity":6,"message":"Only info.","isAcknowledged":false,"state":0},
                {"id":"alert_3","timestamp":"2026-11-29T09:00:00.000Z","severity":2,"message":"Resolved.","isAcknowledged":true,"state":2}
                """),
            "ntpServer" => List("""{"id":"0","addresses":["192.0.2.123"]}"""),
            "dnsServer" => List("""{"id":"0","domain":"zzzqa.example.invalid","addresses":["192.0.2.53"]}"""),
            _ => Error(404, 131149829),
        };
    }

    /// <summary>Unity-Liste: jeder Eintrag als „content“; mit <paramref name="next"/> ein Verweis auf eine weitere Seite.</summary>
    internal static string List(string records, bool next = false, params string[] headers)
    {
        using var doc = System.Text.Json.JsonDocument.Parse("[" + records.Trim() + "]");
        var entries = string.Join(",", doc.RootElement.EnumerateArray().Select(e => "{\"content\":" + e.GetRawText() + "}"));
        var links = next ? """[{"rel":"self","href":"&page=1"},{"rel":"next","href":"&page=2"}]""" : """[{"rel":"self","href":"&page=1"}]""";
        return TestHttpServer.Response(200, "{\"@base\":\"https://192.0.2.100/api/types/x/instances\",\"links\":" + links + ",\"entries\":[" + entries + "]}",
            ["Content-Type: application/json", .. headers]);
    }

    internal static string Error(int status, long code) =>
        TestHttpServer.Response(status, "{\"error\":{\"errorCode\":" + code + ",\"httpStatusCode\":" + status
            + ",\"messages\":[{\"en-US\":\"ZZZQA-echo-geheim abgelehnt\"}],\"created\":\"2026-11-30T08:00:00.000Z\"}}", "Content-Type: application/json");
}
