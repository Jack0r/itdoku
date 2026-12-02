using System.Collections.Concurrent;
using System.Text.Json;
using ItDoku.Tests.Support;

namespace ItDoku.Tests;

/// <summary>
/// Nachgebautes HPE Alletra 9000 mit WSAPI v1 (HTTPS): GET /api ohne Anmeldung, Anmelden per POST /api/v1/credentials mit JSON
/// (201, Schlüssel im Inhalt und in Location), danach nur der Header „X-HP3PAR-WSAPI-SessionKey“; Abmelden per DELETE auf den
/// Schlüssel. Fehler als {"code":n,"desc":…} wie im Handbuch: 403/5 falsches Kennwort, 403/6 Sitzung ungültig. Antworten nach den
/// HPE-Handbüchern, anonymisiert. WSAPI hat keine Feldauswahl: Der Fake schickt deshalb Lockvögel mit (CHAP-Geheimnisse der Hosts,
/// Kennwörter in Freitexten und in Fehlermeldungen), damit die Tests zeigen, dass der Leser nur benannte Felder übernimmt.
/// </summary>
internal sealed class HpeWsapiFake
{
    public const string User = "zzzqa-browse";
    public const string Password = "ZZZQA-Hpe:\"Kennwort&\\";
    public const string Key = "1-ZZZQA0123456789abcdef0123456789-5f2c";
    public const string Serial = "ZZZQA0001";

    public static readonly string[] Secrets = ["ZZZQA-chap-geheim", "ZZZQA-chap2-geheim", "ZZZQA-chap3-geheim", "ZZZQA-standort-geheim",
        "ZZZQA-kommentar-geheim", "ZZZQA-ereignis-geheim", "ZZZQA-echo-geheim"];

    public ConcurrentQueue<(string Method, string Path, string Query, string Raw)> Requests { get; } = new();
    public ConcurrentQueue<string> Responses { get; } = new();

    /// <summary>Eigene Antwort je Endpunkt (Pfad ohne /api/v1/, z. B. „volumes“; dazu „api“, „credentials“ und „logout“); null heißt die normale.</summary>
    public Func<string, string?>? Override { get; set; }

    /// <summary>Ab der wievielten Anfrage (1 = Erkennung) die Sitzung als ungültig gilt (403, Code 6); 0 = nie.</summary>
    public int ExpireFrom { get; set; }

    /// <summary>Seriennummer des Systems (für Dubletten).</summary>
    public string SystemSerial { get; set; } = Serial;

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
        var parts = raw.Split("\r\n\r\n", 2);
        var head = parts[0];
        var body = parts.Length > 1 ? parts[1] : "";
        string? Header(string name) => head.Split("\r\n").FirstOrDefault(h => h.StartsWith(name + ":", StringComparison.OrdinalIgnoreCase))?[(name.Length + 1)..].Trim();
        var session = Header("X-HP3PAR-WSAPI-SessionKey") == Key;

        if (path == "/api" && method == "GET")
            return Override?.Invoke("api") ?? Json(200, """{"major":1,"minor":10,"build":40500000}""");
        if (path == "/api/v1/credentials" && method == "POST")
        {
            if (Override?.Invoke("credentials") is { } own) return own;
            using var doc = JsonDocument.Parse(body);
            var ok = doc.RootElement.TryGetProperty("user", out var u) && u.GetString() == User
                     && doc.RootElement.TryGetProperty("password", out var p) && p.GetString() == Password;
            return ok
                ? Json(201, $$"""{"key":"{{Key}}"}""", $"Location: /api/v1/credentials/{Key}")
                : Error(403, 5);
        }
        if (path.StartsWith("/api/v1/credentials/", StringComparison.Ordinal) && method == "DELETE")
        {
            if (Override?.Invoke("logout") is { } bye) return bye;
            return session && path == "/api/v1/credentials/" + Key ? TestHttpServer.Response(200) : Error(403, 6);
        }
        if (ExpireFrom > 0 && Requests.Count >= ExpireFrom) return Error(403, 6);
        if (!session) return Error(403, 6);
        if (method != "GET" || !path.StartsWith("/api/v1/", StringComparison.Ordinal)) return TestHttpServer.Response(404, "<html>nicht hier</html>");
        var key = path["/api/v1/".Length..];
        if (Override?.Invoke(key) is { } answer) return answer;
        return key switch
        {
            "system" => Json(200, $$$"""
                {"id":12345,"name":"zzzqa-alletra01","model":"HPE Alletra 9060","serialNumber":"{{{SystemSerial}}}","systemVersion":"9.5.10",
                "patches":"P01","IPv4Addr":"192.0.2.150","totalNodes":2,"masterNode":0,"onlineNodes":[0,1],"clusterNodes":[0,1],
                "totalCapacityMiB":10485760,"allocatedCapacityMiB":5242880,"freeCapacityMiB":5242880,"failedCapacityMiB":0,
                "location":"ZZZQA Keller password: ZZZQA-standort-geheim","owner":"ZZZQA IT","contact":"it@example.invalid","timeZone":"Europe/Berlin",
                "parameters":{"remoteSyslog":true,"remoteSyslogHost":"192.0.2.10","sessionTimeout":3600},
                "licenseInfo":{"issueTime8601":"2026-01-01T00:00:00Z","licenses":[{"name":"Remote Copy"},
                  {"name":"Peer Persistence","expiryTimeSec":1798761600,"expiryTime8601":"2027-01-01T00:00:00Z"}]}}
                """),
            "wsapiconfiguration" => Json(200, """{"httpsState":"Enabled","httpsPort":443,"version":"1.10.0","sessionsInUse":1,"sessionTimeout":15}"""),
            "cpgs" => Members("""
                {"id":1,"name":"zzzqa-ssd-r6","domain":"all","state":1,"numFPVVs":0,"numTPVVs":2,"numTDVVs":1,"totalSpaceMiB":4194304,"freeSpaceMiB":1048576},
                {"id":2,"name":"zzzqa-alt","state":2,"numTPVVs":1,"UsrUsage":{"totalMiB":2048,"usedMiB":1024},"SAUsage":{"totalMiB":512,"usedMiB":256},
                 "SDUsage":{"totalMiB":512,"usedMiB":256}}
                """),
            "volumes" => Members("""
                {"id":1,"name":"zzzqa-vmfs01","copyType":1,"provisioningType":2,"sizeMiB":2097152,"totalUsedMiB":524288,"userCPG":"zzzqa-ssd-r6",
                 "wwn":"60002AC0000000000000000100ZZZQA1","deduplicationState":1,"compressionState":2,"state":1,"rcopyGroup":"zzzqa-rcg",
                 "comment":"ZZZQA nicht gelesen","policies":{"system":false}},
                {"id":2,"name":"zzzqa-vmfs01.snap","copyType":3,"provisioningType":3,"sizeMiB":2097152,"state":1},
                {"id":3,"name":".shared.zzzqa-ssd-r6_0","copyType":1,"provisioningType":7,"sizeMiB":65536,"state":1,"policies":{"system":true}},
                {"id":4,"name":"zzzqa-alt01","copyType":1,"provisioningType":1,"sizeMiB":1024,"userSpace":{"usedMiB":1024},"state":3}
                """),
            "hostpersonas" => Members("""
                {"id":2,"name":"VMware","wsapiAssignedId":8},{"id":15,"name":"WindowsServer","wsapiAssignedId":11}
                """),
            "hosts" => Members("""
                {"id":1,"name":"zzzqa-esx01","persona":8,"domain":"all","FCPaths":[{"wwn":"100000109BZZQA01","portPos":{"node":0,"slot":2,"cardPort":1}},
                  {"WWN":"100000109BZZQA02"}],"iSCSIPaths":[],"descriptors":{"os":"VMware ESXi 8.0"},"initiatorChapEnabled":false,
                 "targetChapEnabled":false,"initiatorEncryptedChapSecret":"ZZZQA-chap-geheim"},
                {"id":2,"name":"zzzqa-win01","persona":11,"iSCSIPaths":[{"name":"iqn.1991-05.com.microsoft:zzzqa-win01"}],
                 "initiatorChapEnabled":true,"initiatorChapName":"zzzqa-chap","initiatorEncryptedChapSecret":"ZZZQA-chap2-geheim",
                 "targetChapEnabled":false,"targetEncryptedChapSecret":"ZZZQA-chap3-geheim"},
                {"id":3,"name":"zzzqa-alt","persona":99}
                """),
            "hostsets" => Members("""
                {"id":1,"name":"zzzqa-cluster","domain":"all","setmembers":["zzzqa-esx01"],"comment":"ZZZQA Cluster secret: ZZZQA-kommentar-geheim"}
                """),
            "vluns" => Members("""
                {"lun":1,"volumeName":"zzzqa-vmfs01","hostname":"set:zzzqa-cluster","type":5,"active":false},
                {"lun":1,"volumeName":"zzzqa-vmfs01","hostname":"zzzqa-esx01","type":5,"active":true,"portPos":{"node":0,"slot":2,"cardPort":1}},
                {"lun":1,"volumeName":"zzzqa-vmfs01","hostname":"zzzqa-esx01","type":5,"active":true,"portPos":{"node":1,"slot":2,"cardPort":1}}
                """),
            "ports" => Members("""
                {"portPos":{"node":0,"slot":2,"cardPort":1},"mode":2,"linkState":4,"type":1,"protocol":1,"portWWN":"20210002ACZZQA01","label":"zzzqa-fab-a",
                 "failoverState":1},
                {"portPos":{"node":1,"slot":2,"cardPort":1},"mode":2,"linkState":6,"type":1,"protocol":1,"portWWN":"21210002ACZZQA01","failoverState":1},
                {"portPos":{"node":0,"slot":3,"cardPort":1},"mode":2,"linkState":5,"type":8,"protocol":2,"iSCSIPortInfo":{"ipAddr":"2001:db8::150"},
                 "failoverState":1},
                {"portPos":{"node":1,"slot":3,"cardPort":1},"mode":2,"linkState":4,"type":8,"protocol":2,"IPAddr":"192.0.2.151","failoverState":3}
                """),
            "disks" => Members("""
                {"id":0,"position":{"cage":0,"slot":0,"diskPos":0},"state":1,"protocol":3,"mediaType":3,"totalSizeMiB":3662400,"manufacturer":"ZZZQA",
                 "model":"SSD3840","serialNumber":"ZZZQADISK0","fwVersion":"ZZ01"},
                {"id":1,"position":{"cage":0,"slot":1,"diskPos":0},"state":4,"protocol":3,"mediaType":1,"RPM":10,"totalSizeMiB":1144641,
                 "manufacturer":"ZZZQA","model":"HDD1200","serialNumber":"ZZZQADISK1","fwVersion":"ZZ02"}
                """),
            "remotecopy" => Json(200, """{"mode":2,"status":1}"""),
            "remotecopytargets" => Members("""
                {"name":"zzzqa-dr","id":1,"type":1,"status":3,"systemName":"zzzqa-alletra-dr","quorumStatus":4}
                """),
            "remotecopygroups" => Members("""
                {"name":"zzzqa-rcg","id":1,"role":1,"volumes":[{"localVolumeName":"zzzqa-vmfs01"}],
                 "targets":[{"targetName":"zzzqa-dr","mode":3,"state":3,"groupLastSyncTime":"2026-11-30T10:00:00+01:00"}]},
                {"name":"zzzqa-rcg2","id":2,"role":2,"volumes":[],"targets":[{"targetName":"zzzqa-dr","mode":1,"state":5}]}
                """),
            "remotecopylinks" => Members("""
                {"targetName":"zzzqa-dr","name":"link0","address":"198.51.100.20","status":3,"portPos":{"node":0,"slot":3,"cardPort":2}},
                {"targetName":"zzzqa-dr","name":"link1","address":"198.51.100.21","status":4,"portPos":{"node":1,"slot":3,"cardPort":2}}
                """),
            "users" => Members("""
                {"name":"3paradm","privileges":[{"domain":"all","role":"super"}]},
                {"name":"zzzqa-browse","privileges":[{"domain":"all","role":"browse"},{"domain":"zzzqa","role":"edit"}]}
                """),
            "eventlog/minutes:1440" => Members("""
                {"time":"2026-11-30T09:00:00+01:00","timeSecs":1764489600,"id":3,"category":2,"class":1,"severity":3,"type":"x","resource":4,
                 "resourceName":"zzzqa-alt01","description":"Volume zzzqa-alt01 failed"},
                {"time":"2026-11-30T10:00:00+01:00","timeSecs":1764493200,"id":4,"category":2,"class":1,"severity":2,"type":"x","resource":3,
                 "resourceName":"1:2:1","description":"Port 1:2:1 failed password: ZZZQA-ereignis-geheim"},
                {"time":"2026-11-30T11:00:00+01:00","timeSecs":1764496800,"id":5,"category":1,"class":2,"severity":6,"type":"x","resource":4,
                 "resourceName":"zzzqa-neu","description":"Volume created"}
                """),
            _ => Error(404, 11),
        };
    }

    /// <summary>WSAPI-Sammlung; mit <paramref name="total"/> eine höhere Gesamtzahl als geliefert.</summary>
    internal static string Members(string records, int? total = null)
    {
        using var doc = JsonDocument.Parse("[" + records.Trim() + "]");
        var count = total ?? doc.RootElement.GetArrayLength();
        return Json(200, "{\"total\":" + count + ",\"members\":" + doc.RootElement.GetRawText() + "}");
    }

    internal static string Json(int status, string body, params string[] headers) =>
        TestHttpServer.Response(status, body, ["Content-Type: application/json", "Server: hp3par-wsapi", .. headers]);

    internal static string Error(int status, int code) =>
        Json(status, "{\"code\":" + code + ",\"desc\":\"ZZZQA-echo-geheim abgelehnt\"}");
}
