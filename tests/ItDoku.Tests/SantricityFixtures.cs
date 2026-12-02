using System.Collections.Concurrent;
using System.Text;
using ItDoku.Tests.Support;

namespace ItDoku.Tests;

/// <summary>
/// Nachgebauter Controller einer Lenovo DE / NetApp E-Series mit eingebetteten SANtricity Web Services (HTTPS): GET
/// /devmgr/utils/about ohne Anmeldung, alles andere nur mit Basic (sonst 401). Listen als nackte JSON-Arrays, Größen teils als Text
/// aus Ziffern (wie laut SDK bei capacity und usableCapacity). Antworten nach SDK und Ansible-Collection, anonymisiert. Lockvögel:
/// CHAP-Daten der Initiatoren, Metadaten der Volumes, Objektdaten der Ausfälle und Texte in Fehlerantworten.
/// </summary>
internal sealed class SantricityFake
{
    public const string User = "zzzqa-monitor";
    public const string Password = "ZZZQA-San:\"Kennwort&\\";
    public const string Wwn = "600A0980ZZZQA00000000000000000001";
    public const string Serial = "ZZZQA0060";

    public static readonly string[] Secrets = ["ZZZQA-chap-geheim", "ZZZQA-meta-geheim", "ZZZQA-objekt-geheim", "ZZZQA-echo-geheim"];

    private const string Tray = "0E00000000000000000000000000000000000099";
    private const string Ddp = "04000000600A0980ZZZQA0000000000000000001";
    private const string Vg = "04000000600A0980ZZZQA0000000000000000002";
    private const string Vol = "02000000600A0980ZZZQA0000000000000000001";
    private const string Thin = "3A000000600A0980ZZZQA0000000000000000001";
    private const string Cluster = "85000000600A0980ZZZQA0000000000000000001";
    private const string Esx = "84000000600A0980ZZZQA0000000000000000001";
    private const string Win = "84000000600A0980ZZZQA0000000000000000002";

    public ConcurrentQueue<(string Method, string Path, string Query, string Raw)> Requests { get; } = new();
    public ConcurrentQueue<string> Responses { get; } = new();

    /// <summary>Eigene Antwort je Endpunkt (Pfad ohne /devmgr/v2/storage-systems/1/, dazu „about“, „systems“ und „firmware“); null heißt die normale.</summary>
    public Func<string, string?>? Override { get; set; }

    /// <summary>Ab der wievielten Anfrage (1 = Erkennung) jede angemeldete Anfrage mit 401 abgelehnt wird; 0 = nie.</summary>
    public int RejectFrom { get; set; }

    public string SystemWwn { get; set; } = Wwn;

    public string SystemStatus { get; set; } = "optimal";

    public static string Basic(string user = User, string password = Password) =>
        "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes($"{user}:{password}"));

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

        if (path == "/devmgr/utils/about")
            return Override?.Invoke("about")
                   ?? Json(200, """{"runningAsProxy":false,"version":"11.80.0000.0001","systemId":"de679125-1c38-4356-b175-810c8b536d6a","controllerPosition":1}""");
        if (Header("Authorization") != Basic() || (RejectFrom > 0 && Requests.Count >= RejectFrom))
            return Error(401, "authFailPassword");
        if (method != "GET") return Error(405, "notAllowed");
        var key = path switch
        {
            "/devmgr/v2/storage-systems" => "systems",
            "/devmgr/v2/firmware/embedded-firmware/1/versions" => "firmware",
            _ when path.StartsWith("/devmgr/v2/storage-systems/1/", StringComparison.Ordinal) => path["/devmgr/v2/storage-systems/1/".Length..],
            _ => "?",
        };
        if (Override?.Invoke(key) is { } answer) return answer;
        return key switch
        {
            "systems" => Json(200, $$$"""
                [{"id":"1","name":"zzzqa-de4000","wwn":"{{{SystemWwn}}}","model":"2806","chassisSerialNumber":"{{{Serial}}}","fwVersion":"08.80.00.00",
                  "status":"{{{SystemStatus}}}","ip1":"192.0.2.60","ip2":"192.0.2.61","usedPoolSpace":"2199023255552","freePoolSpace":"3298534883328",
                  "unconfiguredSpace":"0","securityKeyEnabled":false,"asupEnabled":true,"hotSpareCount":1,"passwordStatus":"valid"}]
                """),
            "firmware" => Json(200, """
                {"codeVersions":[{"codeModule":"bundle","versionString":"08.80.00.00"},{"codeModule":"bundleDisplay","versionString":"11.80.0"}]}
                """),
            "hardware-inventory" => Json(200, $$$"""
                {"trays":[{"trayRef":"{{{Tray}}}","trayId":99,"type":"ZZZQA-DE4000","partNumber":"ZZZQA-TRAY","serialNumber":"ZZZQATRAY1"}],
                 "powerSupplies":[{"status":"optimal","partNumber":"ZZZQA-PSU","serialNumber":"ZZZQAPSU1","physicalLocation":{"trayRef":"{{{Tray}}}","slot":1}},
                   {"status":"failed","partNumber":"ZZZQA-PSU","serialNumber":"ZZZQAPSU2","physicalLocation":{"trayRef":"{{{Tray}}}","slot":2}}],
                 "fans":[{"status":"optimal","physicalLocation":{"trayRef":"{{{Tray}}}","slot":1}}],
                 "batteries":[{"status":"learning","physicalLocation":{"trayRef":"{{{Tray}}}","slot":1}}],
                 "thermalSensors":[{"status":"optimal","physicalLocation":{"trayRef":"{{{Tray}}}","slot":1}}],"esms":[]}
                """),
            "controllers" => Json(200, """
                [{"id":"070000000000000000000001","status":"optimal","active":true,"modelName":"ZZZQA-CTL","serialNumber":"ZZZQACTLA",
                  "appVersion":"08.80.00.00","physicalLocation":{"label":"A","slot":1}},
                 {"id":"070000000000000000000002","status":"optimal","active":true,"modelName":"ZZZQA-CTL","serialNumber":"ZZZQACTLB",
                  "appVersion":"08.80.00.00","physicalLocation":{"label":"B","slot":2}}]
                """),
            "storage-pools" => Json(200, $$$"""
                [{"volumeGroupRef":"{{{Ddp}}}","label":"zzzqa-ddp","diskPool":true,"raidLevel":"raidDiskPool","raidStatus":"optimal","driveMediaType":"ssd",
                  "totalRaidedSpace":"4398046511104","usedSpace":"2199023255552","freeSpace":"2199023255552"},
                 {"volumeGroupRef":"{{{Vg}}}","label":"zzzqa-vg","diskPool":false,"raidLevel":"raid6","raidStatus":"degraded","driveMediaType":"hdd",
                  "totalRaidedSpace":1099511627776,"usedSpace":0,"freeSpace":1099511627776}]
                """),
            "drives" => Json(200, $$$"""
                [{"physicalLocation":{"trayRef":"{{{Tray}}}","slot":1},"status":"optimal","phyDriveType":"sas","driveMediaType":"ssd",
                  "usableCapacity":"1919850381312","rawCapacity":"1920383410176","manufacturer":"ZZZQA","productID":"SSD1920","serialNumber":"ZZZQADRV1",
                  "firmwareVersion":"ZZ01","currentVolumeGroupRef":"{{{Ddp}}}","hotSpare":false,"pfa":false},
                 {"physicalLocation":{"trayRef":"{{{Tray}}}","slot":2},"status":"failed","phyDriveType":"sas","driveMediaType":"hdd",
                  "usableCapacity":"1199705161728","serialNumber":"ZZZQADRV2","currentVolumeGroupRef":"{{{Vg}}}","hotSpare":false,"pfa":false},
                 {"physicalLocation":{"trayRef":"{{{Tray}}}","slot":3},"status":"optimal","phyDriveType":"sas","driveMediaType":"hdd",
                  "usableCapacity":"1199705161728","serialNumber":"ZZZQADRV3","hotSpare":true,"pfa":true}]
                """),
            "volumes" => Json(200, $$$"""
                [{"volumeRef":"{{{Vol}}}","label":"zzzqa-vmfs01","volumeGroupRef":"{{{Ddp}}}","capacity":"1099511627776","raidLevel":"raidDiskPool",
                  "wwn":"600A0980ZZZQA0000000000000000V01","mapped":true,"status":"optimal","metadata":[{"key":"chap","value":"ZZZQA-meta-geheim"}]}]
                """),
            "thin-volumes" => Json(200, $$$"""
                [{"volumeRef":"{{{Thin}}}","label":"zzzqa-thin","volumeGroupRef":"{{{Ddp}}}","capacity":"2199023255552",
                  "currentProvisionedCapacity":"549755813888","status":"optimal","mapped":true}]
                """),
            "host-groups" => Json(200, $$$"""[{"clusterRef":"{{{Cluster}}}","label":"zzzqa-cluster"}]"""),
            "host-types" => Json(200, """[{"index":10,"name":"VMware","code":"VMW"},{"index":28,"name":"Windows","code":"W2KNETNCL"}]"""),
            "hosts" => Json(200, $$$"""
                [{"hostRef":"{{{Esx}}}","label":"zzzqa-esx01","clusterRef":"{{{Cluster}}}","hostTypeIndex":10,
                  "hostSidePorts":[{"type":"fc","address":"100000109BZZQA01","label":"p1"},{"type":"fc","address":"100000109BZZQA02","label":"p2"}],
                  "initiators":[{"label":"i1","configuredAuthMethods":{"authMethodData":[{"authMethod":"chap",
                    "chapSecret":{"type":"pkcs5Sha2Aes","pkcs5Data":"ZZZQA-chap-geheim"}}]}}]},
                 {"hostRef":"{{{Win}}}","label":"zzzqa-win01","clusterRef":"0000000000000000000000000000000000000000","hostTypeIndex":99,
                  "hostSidePorts":[{"type":"iscsi","address":"iqn.1991-05.com.microsoft:zzzqa-win01"}],
                  "initiators":[{"configuredAuthMethods":{"authMethodData":[{"authMethod":"none"}]}}]}]
                """),
            "volume-mappings" => Json(200, $$$"""
                [{"lun":1,"volumeRef":"{{{Vol}}}","mapRef":"{{{Cluster}}}","type":"cluster"},{"lun":2,"volumeRef":"{{{Thin}}}","mapRef":"{{{Win}}}","type":"host"}]
                """),
            "configuration/ethernet-interfaces" => Json(200, """
                [{"controllerSlot":1,"interfaceName":"wan0","ipv4Enabled":true,"ipv4Address":"192.0.2.60","ipv4AddressConfigMethod":"configStatic",
                  "linkStatus":"up","dnsProperties":{"acquisitionProperties":{"dnsAcquisitionType":"stat","dnsServers":[{"addressType":"ipv4","ipv4Address":"192.0.2.53"},{"addressType":"ipv4","ipv4Address":"192.0.2.54"}]}},
                  "ntpProperties":{"acquisitionProperties":{"ntpAcquisitionType":"stat","ntpServers":[{"addrType":"ipvx","ipvxAddress":{"addressType":"ipv4","ipv4Address":"192.0.2.123"}},
                    {"addrType":"ipvx","ipvxAddress":{"addressType":"ipv4","ipv4Address":"192.0.2.124"}}]}}},
                 {"controllerSlot":2,"interfaceName":"wan0","ipv4Enabled":true,"ipv4Address":"192.0.2.61","ipv4AddressConfigMethod":"configDhcp","linkStatus":"down",
                  "ipv6Enabled":true,"ipv6LocalAddress":{"address":"20010DB8000000000000000000000061"},
                  "dnsProperties":{"acquisitionProperties":{"dnsServers":[{"addressType":"ipv4","ipv4Address":"192.0.2.53"},{"addressType":"ipv4","ipv4Address":"192.0.2.54"}]}},
                  "ntpProperties":{"acquisitionProperties":{"ntpServers":[{"addrType":"ipvx","ipvxAddress":{"addressType":"ipv4","ipv4Address":"192.0.2.123"}},
                    {"addrType":"ipvx","ipvxAddress":{"addressType":"ipv4","ipv4Address":"192.0.2.124"}}]}}}]
                """),
            "async-mirrors" => Json(200, """[{"label":"zzzqa-amg","groupRole":"primary","groupState":"optimal","remoteTargetName":"zzzqa-dr"}]"""),
            "remote-mirror-pairs" => Json(200, "[]"),
            "snapshot-groups" => Json(200, """[{"label":"zzzqa-sg1"},{"label":"zzzqa-sg2"}]"""),
            "failures" => Json(200, """
                [{"failureType":"failedDrive","objectType":"drive","objectRef":"0100000000000000000000000000000000000002",
                  "objectData":{"text":"ZZZQA-objekt-geheim"}}]
                """),
            _ => TestHttpServer.Response(404, ""),
        };
    }

    internal static string Json(int status, string body) =>
        TestHttpServer.Response(status, body, ["Content-Type: application/json"]);

    /// <summary>Fehlerantwort wie bei SANtricity; der Text ist ein Lockvogel (ITDoku übernimmt nur „retcode“).</summary>
    internal static string Error(int status, string retcode) =>
        Json(status, $$$"""{"errorMessage":"ZZZQA-echo-geheim","localizedMessage":"ZZZQA-echo-geheim","retcode":"{{{retcode}}}","codeType":"devicemgrerror"}""");
}
