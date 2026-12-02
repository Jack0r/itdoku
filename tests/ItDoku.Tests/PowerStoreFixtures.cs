using System.Collections.Concurrent;
using System.Text;
using ItDoku.Tests.Support;

namespace ItDoku.Tests;

/// <summary>
/// Nachgebautes Dell PowerStore (REST an 443): Anmelden per GET login_session mit Basic, danach nur das Cookie „auth_cookie“;
/// Abmelden per POST mit Cookie und Token. Antworten nach dem OpenAPI-Spec 4.1, anonymisiert. Es beachtet „select“ bewusst nicht
/// und schickt Lockvögel mit (SNMP-Community, CHAP-Kennwort, Kennwort-Hash, unbekannte Felder in extra_details, Kennwort in einer
/// Beschreibung), damit die Tests zeigen, dass der Leser nur benannte Felder übernimmt.
/// </summary>
internal sealed class PowerStoreFake
{
    public const string User = "zzzqa-operator";
    public const string Password = "ZZZQA-PowerStore:\"Kennwort&";
    public const string Cookie = "ZZZQAsitzung0123456789";
    public const string Token = "ZZZQAtoken0123456789";
    public const string GlobalId = "PS0ZZZQA0001";

    public static readonly string[] Secrets = ["ZZZQA-community-geheim", "ZZZQA-chap-geheim", "ZZZQA-hash-geheim", "ZZZQA-extra-geheim",
        "ZZZQA-kommentar-geheim", "ZZZQA-echo-geheim"];

    public ConcurrentQueue<(string Method, string Path, string Query, string Raw)> Requests { get; } = new();
    public ConcurrentQueue<string> Responses { get; } = new();

    /// <summary>Eigene Antwort je Pfad ohne /api/rest/ (z. B. „volume“, auch „login_session“ und „logout“); null heißt die normale Antwort.</summary>
    public Func<string, string?>? Override { get; set; }

    /// <summary>Version im software_installed (steuert, ob die Volumes mit Belegung gelesen werden).</summary>
    public string Release { get; set; } = "3.6.0.0";

    /// <summary>Ab der wievielten Anfrage (1 = Anmeldung) die Sitzung mit 401 abgelehnt wird; 0 = nie.</summary>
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
        var session = Header("Cookie") == "auth_cookie=" + Cookie;
        if (RejectFrom > 0 && Requests.Count >= RejectFrom) return Error(401, "0xE09040040001");

        if (path == "/api/rest/login_session" && method == "GET")
        {
            if (Header("Authorization") != basic) return Error(401, "0xE09040040001");
            if (Override?.Invoke("login_session") is { } own) return own;
            return TestHttpServer.Response(200, """[{"id":"zzzqa-session-1","user":"zzzqa-operator","role_ids":["3"],"idle_timeout":3600,"is_built_in_user":false}]""",
                "Content-Type: application/json", $"DELL-EMC-TOKEN: {Token}", $"Set-Cookie: auth_cookie={Cookie}; Path=/; Secure; HttpOnly");
        }
        if (path == "/api/rest/logout" && method == "POST")
            return Override?.Invoke("logout") is { } bye ? bye : session && Header("DELL-EMC-TOKEN") == Token ? TestHttpServer.Response(204) : Error(401, "0xE09040040001");
        if (!session) return Error(401, "0xE09040040001");
        if (method != "GET" || !path.StartsWith("/api/rest/", StringComparison.Ordinal)) return TestHttpServer.Response(404, "<html>nicht hier</html>");
        var key = path["/api/rest/".Length..];
        if (Override?.Invoke(key) is { } answer) return answer;
        return key switch
        {
            "software_installed" => List($$$"""
                {"id":"s1","release_version":"{{{Release}}}","build_version":"3.6.0.0.5.019","is_cluster":true,"appliance":null},
                {"id":"s2","release_version":"{{{Release}}}","is_cluster":false,"appliance":{"name":"ZZZQA-appliance-1"}}
                """),
            "cluster" => List("""
                {"id":"0","name":"zzzqa-ps01","global_id":"PS0ZZZQA0001","management_address":"192.0.2.90","state":"Configured","compatibility_level":10,
                 "appliance_count":1,"is_encryption_enabled":true,"snmp_community":"ZZZQA-community-geheim"}
                """),
            "appliance" => List("""
                {"id":"A1","name":"ZZZQA-appliance-1","model":"PowerStore 1200T","service_tag":"ZZZQA01","express_service_code":"1234567890",
                 "drive_failure_tolerance_level":"Single"}
                """),
            "hardware" => List("""
                {"id":"h1","name":"BaseEnclosure","type":"Base_Enclosure","lifecycle_state":"Healthy","serial_number":"ZZZQAENC1","part_number":"PN-ENC",
                 "extra_details":{"enclosure_model_description":"Base_Enclosure_2U_25_Drives","zzzqa_unbekannt":"ZZZQA-extra-geheim"},"appliance":{"name":"ZZZQA-appliance-1"}},
                {"id":"h2","name":"BaseEnclosure-NodeA","type":"Node","lifecycle_state":"Healthy","serial_number":"ZZZQANODEA","part_number":"PN-NODE",
                 "extra_details":{"cpu_model":"Intel Xeon ZZZQA","physical_memory_size_gb":192},"appliance":{"name":"ZZZQA-appliance-1"}},
                {"id":"h3","name":"BaseEnclosure-NodeB-PSU0","type":"Power_Supply","lifecycle_state":"Failed","serial_number":"ZZZQAPSU0",
                 "appliance":{"name":"ZZZQA-appliance-1"}},
                {"id":"h4","name":"BaseEnclosure-Drive-0","type":"Drive","lifecycle_state":"Healthy","serial_number":"ZZZQADRIVE0","slot":0,
                 "extra_details":{"drive_type":"NVMe_SSD","size":3840755982336,"firmware_version":"ZZ01"},"appliance":{"name":"ZZZQA-appliance-1"}},
                {"id":"h5","name":"BaseEnclosure-Drive-1","type":"Drive","lifecycle_state":"Empty","slot":1,"appliance":{"name":"ZZZQA-appliance-1"}}
                """),
            "volume" => List("""
                {"id":"v1","name":"zzzqa-vmfs01","type":"Primary","size":2199023255552,"logical_used":549755813888,"wwn":"naa.68ccf09800zzzqa",
                 "state":"Ready","is_replication_destination":false,"appliance":{"name":"ZZZQA-appliance-1"},"protection_policy":{"name":"zzzqa-taeglich"}},
                {"id":"v2","name":"zzzqa-alt","type":"Primary","size":1099511627776,"state":"Offline","appliance":{"name":"ZZZQA-appliance-1"}}
                """),
            "host" => List("""
                {"id":"ho1","name":"zzzqa-esx01","os_type":"ESXi","host_group":{"name":"zzzqa-cluster"},
                 "host_initiators":[{"port_name":"iqn.1998-01.com.vmware:zzzqa-esx01","port_type":"iSCSI","chap_single_username":"zzzqa","chap_single_password":"ZZZQA-chap-geheim"}]}
                """),
            "host_volume_mapping" => List("""
                {"id":"m1","logical_unit_number":1,"host":null,"host_group":{"name":"zzzqa-cluster"},"volume":{"name":"zzzqa-vmfs01"}}
                """),
            "nas_server" => List("""{"id":"n1","name":"zzzqa-nas01","operational_status":"Started"}"""),
            "file_system" => List("""
                {"id":"f1","name":"zzzqa-daten","size_total":1099511627776,"size_used":274877906944,"access_policy":"Native",
                 "nas_server":{"name":"zzzqa-nas01"},"protection_policy":{"name":"zzzqa-taeglich"}}
                """),
            "smb_share" => List("""
                {"id":"sh1","name":"zzzqa-daten","path":"/zzzqa-daten","description":"ZZZQA Abteilung password: ZZZQA-kommentar-geheim","is_ABE_enabled":true,
                 "is_encryption_enabled":false,"file_system":{"name":"zzzqa-daten"}}
                """),
            "nfs_export" => List("""
                {"id":"e1","name":"zzzqa-nfs","path":"/zzzqa-daten","default_access":"No_Access","min_security":"Sys","read_write_hosts":["192.0.2.0/24"],
                 "read_only_hosts":[],"file_system":{"name":"zzzqa-daten"}}
                """),
            "ip_pool_address" => List("""
                {"id":"ip1","name":"zzzqa-iscsi-a","address":"192.0.2.91","purposes":["Storage_Iscsi_Target"],
                 "network":{"name":"zzzqa-storage","vlan_id":20,"prefix_length":24,"gateway":"192.0.2.1"},"appliance":{"name":"ZZZQA-appliance-1"}}
                """),
            "eth_port" => List("""{"id":"p1","name":"BaseEnclosure-NodeA-IoModule0-Port0","current_speed":"25_Gbps","is_link_up":true,"current_mtu":9000,"appliance":{"name":"ZZZQA-appliance-1"}}"""),
            "fc_port" => List("""{"id":"p2","name":"BaseEnclosure-NodeA-FEPort0","wwn":"58:cc:f0:90:zz:zz:qa:01","current_speed":"32_Gbps","is_link_up":false,"appliance":{"name":"ZZZQA-appliance-1"}}"""),
            "replication_session" => List("""
                {"id":"r1","state":"Fractured","role":"Source","resource_type":"volume","last_sync_timestamp":"2026-11-30T10:00:00Z","remote_system":{"name":"zzzqa-ps-dr"}}
                """),
            "policy" => List("""
                {"id":"pol1","name":"zzzqa-taeglich","description":"ZZZQA Standard","snapshot_rules":[{"name":"zzzqa-stuendlich","interval":"One_Hour","desired_retention":48}],
                 "replication_rules":[{"name":"zzzqa-zum-dr"}]}
                """),
            "role" => List("""{"id":"1","name":"Administrator"},{"id":"3","name":"Operator"}"""),
            "local_user" => List("""
                {"id":"1","name":"admin","role_id":"1","is_locked":false,"is_built_in":true,"is_default_password":true,"password":"ZZZQA-hash-geheim"},
                {"id":"2","name":"zzzqa-operator","role_id":"3","is_locked":false,"is_built_in":false,"is_default_password":false}
                """),
            "alert" => List("""
                {"id":"al1","severity":"Major","state":"ACTIVE","description_l10n":"Power supply failed.","resource_type":"hardware","resource_name":"BaseEnclosure-NodeB-PSU0",
                 "generated_timestamp":"2026-11-30T08:00:00Z","is_acknowledged":false},
                {"id":"al2","severity":"Info","state":"ACTIVE","description_l10n":"Only info.","resource_type":"cluster","resource_name":"zzzqa-ps01",
                 "generated_timestamp":"2026-11-30T09:00:00Z","is_acknowledged":false}
                """),
            "ntp" => List("""{"id":"0","addresses":["192.0.2.123"]}"""),
            "dns" => List("""{"id":"0","addresses":["192.0.2.53"]}"""),
            _ => Error(404, "0xE04040010001"),
        };
    }

    internal static string List(string records, int status = 200, params string[] headers) =>
        TestHttpServer.Response(status, "[" + records.Trim() + "]", ["Content-Type: application/json", .. headers]);

    internal static string Error(int status, string code) =>
        TestHttpServer.Response(status, "{\"messages\":[{\"code\":\"" + code + "\",\"severity\":\"Error\",\"message_l10n\":\"ZZZQA-echo-geheim abgelehnt\"}]}",
            "Content-Type: application/json");
}
