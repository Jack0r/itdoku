using System.Collections.Concurrent;
using System.Text;
using ItDoku.Tests.Support;

namespace ItDoku.Tests;

/// <summary>
/// Nachgebautes NetApp-ONTAP-System (REST an 443): Basic bei jeder Anfrage, Antworten nach der REST-Referenz von ONTAP;
/// anonymisiert. Es beachtet „fields“ bewusst nicht und schickt Lockvögel mit (Kennwort-Hash am Konto, Kennwort der AD-Domäne an
/// der SVM, SNMP-Community, Schlüssel), damit die Tests zeigen, dass der Leser nur benannte Felder übernimmt.
/// </summary>
internal sealed class OntapFake
{
    public const string User = "zzzqa-ro";
    public const string Password = "ZZZQA-Ontap:\"Kennwort&";
    public const string ClusterUuid = "00000000-0000-4000-8000-00000000c001";

    public static readonly string[] Secrets = ["ZZZQA-hash-geheim", "ZZZQA-ad-geheim", "ZZZQA-community-geheim", "ZZZQA-schluessel-geheim", "ZZZQA-echo-geheim",
        "ZZZQA-backup-geheim", "ZZZQA-lizenz-geheim", "ZZZQA-lizenzdatei-geheim", "ZZZQA-kommentar-geheim"];

    public ConcurrentQueue<(string Method, string Path, string Query, string Raw)> Requests { get; } = new();
    public ConcurrentQueue<string> Responses { get; } = new();

    /// <summary>Eigene Antwort je Pfad ohne /api/ (z. B. „storage/volumes“); null heißt die normale Antwort.</summary>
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
            return Json(401, """{"error":{"message":"not authorized for that command","code":"6"}}""");
        if (method != "GET" || !path.StartsWith("/api/", StringComparison.Ordinal)) return TestHttpServer.Response(404, "<html>nicht hier</html>");
        var key = path["/api/".Length..];
        if (Override?.Invoke(key) is { } own) return own;
        return key switch
        {
            "cluster" => Json(200, """
                {"name":"zzzqa-cluster01","uuid":"00000000-0000-4000-8000-00000000c001","version":{"full":"NetApp Release 9.13.1P5: Tue Oct 01 12:00:00 UTC 2024","generation":9,"major":13,"minor":1},
                 "location":"ZZZQA Serverraum","contact":"zzzqa-it@example.invalid","timezone":{"name":"Europe/Berlin"},
                 "dns_domains":["zzzqa.example.invalid"],"name_servers":["192.0.2.53"],"ntp_servers":["192.0.2.123"],
                 "management_interfaces":[{"name":"cluster_mgmt","ip":{"address":"192.0.2.60"}}],
                 "peering_policy":{"encryption_required":false},"configuration_backup":{"url":"ftp://192.0.2.9/","username":"zzzqa","password":"ZZZQA-backup-geheim"},"license":{"keys":["ZZZQA-lizenz-geheim"]},"_links":{"self":{"href":"/api/cluster"}}}
                """),
            "cluster/nodes" => Records(
                """
                {"name":"zzzqa-cluster01-01","uuid":"n1","serial_number":"ZZZQASN0001","model":"AFF-A250","system_id":"0537000001","version":{"full":"NetApp Release 9.13.1P5: Tue Oct 01 12:00:00 UTC 2024"},
                 "state":"up","location":"ZZZQA Rack 1","uptime":864000,"ha":{"enabled":true,"partners":[{"name":"zzzqa-cluster01-02"}]},
                 "management_interfaces":[{"ip":{"address":"192.0.2.61"}}],"service_processor":{"ipv4_interface":{"address":"192.0.2.71"},"state":"online"}}
                """,
                """
                {"name":"zzzqa-cluster01-02","uuid":"n2","serial_number":"ZZZQASN0002","model":"AFF-A250","version":{"full":"NetApp Release 9.13.1P5: Tue Oct 01 12:00:00 UTC 2024"},
                 "state":"down","ha":{"enabled":true,"partners":[{"name":"zzzqa-cluster01-01"}]},"management_interfaces":[{"ip":{"address":"192.0.2.62"}}]}
                """),
            "storage/aggregates" => Records(
                """
                {"name":"zzzqa_aggr1","uuid":"a1","node":{"name":"zzzqa-cluster01-01"},"state":"online",
                 "space":{"block_storage":{"size":10995116277760,"used":5497558138880,"available":5497558138880}},
                 "block_storage":{"primary":{"raid_type":"raid_dp","disk_count":12,"disk_class":"solid_state"}}}
                """),
            "storage/volumes" => Records(
                """
                {"name":"zzzqa_daten","uuid":"v1","svm":{"name":"zzzqa-svm1"},"state":"online","type":"rw","style":"flexvol","is_svm_root":false,
                 "space":{"size":1099511627776,"used":274877906944,"available":824633720832},"aggregates":[{"name":"zzzqa_aggr1"}],
                 "snapshot_policy":{"name":"default"},"nas":{"path":"/zzzqa_daten","security_style":"ntfs"},"guarantee":{"type":"none"},
                 "efficiency":{"compression":"inline","dedupe":"both"}}
                """,
                """
                {"name":"zzzqa_alt","uuid":"v2","svm":{"name":"zzzqa-svm1"},"state":"offline","type":"rw","space":{"size":107374182400}}
                """),
            "storage/luns" => Records(
                """
                {"name":"/vol/zzzqa_lun/lun0","svm":{"name":"zzzqa-svm1"},"os_type":"vmware","serial_number":"ZZZQAlun0001","space":{"size":536870912000,"used":107374182400},
                 "status":{"state":"online","mapped":true},"lun_maps":[{"igroup":{"name":"zzzqa-esx"},"logical_unit_number":0}]}
                """),
            "protocols/san/igroups" => Records(
                """
                {"name":"zzzqa-esx","svm":{"name":"zzzqa-svm1"},"os_type":"vmware","protocol":"iscsi","initiators":[{"name":"iqn.1998-01.com.vmware:zzzqa-esx01"},{"name":"iqn.1998-01.com.vmware:zzzqa-esx02"}],
                 "chap":{"inbound":{"user":"zzzqa","password":"ZZZQA-schluessel-geheim"}}}
                """),
            "svm/svms" => Records(
                """
                {"name":"zzzqa-svm1","uuid":"s1","state":"running","subtype":"default","cifs":{"enabled":true,"name":"ZZZQA-NAS","ad_domain":{"fqdn":"zzzqa.example.invalid","password":"ZZZQA-ad-geheim"}},
                 "nfs":{"enabled":true},"iscsi":{"enabled":true},"fcp":{"enabled":false},"nvme":{"enabled":false}}
                """),
            "protocols/cifs/shares" => Records(
                """
                {"name":"zzzqa-daten","svm":{"name":"zzzqa-svm1"},"path":"/zzzqa_daten","volume":{"name":"zzzqa_daten"},"comment":"ZZZQA Abteilungsdaten password: ZZZQA-kommentar-geheim",
                 "acls":[{"user_or_group":"ZZZQA\\Domänen-Benutzer","permission":"change","type":"windows"},{"user_or_group":"Everyone","permission":"read","type":"windows"}],
                 "access_based_enumeration":true,"encryption":false}
                """),
            "protocols/nfs/export-policies" => Records(
                """
                {"name":"default","svm":{"name":"zzzqa-svm1"},"rules":[{"clients":[{"match":"192.0.2.0/24"}],"ro_rule":["sys"],"rw_rule":["sys"],"superuser":["none"],"protocols":["nfs3"],"anonymous_user":"65534"}]}
                """),
            "network/ip/interfaces" => Records(
                """
                {"name":"zzzqa_lif_data1","svm":{"name":"zzzqa-svm1"},"scope":"svm","ip":{"address":"192.0.2.81","netmask":"24"},"state":"up","enabled":true,
                 "location":{"home_node":{"name":"zzzqa-cluster01-01"},"home_port":{"name":"e0c"},"node":{"name":"zzzqa-cluster01-01"},"port":{"name":"e0c"}},
                 "services":["data_core","data_cifs","data_nfs"]}
                """,
                """
                {"name":"zzzqa_lif_data2","svm":{"name":"zzzqa-svm1"},"scope":"svm","ip":{"address":"192.0.2.82","netmask":"24"},"state":"down","enabled":true}
                """),
            "network/ethernet/ports" => Records(
                """
                {"name":"e0c","node":{"name":"zzzqa-cluster01-01"},"type":"physical","speed":10000,"state":"up","mtu":9000,"enabled":true,"broadcast_domain":{"name":"Default"}}
                """,
                """
                {"name":"a0a-20","node":{"name":"zzzqa-cluster01-01"},"type":"vlan","state":"up","mtu":1500,"vlan":{"tag":20,"base_port":{"name":"a0a"}}}
                """),
            "snapmirror/relationships" => Records(
                """
                {"source":{"path":"zzzqa-svm1:zzzqa_daten"},"destination":{"path":"zzzqa-dr:zzzqa_daten_dst"},"state":"snapmirrored","healthy":false,
                 "unhealthy_reason":[{"message":"Transfer failed.","code":"6620046"}],"lag_time":"PT26H","policy":{"name":"MirrorAllSnapshots","type":"async"}}
                """),
            "storage/snapshot-policies" => Records(
                """
                {"name":"default","svm":{"name":"zzzqa-cluster01"},"enabled":true,"comment":"ZZZQA Standard","copies":[{"count":6,"schedule":{"name":"hourly"}},{"count":2,"schedule":{"name":"daily"}}]}
                """),
            "storage/disks" => Records(
                """
                {"name":"1.0.0","model":"X357_S163A3T8ATE","serial_number":"ZZZQADISK0001","vendor":"NETAPP","type":"ssd","class":"solid_state","container_type":"shared",
                 "state":"present","usable_size":3840000000000,"bay":0,"shelf":{"uid":"zzzqa-shelf"},"home_node":{"name":"zzzqa-cluster01-01"},"aggregates":[{"name":"zzzqa_aggr1"}],"firmware_version":"NA01"}
                """,
                """
                {"name":"1.0.11","model":"X357_S163A3T8ATE","serial_number":"ZZZQADISK0012","type":"ssd","container_type":"broken","state":"broken","usable_size":3840000000000}
                """),
            "storage/shelves" => Records(
                """
                {"name":"1.0","uid":"zzzqa-shelf","model":"DS224-12","serial_number":"ZZZQASHELF01","state":"ok","module_type":"iom12","disk_count":12}
                """),
            "cluster/licensing/licenses" => Records(
                """
                {"name":"base","scope":"cluster","state":"compliant","licenses":[{"owner":"zzzqa-cluster01","active":true,"compliance":{"state":"compliant"},"serial_number":"ZZZQALIC1","keys":["ZZZQA-lizenzdatei-geheim"]}]}
                """,
                """
                {"name":"snapmirror","scope":"node","state":"compliant","licenses":[{"owner":"zzzqa-cluster01-01","active":true,"expiry_time":"2027-03-31T00:00:00+00:00","compliance":{"state":"compliant"}}]}
                """),
            "security/accounts" => Records(
                """
                {"name":"admin","owner":{"name":"zzzqa-cluster01"},"role":{"name":"admin"},"locked":false,"password":"ZZZQA-hash-geheim",
                 "applications":[{"application":"ssh","authentication_methods":["password"],"second_authentication_method":"none"},{"application":"http","authentication_methods":["password"]}]}
                """,
                """
                {"name":"zzzqa-ro","owner":{"name":"zzzqa-cluster01"},"role":{"name":"readonly"},"locked":false,
                 "applications":[{"application":"http","authentication_methods":["password"]}],"snmp":{"community":"ZZZQA-community-geheim"}}
                """),
            "support/ems/events" => Records(
                """
                {"time":"2026-11-30T10:00:00+01:00","node":{"name":"zzzqa-cluster01-02"},"message":{"severity":"alert","name":"callhome.node.down"},
                 "log_message":"callhome.node.down: Node zzzqa-cluster01-02 is down. password=ZZZQA-schluessel-geheim"}
                """),
            _ => Json(404, """{"error":{"message":"API not found","code":"3"}}"""),
        };
    }

    internal static string Records(params string[] records) =>
        Json(200, "{\"records\":[" + string.Join(",", records) + "],\"num_records\":" + records.Length + ",\"_links\":{\"self\":{\"href\":\"/api/x\"}}}");

    internal static string Json(int status, string body) => TestHttpServer.Response(status, body, "Content-Type: application/json");
}
