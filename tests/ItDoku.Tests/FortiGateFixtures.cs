namespace ItDoku.Tests;

/// <summary>
/// Anonymisierte Antworten einer FortiGate (FortiOS 7.2, Form nach der REST-API-Referenz, nicht von einem echten Gerät
/// mitgeschnitten). Geheimnisse (PSK, Kennwort-Hash, Community, Kennwort im Kommentar) sind absichtlich enthalten: Die Tests
/// prüfen, dass keines davon in Rohdaten oder Dokument gelangt.
/// </summary>
internal static class FortiGateFixtures
{
    public const string Serial = "FGT60FTK22ZZZQA1";
    public const string Psk = "ENC zzzqaPskGeheim";
    public const string Community = "zzzqa-community-geheim";
    public const string AdminHash = "ENC SH2zzzqaHashGeheim";
    public const string CommentSecret = "zzzqaKommentarGeheim";

    private static string Wrap(string results) =>
        $$"""{"http_method":"GET","results":{{results}},"vdom":"root","path":"x","name":"y","status":"success","http_status":200,"serial":"{{Serial}}","version":"v7.2.8","build":1639}""";

    public static Dictionary<string, string> Responses() => new(StringComparer.Ordinal)
    {
        ["monitor/system/status"] = Wrap("""{"model_name":"FortiGate","model_number":"60F","model":"FGT60F","hostname":"ZZZQA-FW1","log_disk_status":"available"}"""),
        ["cmdb/system/global"] = Wrap("""{"hostname":"ZZZQA-FW1","vdom-mode":"no-vdom","admin-port":80,"admin-sport":443,"timezone":"Europe/Berlin"}"""),
        ["cmdb/system/ha"] = Wrap("""{"group-name":"","mode":"standalone","password":"ENC zzzqaHaGeheim"}"""),
        ["monitor/license/status"] = Wrap("""{"forticare":{"status":"registered","support":{"hardware":{"expires":1798761600}}}}"""),
        ["cmdb/system/interface"] = Wrap("""
            [
              {"name":"wan1","vdom":"root","ip":"203.0.113.2 255.255.255.248","allowaccess":"ping https ssh","type":"physical","role":"wan","status":"up","alias":"","description":""},
              {"name":"internal","vdom":"root","ip":"192.0.2.1 255.255.255.0","allowaccess":"ping https ssh http fgfm","type":"hard-switch","role":"lan","status":"up","alias":"ZZZQA LAN","description":""},
              {"name":"vlan10","vdom":"root","ip":"198.51.100.1 255.255.255.0","allowaccess":"ping","type":"vlan","interface":"internal","vlanid":10,"role":"lan","status":"up","alias":"","description":"ZZZQA Gäste password zzzqaKommentarGeheim"},
              {"name":"wan2","vdom":"root","ip":"0.0.0.0 0.0.0.0","allowaccess":"ping","type":"physical","role":"wan","status":"down","alias":"","description":""}
            ]
            """),
        ["cmdb/system/zone"] = Wrap("""[{"name":"ZZZQA-LAN","intrazone":"deny","interface":[{"interface-name":"internal"},{"interface-name":"vlan10"}]}]"""),
        ["monitor/firewall/policy"] = Wrap("""
            [
              {"policyid":1,"active_sessions":12,"bytes":123456,"packets":1000,"hit_count":1234,"last_used":1764400000,"first_used":1760000000},
              {"policyid":2,"active_sessions":0,"bytes":0,"packets":0,"hit_count":0},
              {"policyid":3,"hit_count":0},
              {"policyid":4,"hit_count":17,"last_used":1764300000}
            ]
            """),
        ["cmdb/firewall/policy"] = Wrap("""
            [
              {"policyid":1,"name":"ZZZQA LAN nach WAN","uuid":"00000000-0000-0000-0000-000000000001","srcintf":[{"name":"internal"}],"dstintf":[{"name":"wan1"}],
               "srcaddr":[{"name":"all"}],"dstaddr":[{"name":"all"}],"action":"accept","status":"enable","schedule":"always","service":[{"name":"ALL"}],
               "logtraffic":"all","nat":"enable","comments":""},
              {"policyid":2,"name":"ZZZQA DMZ Web","srcintf":[{"name":"wan1"}],"dstintf":[{"name":"internal"}],"srcaddr":[{"name":"all"}],
               "dstaddr":[{"name":"ZZZQA-Web-VIP"}],"action":"accept","status":"enable","service":[{"name":"HTTPS"}],"logtraffic":"disable","nat":"disable",
               "comments":"Ticket 4711 password zzzqaKommentarGeheim"},
              {"policyid":3,"name":"ZZZQA Alt","srcintf":[{"name":"vlan10"}],"dstintf":[{"name":"internal"}],"srcaddr":[{"name":"all"}],
               "dstaddr":[{"name":"ZZZQA-Gruppe"}],"action":"deny","status":"disable","service":[{"name":"ALL"}],"logtraffic":"all"},
              {"policyid":4,"name":"","srcintf":[{"name":"vlan10"}],"dstintf":[{"name":"wan1"}],"srcaddr":[{"name":"all"}],"srcaddr6":[{"name":"all"}],
               "dstaddr":[{"name":"all"}],"action":"accept","status":"enable","service":[{"name":"Web Access"}],"logtraffic":"utm"},
              {"policyid":5,"name":"ZZZQA Negiert","srcintf":[{"name":"internal"}],"dstintf":[{"name":"wan1"}],"srcaddr":[{"name":"all"}],
               "dstaddr":[{"name":"all"}],"dstaddr-negate":"enable","action":"accept","status":"enable","service":[{"name":"ALL"}],"logtraffic":"all"},
              {"policyid":6,"name":"ZZZQA VPN-Nutzer","srcintf":[{"name":"ssl.root"}],"dstintf":[{"name":"internal"}],"srcaddr":[{"name":"all"}],
               "dstaddr":[{"name":"all"}],"groups":[{"name":"ZZZQA-VPN-Gruppe"}],"action":"accept","status":"enable","service":[{"name":"ALL"}],"logtraffic":"all"},
              {"policyid":7,"name":"ZZZQA Updates","srcintf":[{"name":"internal"}],"dstintf":[{"name":"wan1"}],"srcaddr":[{"name":"all"}],"dstaddr":[],
               "internet-service":"enable","internet-service-name":[{"name":"Microsoft-Update"}],"action":"accept","status":"enable","service":[],"logtraffic":"all"},
              {"policyid":8,"name":"ZZZQA ohne Aktion","srcintf":[{"name":"internal"}],"dstintf":[{"name":"wan1"}],"srcaddr":[{"name":"all"}],
               "dstaddr":[{"name":"all"}],"action":"","status":"enable","service":[{"name":"ALL"}],"logtraffic":"disable"}
            ]
            """),
        ["cmdb/firewall/address"] = Wrap("""
            [
              {"name":"all","type":"ipmask","subnet":"0.0.0.0 0.0.0.0","comment":""},
              {"name":"ZZZQA-WEB","type":"ipmask","subnet":"192.0.2.10 255.255.255.255","comment":"ZZZQA Webserver"},
              {"name":"ZZZQA-Range","type":"iprange","start-ip":"192.0.2.100","end-ip":"192.0.2.120","comment":""},
              {"name":"zzzqa.example","type":"fqdn","fqdn":"zzzqa.example","comment":""},
              {"name":"ZZZQA-MAC","type":"mac","macaddr":[{"macaddr":"00:00:5e:00:53:01"}],"subnet":"0.0.0.0 0.0.0.0","comment":""},
              {"name":"ZZZQA-SDN","type":"dynamic","sdn":"zzzqa-sdn","subnet":"0.0.0.0 0.0.0.0","comment":""},
              {"name":"ZZZQA-WC","type":"wildcard","wildcard":"192.0.2.0 255.255.0.255","subnet":"0.0.0.0 0.0.0.0","comment":""},
              {"name":"ZZZQA-Neu","type":"zzzqa-unbekannt","subnet":"0.0.0.0 0.0.0.0","comment":""}
            ]
            """),
        ["cmdb/firewall/addrgrp"] = Wrap("""[{"name":"ZZZQA-Gruppe","member":[{"name":"ZZZQA-WEB"},{"name":"ZZZQA-Range"}],"comment":""}]"""),
        ["cmdb/firewall.service/custom"] = Wrap("""
            [
              {"name":"ALL","protocol":"IP","protocol-number":0,"tcp-portrange":"","udp-portrange":"","sctp-portrange":""},
              {"name":"HTTPS","protocol":"TCP/UDP/SCTP","tcp-portrange":"443","udp-portrange":"","sctp-portrange":""},
              {"name":"DNS","protocol":"TCP/UDP/SCTP","tcp-portrange":"53","udp-portrange":"53","sctp-portrange":""}
            ]
            """),
        ["cmdb/firewall.service/group"] = Wrap("""[{"name":"Web Access","member":[{"name":"DNS"},{"name":"HTTPS"}],"comment":""}]"""),
        ["cmdb/firewall/vip"] = Wrap("""
            [{"name":"ZZZQA-Web-VIP","type":"static-nat","extip":"203.0.113.3","extintf":"wan1","mappedip":[{"range":"192.0.2.10"}],"portforward":"enable",
              "protocol":"tcp","extport":"443","mappedport":"443","comment":""}]
            """),
        ["cmdb/firewall/ippool"] = Wrap("""[{"name":"ZZZQA-Pool","type":"overload","startip":"203.0.113.4","endip":"203.0.113.5","comments":""}]"""),
        ["monitor/vpn/ipsec"] = Wrap("""
            [
              {"name":"ZZZQA-VPN","rgwy":"203.0.113.50","proxyid":[{"p2name":"ZZZQA-VPN-p2","status":"up","incoming_bytes":1,"outgoing_bytes":2}]},
              {"name":"ZZZQA-Dial","proxyid":[]}
            ]
            """),
        ["cmdb/vpn.ipsec/phase1-interface"] = Wrap($$"""
            [
              {"name":"ZZZQA-VPN","type":"static","interface":"wan1","ike-version":"2","remote-gw":"203.0.113.50","proposal":"aes256-sha256",
               "authmethod":"psk","psksecret":"{{Psk}}","comments":""},
              {"name":"ZZZQA-Dial","type":"dynamic","interface":"wan1","ike-version":"1","remote-gw":"0.0.0.0","proposal":"aes128-sha1",
               "authmethod":"signature","psksecret":"","comments":""},
              {"name":"ZZZQA-DDNS","type":"ddns","interface":"wan1","ike-version":"2","remote-gw":"0.0.0.0","remotegw-ddns":"zzzqa-filiale.example",
               "proposal":"aes256-sha256","authmethod":"psk","psksecret":"{{Psk}}","comments":""}
            ]
            """),
        ["cmdb/vpn.ipsec/phase2-interface"] = Wrap("""
            [
              {"name":"ZZZQA-VPN-p2","phase1name":"ZZZQA-VPN","src-addr-type":"subnet","src-subnet":"192.0.2.0 255.255.255.0","dst-addr-type":"subnet","dst-subnet":"198.51.100.128 255.255.255.128"},
              {"name":"ZZZQA-VPN-p2b","phase1name":"ZZZQA-VPN","src-addr-type":"name","src-name":"ZZZQA-Gruppe","src-subnet":"0.0.0.0 0.0.0.0",
               "dst-addr-type":"range","dst-start-ip":"198.51.100.10","dst-end-ip":"198.51.100.20","dst-subnet":"0.0.0.0 0.0.0.0"}
            ]
            """),
        ["cmdb/vpn.ssl/settings"] = Wrap("""{"port":10443,"source-interface":[{"name":"wan1"}],"servercert":"Fortinet_Factory","reqclientcert":"disable"}"""),
        ["cmdb/router/static"] = Wrap("""
            [
              {"seq-num":1,"status":"enable","dst":"0.0.0.0 0.0.0.0","gateway":"203.0.113.1","device":"wan1","distance":10,"comment":""},
              {"seq-num":2,"status":"disable","dst":"10.99.0.0 255.255.0.0","gateway":"192.0.2.254","device":"internal","distance":10,"comment":"ZZZQA alt"},
              {"seq-num":3,"status":"enable","dst":"0.0.0.0 0.0.0.0","dstaddr":"ZZZQA-WEB","gateway":"192.0.2.254","device":"internal","distance":10,"comment":""},
              {"seq-num":4,"status":"enable","dst":"10.98.0.0 255.255.0.0","blackhole":"enable","gateway":"0.0.0.0","device":"","distance":254,"comment":""}
            ]
            """),
        ["cmdb/system/dns"] = Wrap("""{"primary":"192.0.2.53","secondary":"0.0.0.0","domain":[]}"""),
        ["cmdb/system/ntp"] = Wrap("""{"ntpsync":"enable","type":"fortiguard","syncinterval":60,"ntpserver":[]}"""),
        ["cmdb/log.syslogd/setting"] = Wrap("""{"status":"disable","server":"","mode":"udp","port":514}"""),
        ["cmdb/log.fortianalyzer/setting"] = Wrap("""{"status":"enable","server":"192.0.2.41","upload-option":"realtime"}"""),
        ["cmdb/system.snmp/community"] = Wrap($$"""[{"id":1,"name":"{{Community}}","status":"enable","hosts":[{"id":1,"ip":"192.0.2.30 255.255.255.255"}]}]"""),
        ["cmdb/system/admin"] = Wrap($$"""
            [
              {"name":"admin","accprofile":"super_admin","two-factor":"disable","password":"{{AdminHash}}","trusthost1":"0.0.0.0 0.0.0.0","trusthost2":"0.0.0.0 0.0.0.0"},
              {"name":"zzzqa-read","accprofile":"prof_admin","two-factor":"fortitoken","password":"{{AdminHash}}","trusthost1":"192.0.2.5 255.255.255.255"}
            ]
            """),
    };
}
