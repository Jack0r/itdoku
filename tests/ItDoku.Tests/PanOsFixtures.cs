using P = ItDoku.Transports.Http.FirewallApiPolicy;

namespace ItDoku.Tests;

/// <summary>
/// Anonymisierte Antworten einer PAN-OS-Firewall (Form nach der XML-API-Referenz von PAN-OS 10/11, nicht von einem echten
/// Gerät mitgeschnitten), je Befehl bzw. xpath. Geheimnisse (phash, PSK, Communities, SNMPv3-, NTP-, Proxy- und
/// GlobalProtect-Schlüssel, manuelle ESP-Schlüssel, Kennwort im Kommentar) sind absichtlich enthalten: Die Tests prüfen, dass
/// keines davon in Rohdaten oder Dokument gelangt.
/// </summary>
internal static class PanOsFixtures
{
    public const string Serial = "ZZZQA0000PA01";
    public const string CommentSecret = "zzzqaKommentarGeheim";

    /// <summary>Alle Geheimnisse der Antworten (jedes kommt in den Antworten genau so vor).</summary>
    public static readonly string[] Secrets =
    [
        "zzzqaPhashGeheim", "zzzqaPskGeheim", "zzzqaCommunityGeheim", "zzzqaAuthGeheim", "zzzqaPrivGeheim", "zzzqaNtpGeheim",
        "zzzqaProxyGeheim", "zzzqaGpOverrideGeheim", "zzzqaGpUninstallGeheim", "zzzqaEspGeheim", "zzzqaAhGeheim", "zzzqaSshKeyGeheim", CommentSecret,
    ];

    public static string Ok(string result) => $"<response status=\"success\"><result>{result}</result></response>";

    /// <summary>„Object not present“: So antwortet PAN-OS auf einen Zweig, der nicht konfiguriert ist.</summary>
    public const string NotPresent = "<response status=\"success\" code=\"7\"><result/></response>";

    /// <summary>Dieselbe Auskunft als Fehler; je nach Version und Aktion antwortet PAN-OS so.</summary>
    public const string NotPresentError = "<response status=\"error\" code=\"7\"><msg><line>No such node</line></msg></response>";

    public static Dictionary<string, string> Responses() => new(StringComparer.Ordinal)
    {
        [P.PanSystemInfo] = Ok($"""
            <system><hostname>ZZZQA-PA1</hostname><ip-address>192.0.2.2</ip-address><model>PA-440</model><serial>{Serial}</serial>
            <sw-version>11.1.4-h7</sw-version><app-version>8900-9000</app-version><multi-vsys>off</multi-vsys><operational-mode>normal</operational-mode></system>
            """),
        [P.PanHaState] = Ok("<enabled>no</enabled>"),
        [P.PanRuleHits] = Ok("""
            <rule-hit-count><vsys><entry name="vsys1"><rule-base><entry name="security"><rules>
              <entry name="ZZZQA Alles"><latest>yes</latest><hit-count>1234</hit-count><last-hit-timestamp>1764399960</last-hit-timestamp><last-reset-timestamp>0</last-reset-timestamp></entry>
              <entry name="ZZZQA Web"><latest>yes</latest><hit-count>0</hit-count><last-hit-timestamp>0</last-hit-timestamp></entry>
              <entry name="ZZZQA Alt"><latest>yes</latest><hit-count>0</hit-count><last-hit-timestamp>0</last-hit-timestamp></entry>
              <entry name="ZZZQA Nur Kategorie"><latest>yes</latest><hit-count>5</hit-count><last-hit-timestamp>1764399960</last-hit-timestamp></entry>
              <entry name="ZZZQA Negiert"><latest>yes</latest><hit-count>7</hit-count><last-hit-timestamp>1764399960</last-hit-timestamp></entry>
              <entry name="ZZZQA VPN-Benutzer"><latest>yes</latest><hit-count>2</hit-count><last-hit-timestamp>1764399960</last-hit-timestamp></entry>
            </rules></entry></rule-base></entry></vsys></rule-hit-count>
            """),
        [P.PanVsys + "/rulebase/security/rules"] = Ok($"""
            <rules>
              <entry name="ZZZQA Alles" uuid="00000000-0000-4000-8000-000000000001">
                <from><member>trust</member></from><to><member>untrust</member></to><source><member>any</member></source><destination><member>any</member></destination>
                <source-user><member>any</member></source-user><category><member>any</member></category><application><member>any</member></application>
                <service><member>any</member></service><action>allow</action></entry>
              <entry name="ZZZQA Web">
                <from><member>trust</member></from><to><member>untrust</member></to><source><member>ZZZQA-LAN</member></source><destination><member>any</member></destination>
                <application><member>web-browsing</member><member>ssl</member></application><service><member>application-default</member></service>
                <action>allow</action><log-end>no</log-end><description>Ticket 4711 psk {CommentSecret}</description></entry>
              <entry name="ZZZQA Alt">
                <from><member>any</member></from><to><member>any</member></to><source><member>any</member></source><destination><member>any</member></destination>
                <application><member>any</member></application><service><member>any</member></service><action>deny</action><disabled>yes</disabled></entry>
              <entry name="ZZZQA Nur Kategorie">
                <from><member>trust</member></from><to><member>untrust</member></to><source><member>any</member></source><destination><member>any</member></destination>
                <category><member>social-networking</member></category><application><member>any</member></application><service><member>any</member></service>
                <action>allow</action><log-start>yes</log-start><log-end>no</log-end></entry>
              <entry name="ZZZQA Negiert">
                <from><member>trust</member></from><to><member>untrust</member></to><source><member>any</member></source><destination><member>any</member></destination>
                <negate-destination>yes</negate-destination><application><member>any</member></application><service><member>any</member></service><action>allow</action></entry>
              <entry name="ZZZQA VPN-Benutzer">
                <from><member>untrust</member></from><to><member>trust</member></to><source><member>any</member></source><destination><member>any</member></destination>
                <source-user><member>zzzqa\vpn-gruppe</member></source-user><application><member>any</member></application><service><member>any</member></service>
                <action>allow</action></entry>
              <entry name="ZZZQA Reset">
                <from><member>untrust</member></from><to><member>trust</member></to><source><member>any</member></source><destination><member>any</member></destination>
                <application><member>any</member></application><service><member>any</member></service><action>reset-both</action></entry>
              <entry name="ZZZQA Unbekannt">
                <from><member>any</member></from><to><member>any</member></to><source><member>any</member></source><destination><member>any</member></destination>
                <application><member>any</member></application><service><member>any</member></service></entry>
            </rules>
            """),
        [P.PanVsys + "/rulebase/nat/rules"] = Ok("""
            <rules>
              <entry name="ZZZQA Outbound"><from><member>trust</member></from><to><member>untrust</member></to><source><member>any</member></source>
                <destination><member>any</member></destination><service>any</service>
                <source-translation><dynamic-ip-and-port><interface-address><interface>ethernet1/1</interface></interface-address></dynamic-ip-and-port></source-translation></entry>
              <entry name="ZZZQA Web-In"><from><member>untrust</member></from><to><member>untrust</member></to><source><member>any</member></source>
                <destination><member>203.0.113.3</member></destination><service>service-https</service><to-interface>ethernet1/1</to-interface>
                <destination-translation><translated-address>192.0.2.10</translated-address><translated-port>443</translated-port></destination-translation>
                <disabled>yes</disabled><description>ZZZQA Webserver</description></entry>
              <entry name="ZZZQA Statisch"><from><member>trust</member></from><to><member>untrust</member></to><source><member>192.0.2.20</member></source>
                <destination><member>any</member></destination><service>any</service>
                <source-translation><static-ip><translated-address>203.0.113.6</translated-address><bi-directional>yes</bi-directional></static-ip></source-translation></entry>
              <entry name="ZZZQA Pool"><from><member>trust</member></from><to><member>untrust</member></to><source><member>any</member></source>
                <destination><member>any</member></destination><service>any</service>
                <source-translation><dynamic-ip-and-port><translated-address><member>203.0.113.4</member><member>203.0.113.5</member></translated-address></dynamic-ip-and-port></source-translation></entry>
            </rules>
            """),
        [P.PanDevice + "/network/interface"] = Ok("""
            <interface>
              <ethernet>
                <entry name="ethernet1/1"><layer3><ip><entry name="203.0.113.2/29"/></ip><interface-management-profile>ZZZQA-Ping</interface-management-profile></layer3><comment>ZZZQA WAN</comment></entry>
                <entry name="ethernet1/2"><layer3><ip><entry name="192.0.2.1/24"/></ip>
                  <units><entry name="ethernet1/2.10"><tag>10</tag><ip><entry name="198.51.100.1/24"/></ip><comment>ZZZQA Gäste Kennwort zzzqaKommentarGeheim</comment></entry></units></layer3></entry>
                <entry name="ethernet1/3"><layer3><dhcp-client><enable>yes</enable></dhcp-client></layer3></entry>
                <entry name="ethernet1/4"><aggregate-group>ae1</aggregate-group></entry>
              </ethernet>
              <aggregate-ethernet><entry name="ae1"><layer2/></entry></aggregate-ethernet>
              <tunnel><units><entry name="tunnel.1"><comment>ZZZQA Filiale</comment></entry></units></tunnel>
            </interface>
            """),
        [P.PanVsys + "/zone"] = Ok("""
            <zone>
              <entry name="trust"><network><layer3><member>ethernet1/2</member><member>ethernet1/2.10</member></layer3></network></entry>
              <entry name="untrust"><network><layer3><member>ethernet1/1</member></layer3></network></entry>
            </zone>
            """),
        [P.PanDevice + "/network/virtual-router"] = Ok("""
            <virtual-router><entry name="default"><interface><member>ethernet1/1</member></interface><routing-table><ip><static-route>
              <entry name="ZZZQA Standard"><destination>0.0.0.0/0</destination><nexthop><ip-address>203.0.113.1</ip-address></nexthop><interface>ethernet1/1</interface><metric>10</metric></entry>
              <entry name="ZZZQA Blackhole"><destination>10.98.0.0/16</destination><nexthop><discard/></nexthop><admin-dist>200</admin-dist></entry>
            </static-route></ip></routing-table></entry></virtual-router>
            """),
        [P.PanVsys + "/address"] = Ok($"""
            <address>
              <entry name="ZZZQA-LAN"><ip-netmask>192.0.2.0/24</ip-netmask><description>ZZZQA internes Netz</description></entry>
              <entry name="ZZZQA-Range"><ip-range>192.0.2.100-192.0.2.120</ip-range></entry>
              <entry name="ZZZQA-FQDN"><fqdn>zzzqa.example</fqdn><description>Kennwort {CommentSecret}</description></entry>
            </address>
            """),
        ["/config/shared/address"] = Ok("""<address><entry name="ZZZQA-DNS"><ip-netmask>192.0.2.53</ip-netmask></entry></address>"""),
        [P.PanVsys + "/address-group"] = Ok("""
            <address-group>
              <entry name="ZZZQA-Gruppe"><static><member>ZZZQA-LAN</member><member>ZZZQA-Range</member></static></entry>
              <entry name="ZZZQA-Dyn"><dynamic><filter>'zzzqa-tag'</filter></dynamic></entry>
            </address-group>
            """),
        ["/config/shared/address-group"] = NotPresent,
        [P.PanVsys + "/service"] = Ok("""<service><entry name="ZZZQA-8443"><protocol><tcp><port>8443</port></tcp></protocol></entry></service>"""),
        ["/config/shared/service"] = Ok("""<service><entry name="ZZZQA-Syslog"><protocol><udp><port>514</port></udp></protocol></entry></service>"""),
        [P.PanVsys + "/service-group"] = Ok("""<service-group><entry name="ZZZQA-Dienste"><members><member>ZZZQA-8443</member><member>ZZZQA-Syslog</member></members></entry></service-group>"""),
        ["/config/shared/service-group"] = NotPresent,
        [P.PanDevice + "/network/ike/gateway"] = Ok("""
            <gateway>
              <entry name="ZZZQA-GW1"><authentication><pre-shared-key><key>-AQ==zzzqaPskGeheim</key></pre-shared-key></authentication>
                <protocol><ikev2><ike-crypto-profile>default</ike-crypto-profile></ikev2><version>ikev2</version></protocol>
                <local-address><interface>ethernet1/1</interface></local-address><peer-address><ip>203.0.113.50</ip></peer-address></entry>
              <entry name="ZZZQA-GW2"><authentication><certificate><local-certificate><name>zzzqa-cert</name></local-certificate></certificate></authentication>
                <protocol><version>ikev1</version></protocol><local-address><interface>ethernet1/1</interface></local-address><peer-address><dynamic/></peer-address></entry>
            </gateway>
            """),
        [P.PanDevice + "/network/tunnel/ipsec"] = Ok("""
            <ipsec>
              <entry name="ZZZQA-Filiale"><auto-key><ike-gateway><entry name="ZZZQA-GW1"/></ike-gateway><ipsec-crypto-profile>default</ipsec-crypto-profile>
                <proxy-id><entry name="p1"><local>192.0.2.0/24</local><remote>198.51.100.128/25</remote></entry></proxy-id></auto-key>
                <tunnel-interface>tunnel.1</tunnel-interface><comment>ZZZQA Filiale</comment></entry>
              <entry name="ZZZQA-Einwahl"><auto-key><ike-gateway><entry name="ZZZQA-GW2"/></ike-gateway></auto-key><tunnel-interface>tunnel.1</tunnel-interface></entry>
              <entry name="ZZZQA-Manuell"><manual-key><esp><authentication><sha1><key>zzzqaEspGeheim</key></sha1></authentication></esp>
                <ah><sha256><key>zzzqaAhGeheim</key></sha256></ah><local-spi>1000</local-spi><remote-spi>1001</remote-spi></manual-key><tunnel-interface>tunnel.1</tunnel-interface></entry>
            </ipsec>
            """),
        [P.PanVsys + "/global-protect"] = Ok("""
            <global-protect>
              <global-protect-portal><entry name="ZZZQA-Portal"><portal-config><local-address><interface>ethernet1/1</interface></local-address></portal-config>
                <client-config><agent-config><entry name="zzzqa-agent"><agent-ui><agent-user-override-key>zzzqaGpOverrideGeheim</agent-user-override-key>
                <uninstall-password>zzzqaGpUninstallGeheim</uninstall-password></agent-ui></entry></agent-config></client-config></entry></global-protect-portal>
              <global-protect-gateway><entry name="ZZZQA-GPGW"><local-address><interface>ethernet1/1</interface></local-address></entry></global-protect-gateway>
            </global-protect>
            """),
        [P.PanDevice + "/deviceconfig/system"] = Ok("""
            <system><hostname>ZZZQA-PA1</hostname><timezone>Europe/Berlin</timezone>
              <dns-setting><servers><primary>192.0.2.53</primary></servers></dns-setting>
              <ntp-servers><primary-ntp-server><ntp-server-address>192.0.2.123</ntp-server-address>
                <authentication-type><symmetric-key><algorithm><sha1><authentication-key>zzzqaNtpGeheim</authentication-key></sha1></algorithm><key-id>1</key-id></symmetric-key></authentication-type>
              </primary-ntp-server></ntp-servers>
              <snmp-setting><access-setting><version><v2c><snmp-community-string>zzzqaCommunityGeheim</snmp-community-string></v2c>
                <v3><users><entry name="zzzqa-snmp"><authpwd>zzzqaAuthGeheim</authpwd><privpwd>zzzqaPrivGeheim</privpwd></entry></users></v3></version></access-setting></snmp-setting>
              <secure-proxy-server>192.0.2.80</secure-proxy-server><secure-proxy-user>zzzqa-proxy</secure-proxy-user><secure-proxy-password>zzzqaProxyGeheim</secure-proxy-password>
            </system>
            """),
        ["/config/shared/log-settings/syslog"] = Ok("""
            <syslog><entry name="ZZZQA-Syslog"><server><entry name="s1"><server>192.0.2.41</server><transport>UDP</transport><port>514</port></entry></server></entry></syslog>
            """),
        ["/config/mgt-config/users"] = Ok("""
            <users>
              <entry name="admin"><phash>$5$zzzqaPhashGeheim</phash><permissions><role-based><superuser>yes</superuser></role-based></permissions>
                <public-key>c3NoLXJzYSBzzzqaSshKeyGeheim</public-key></entry>
              <entry name="zzzqa-leser"><phash>$5$zzzqaPhashGeheim2</phash><permissions><role-based><superreader>yes</superreader></role-based></permissions></entry>
              <entry name="zzzqa-eigen"><permissions><role-based><custom><profile>ZZZQA-Rolle</profile></custom></role-based></permissions></entry>
            </users>
            """),
    };
}
