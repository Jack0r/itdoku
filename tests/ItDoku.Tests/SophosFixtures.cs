namespace ItDoku.Tests;

/// <summary>
/// Anonymisierte Antworten einer Sophos Firewall (SFOS 20) je Entity, nach den Beispielen der Sophos-API-Referenz nachgebaut
/// (keine Mitschnitte eines echten Geräts). Jedes Geheimnis und die personenbezogenen Felder der Benutzer stehen absichtlich
/// darin: Die Tests prüfen, dass nichts davon in Rohdaten oder Dokument gelangt.
/// </summary>
internal static class SophosFixtures
{
    public const string CommentSecret = "zzzqaKommentarGeheim";

    /// <summary>Geheimnisse: Kennwort-Hash und Kennwort der Benutzer, PPPoE-Zugang, PSK, XAUTH-Kennwort, RSA-Schlüssel, Community.</summary>
    public static readonly string[] Secrets =
    [
        "$2a$10$zzzqaHashGeheim", "zzzqaUserPwGeheim", "zzzqa-pppoe-konto", "zzzqaPppoeGeheim", "zzzqaVlanPppGeheim", "zzzqaPskGeheim",
        "zzzqa-xauth", "zzzqaXauthGeheim", "zzzqaRsaGeheim", "zzzqaCommunityGeheim", CommentSecret,
    ];

    /// <summary>Personenbezogene Daten aus „User“: Namen, E-Mail und Konten, die keine Administratoren sind.</summary>
    public static readonly string[] PersonalData = ["ZZZQA Erika Musterfrau", "zzzqa.erika@example.invalid", "zzzqa.erika", "ZZZQA Admin Person", "zzzqa.admin@example.invalid", "ZZZQA Lesekonto"];

    /// <summary>Entity → Einträge (Inhalt von &lt;Response&gt; ohne Login).</summary>
    public static Dictionary<string, string> Responses() => new(StringComparer.Ordinal)
    {
        ["AdminSettings"] = """
            <AdminSettings><HostnameSettings><HostName>ZZZQA-XGS1</HostName><HostNameDesc>ZZZQA Firewall</HostNameDesc></HostnameSettings>
              <WebAdminSettings><HTTPSport>4444</HTTPSport><Certificate>ApplianceCertificate</Certificate></WebAdminSettings></AdminSettings>
            """,
        ["Zone"] = """
            <Zone transactionid=""><Name>LAN</Name><Type>LAN</Type><ApplianceAccess>
              <AdminServices><HTTPS>Enable</HTTPS><SSH>Enable</SSH></AdminServices>
              <NetworkServices><DNS>Enable</DNS><Ping>Enable</Ping></NetworkServices>
              <VPNServices><IPsec>Disable</IPsec><RED>Disable</RED><SSLVPN>Disable</SSLVPN><VPNPortal>Disable</VPNPortal></VPNServices>
              <OtherServices><UserPortal>Enable</UserPortal><SNMP>Disable</SNMP></OtherServices></ApplianceAccess></Zone>
            <Zone transactionid=""><Name>WAN</Name><Type>WAN</Type><ApplianceAccess>
              <AdminServices><HTTPS>Enable</HTTPS><SSH>Disable</SSH></AdminServices>
              <NetworkServices><DNS>Disable</DNS><Ping>Enable</Ping></NetworkServices>
              <VPNServices><IPsec>Enable</IPsec><SSLVPN>Enable</SSLVPN></VPNServices>
              <OtherServices><UserPortal>Disable</UserPortal><SNMP>Disable</SNMP></OtherServices></ApplianceAccess></Zone>
            <Zone transactionid=""><Name>DMZ</Name><Type>DMZ</Type><Description>ZZZQA Server</Description><ApplianceAccess>
              <AdminServices><HTTPS>Disable</HTTPS><SSH>Disable</SSH></AdminServices></ApplianceAccess></Zone>
            """,
        ["Interface"] = """
            <Interface transactionid=""><Name>Port1</Name><Hardware>Port1</Hardware><NetworkZone>LAN</NetworkZone><IPv4Configuration>Enable</IPv4Configuration>
              <IPv4Assignment>Static</IPv4Assignment><IPAddress>192.0.2.1</IPAddress><Netmask>255.255.255.0</Netmask><MTU>1500</MTU>
              <Status>Connected, 1000 Mbps - Full Duplex, FEC off</Status><InterfaceStatus>ON</InterfaceStatus></Interface>
            <Interface transactionid=""><Name>Port2</Name><Hardware>Port2</Hardware><NetworkZone>WAN</NetworkZone><IPv4Configuration>Enable</IPv4Configuration>
              <IPv4Assignment>PPPoE</IPv4Assignment><Username>zzzqa-pppoe-konto</Username><Password hashform="mode1">zzzqaPppoeGeheim</Password>
              <Status>Connected</Status></Interface>
            <Interface transactionid=""><Name>ZZZQA DMZ-Netz</Name><Hardware>Port3</Hardware><NetworkZone>DMZ</NetworkZone>
              <IPv4Assignment>Static</IPv4Assignment><IPAddress>198.51.100.1</IPAddress><Netmask>255.255.255.0</Netmask><Status>Disconnected</Status></Interface>
            """,
        ["LAG"] = """
            <LAG transactionid=""><Name>ZZZQA Bündel</Name><Hardware>lag1</Hardware><MemberInterface><Interface>Port5</Interface><Interface>Port6</Interface></MemberInterface>
              <Mode>802.3ad(LACP)</Mode><NetworkZone>LAN</NetworkZone><IPAssignment>Static</IPAssignment><IPv4Address>203.0.113.1</IPv4Address>
              <Netmask>255.255.255.128</Netmask><InterfaceStatus>ON</InterfaceStatus></LAG>
            """,
        ["VLAN"] = """
            <VLAN transactionid=""><Name>ZZZQA Gäste</Name><Hardware>Port1.10</Hardware><Interface>Port1</Interface><Zone>LAN</Zone><VLANID>10</VLANID>
              <IPv4Configuration>Enable</IPv4Configuration><IPv4Assignment>Static</IPv4Assignment><IPAddress>203.0.113.129</IPAddress><Netmask>255.255.255.128</Netmask>
              <Status>Connected</Status></VLAN>
            <VLAN transactionid=""><Name>ZZZQA Glasfaser</Name><Hardware>Port2.20</Hardware><Interface>Port2</Interface><Zone>WAN</Zone><VLANID>20</VLANID>
              <IPv4Assignment>PPPoE</IPv4Assignment><Username>zzzqa-pppoe-konto</Username><Password hashform="mode1">zzzqaVlanPppGeheim</Password></VLAN>
            """,
        ["Alias"] = """
            <Alias transactionid=""><Name>Port1:0</Name><Interface>Port1</Interface><IPFamily>IPv4</IPFamily><IPAddress>192.0.2.2</IPAddress><Netmask>255.255.255.0</Netmask></Alias>
            """,
        ["FirewallRule"] = $"""
            <FirewallRule transactionid=""><Name>ZZZQA Alles</Name><Description/><IPFamily>IPv4</IPFamily><Status>Enable</Status><Position>Top</Position>
              <PolicyType>Network</PolicyType><NetworkPolicy><Action>Accept</Action><LogTraffic>Enable</LogTraffic><SkipLocalDestined>Disable</SkipLocalDestined>
              <SourceZones><Zone>LAN</Zone></SourceZones><DestinationZones><Zone>WAN</Zone></DestinationZones><Schedule>All The Time</Schedule></NetworkPolicy></FirewallRule>
            <FirewallRule transactionid=""><Name>ZZZQA Web</Name><Description>Ticket 4711, PSK {CommentSecret}</Description><Status>Enable</Status>
              <PolicyType>Network</PolicyType><NetworkPolicy><Action>Accept</Action><LogTraffic>Disable</LogTraffic>
              <SourceZones><Zone>LAN</Zone></SourceZones><SourceNetworks><Network>ZZZQA Netz LAN</Network></SourceNetworks>
              <Services><Service>HTTP</Service><Service>HTTPS</Service></Services><DestinationZones><Zone>WAN</Zone></DestinationZones></NetworkPolicy></FirewallRule>
            <FirewallRule transactionid=""><Name>ZZZQA Alt</Name><Status>Disable</Status><PolicyType>Network</PolicyType>
              <NetworkPolicy><Action>Drop</Action><LogTraffic>Enable</LogTraffic><SourceZones><Zone>DMZ</Zone></SourceZones></NetworkPolicy></FirewallRule>
            <FirewallRule transactionid=""><Name>ZZZQA Ausnahme</Name><Status>Enable</Status><PolicyType>Network</PolicyType>
              <NetworkPolicy><Action>Accept</Action><LogTraffic>Enable</LogTraffic><SourceZones><Zone>LAN</Zone></SourceZones>
              <Exclusions><SourceNetworks><Network>ZZZQA Gast</Network></SourceNetworks></Exclusions></NetworkPolicy></FirewallRule>
            <FirewallRule transactionid=""><Name>ZZZQA Benutzer</Name><Status>Enable</Status><PolicyType>User</PolicyType>
              <UserPolicy><Action>Accept</Action><LogTraffic>Enable</LogTraffic><MatchIdentity>Enable</MatchIdentity>
              <Identity><Member>ZZZQA Gruppe Vertrieb</Member></Identity></UserPolicy></FirewallRule>
            <FirewallRule transactionid=""><Name>ZZZQA Ablehnen</Name><Status>Enable</Status><PolicyType>Network</PolicyType>
              <NetworkPolicy><Action>Reject</Action><LogTraffic>Enable</LogTraffic><SourceZones><Zone>WAN</Zone></SourceZones>
              <DestinationNetworks><Network>Any</Network></DestinationNetworks></NetworkPolicy></FirewallRule>
            <FirewallRule transactionid=""><Name>ZZZQA WAF</Name><Status>Enable</Status><PolicyType>HTTPBased</PolicyType>
              <HTTPBasedPolicy><HostedAddress>#Port2</HostedAddress></HTTPBasedPolicy></FirewallRule>
            """,
        ["IPHost"] = """
            <IPHost transactionid=""><Name>ZZZQA Server</Name><IPFamily>IPv4</IPFamily><HostType>IP</HostType><IPAddress>192.0.2.10</IPAddress></IPHost>
            <IPHost transactionid=""><Name>ZZZQA Netz LAN</Name><IPFamily>IPv4</IPFamily><Description>ZZZQA internes Netz</Description><HostType>Network</HostType>
              <IPAddress>192.0.2.0</IPAddress><Subnet>255.255.255.0</Subnet></IPHost>
            <IPHost transactionid=""><Name>ZZZQA Bereich</Name><HostType>IPRange</HostType><StartIPAddress>192.0.2.100</StartIPAddress><EndIPAddress>192.0.2.199</EndIPAddress></IPHost>
            """,
        ["IPHostGroup"] = """
            <IPHostGroup transactionid=""><Name>ZZZQA Gruppe</Name><HostList><Host>ZZZQA Server</Host><Host>ZZZQA Bereich</Host></HostList></IPHostGroup>
            """,
        ["FQDNHost"] = """
            <FQDNHost transactionid=""><Name>ZZZQA Update</Name><FQDN>update.example.invalid</FQDN></FQDNHost>
            """,
        ["Services"] = """
            <Services transactionid=""><Name>ZZZQA Web8443</Name><Type>TCPorUDP</Type><ServiceDetails><ServiceDetail><Protocol>TCP</Protocol>
              <SourcePort>1:65535</SourcePort><DestinationPort>8443</DestinationPort></ServiceDetail></ServiceDetails></Services>
            <Services transactionid=""><Name>ZZZQA Ping</Name><Type>ICMP</Type><ServiceDetails><ServiceDetail><ICMPType>Echo</ICMPType><ICMPCode>Any Code</ICMPCode></ServiceDetail></ServiceDetails></Services>
            <Services transactionid=""><Name>ZZZQA GRE</Name><Type>IP</Type><ServiceDetails><ServiceDetail><ProtocolName>GRE</ProtocolName></ServiceDetail></ServiceDetails></Services>
            """,
        ["ServiceGroup"] = """
            <ServiceGroup transactionid=""><Name>ZZZQA Webdienste</Name><ServiceList><Service>HTTP</Service><Service>HTTPS</Service><Service>ZZZQA Web8443</Service></ServiceList></ServiceGroup>
            """,
        ["NATRule"] = """
            <NATRule transactionid=""><Name>ZZZQA Ausgehend</Name><IPFamily>IPv4</IPFamily><Status>Enable</Status><LinkedFirewallrule>ZZZQA Alles</LinkedFirewallrule>
              <OriginalSourceNetworks><Network>ZZZQA Netz LAN</Network></OriginalSourceNetworks><TranslatedSource>MASQ</TranslatedSource>
              <TranslatedDestination>Original</TranslatedDestination><TranslatedService>Original</TranslatedService>
              <OutboundInterfaces><Interface>Port2</Interface></OutboundInterfaces></NATRule>
            <NATRule transactionid=""><Name>ZZZQA Webserver</Name><Status>Disable</Status><LinkedFirewallrule>None</LinkedFirewallrule>
              <OriginalDestinationNetworks><Network>#Port2</Network></OriginalDestinationNetworks><TranslatedSource>Original</TranslatedSource>
              <TranslatedDestination>ZZZQA Server</TranslatedDestination><OriginalServices><Service>HTTPS</Service></OriginalServices>
              <TranslatedService>Original</TranslatedService><InboundInterfaces><Interface>Port2</Interface></InboundInterfaces><Description>ZZZQA Veröffentlichung</Description></NATRule>
            <NATRule transactionid=""><Name>ZZZQA Port</Name><Status>Enable</Status><TranslatedSource>Original</TranslatedSource>
              <TranslatedDestination>ZZZQA Server</TranslatedDestination><OriginalServices><Service>HTTPS</Service></OriginalServices>
              <TranslatedService>ZZZQA Web8443</TranslatedService></NATRule>
            """,
        ["VPNIPSecConnection"] = """
            <VPNIPSecConnection transactionid=""><Configuration><Name>ZZZQA-Filiale</Name><Description>ZZZQA Standort</Description>
              <ConnectionType>SiteToSite</ConnectionType><Policy>IKEv2</Policy><ActionOnVPNRestart>Initiate</ActionOnVPNRestart>
              <AuthenticationType>PresharedKey</AuthenticationType><PresharedKey hashform="mode1">zzzqaPskGeheim</PresharedKey>
              <RemoteRSAKey>zzzqaRsaGeheim</RemoteRSAKey><LocalWANPort>Port2</LocalWANPort><RemoteHost>203.0.113.50</RemoteHost>
              <LocalSubnet>ZZZQA Netz LAN</LocalSubnet><RemoteNetwork><Network>ZZZQA Netz Filiale</Network></RemoteNetwork>
              <UserAuthenticationMode>AsClient</UserAuthenticationMode><Username>zzzqa-xauth</Username><Password hashform="mode1">zzzqaXauthGeheim</Password>
              <Status>Active</Status></Configuration></VPNIPSecConnection>
            <VPNIPSecConnection transactionid=""><Configuration><Name>ZZZQA-Mobil</Name><ConnectionType>RemoteAccess</ConnectionType>
              <Policy>DefaultRemoteAccess</Policy><AuthenticationType>DigitalCertificate</AuthenticationType><LocalWANPort>Port2</LocalWANPort>
              <Status>Deactive</Status></Configuration></VPNIPSecConnection>
            """,
        ["SSLVPNPolicy"] = """
            <SSLVPNPolicy transactionid=""><TunnelPolicy><Name>ZZZQA Mitarbeiter</Name><PolicyMembers><Member>ZZZQA Gruppe Vertrieb</Member></PolicyMembers>
              <UseAsDefaultGateway>off</UseAsDefaultGateway></TunnelPolicy></SSLVPNPolicy>
            """,
        ["UnicastRoute"] = """
            <UnicastRoute transactionid=""><IPFamily>IPv4</IPFamily><DestinationIP>198.51.100.0</DestinationIP><Netmask>255.255.255.0</Netmask>
              <Gateway>192.0.2.254</Gateway><Interface>Port1</Interface><Distance>0</Distance><AdministrativeDistance>1</AdministrativeDistance></UnicastRoute>
            """,
        ["DNS"] = """
            <DNS transactionid=""><IPv4Settings><ObtainDNSFrom>Static</ObtainDNSFrom><DNSIPList><DNS1>192.0.2.53</DNS1><DNS2>192.0.2.54</DNS2><DNS3/></DNSIPList></IPv4Settings>
              <IPv6Settings><ObtainDNSFrom>DHCP</ObtainDNSFrom><DNSIPList><DNS1/><DNS2/><DNS3/></DNSIPList></IPv6Settings></DNS>
            """,
        ["Time"] = """
            <Time transactionid=""><TimeZone>Europe/Berlin</TimeZone><PredefinedNTPServer>Disable</PredefinedNTPServer>
              <CustomNTPServer><NTPServer>192.0.2.123</NTPServer><NTPServer>ntp.example.invalid</NTPServer></CustomNTPServer></Time>
            """,
        ["SyslogServers"] = """
            <SyslogServers transactionid=""><Name>ZZZQA Syslog</Name><ServerAddress>192.0.2.70</ServerAddress><Port>514</Port>
              <EnableSecureConnection>Disable</EnableSecureConnection><Facility>DAEMON</Facility></SyslogServers>
            """,
        ["SNMPCommunity"] = """
            <SNMPCommunity transactionid=""><Name>zzzqaCommunityGeheim</Name><IPAddress>192.0.2.80</IPAddress>
              <Supportv1ProtocolVersion>Disable</Supportv1ProtocolVersion><Supportv2cProtocolVersion>Enable</Supportv2cProtocolVersion></SNMPCommunity>
            """,
        ["User"] = """
            <User transactionid=""><Username>admin</Username><Name>ZZZQA Admin Person</Name><Password hashform="mode1">zzzqaUserPwGeheim</Password>
              <PasswordHash>$2a$10$zzzqaHashGeheim</PasswordHash><UserType>Administrator</UserType><Profile>Administrator</Profile>
              <EmailList><EmailID>zzzqa.admin@example.invalid</EmailID></EmailList><LoginRestrictionForAppliance>AnyNode</LoginRestrictionForAppliance><Status>Active</Status></User>
            <User transactionid=""><Username>zzzqa-lesend</Username><Name>ZZZQA Lesekonto</Name><UserType>Administrator</UserType><Profile>ZZZQA Nur lesen</Profile>
              <LoginRestrictionForAppliance>SelectedNodes</LoginRestrictionForAppliance><AdminAccessNodeList><IPAddress>192.0.2.5</IPAddress></AdminAccessNodeList>
              <Status>Deactive</Status></User>
            <User transactionid=""><Username>zzzqa.erika</Username><Name>ZZZQA Erika Musterfrau</Name><PasswordHash>$2a$10$zzzqaHashGeheim</PasswordHash>
              <UserType>User</UserType><EmailList><EmailID>zzzqa.erika@example.invalid</EmailID></EmailList><Group>ZZZQA Gruppe Vertrieb</Group><Status>Active</Status></User>
            """,
    };

    /// <summary>Ganze Antwort mit bestätigter Anmeldung.</summary>
    public static string Wrap(string records) =>
        $"<Response APIVersion=\"2000.2\" IPS_CAT_VER=\"1\"><Login><status>Authentication Successful</status></Login>{records}</Response>";

    /// <summary>Leere Liste, wie die API sie meldet.</summary>
    public static string Zero(string entity) => $"<{entity} transactionid=\"\"><Status>Number of records Zero.</Status></{entity}>";
}
