namespace ItDoku.Tests;

/// <summary>
/// Anonymisierte Beispielausgaben je Plattform (Dokumentationsadressen 192.0.2.0/24, 198.51.100.0/24; Namen mit „zzzqa“).
/// Jedes Geheimnis in den Konfigurationen enthält „ZZZCANARY“: Der Leck-Test prüft, dass keines davon die Schwärzung übersteht.
/// Nach Herstellerdokumentation nachgebaut, nicht von echten Geräten mitgeschnitten.
/// </summary>
internal static class NetCliFixtures
{
    public const string Canary = "ZZZCANARY";

    // ---------- Cisco IOS / IOS-XE ----------

    public const string CiscoVersion = """
        Cisco IOS XE Software, Version 17.09.04a
        Cisco IOS Software [Cupertino], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 17.9.4a, RELEASE SOFTWARE (fc3)
        Technical Support: http://www.cisco.com/techsupport

        zzzqa-sw01 uptime is 3 weeks, 2 days, 4 hours, 1 minute
        Uptime for this control processor is 3 weeks, 2 days, 4 hours, 3 minutes
        System image file is "flash:packages.conf"

        cisco C9300-48P (X86) processor with 1419044K/6147K bytes of memory.
        Processor board ID FOC2233ZZZQ
        Base Ethernet MAC Address          : 00:00:5e:00:53:01
        Model Number                       : C9300-48P
        System Serial Number               : FOC2233ZZZQ
        """;

    public const string CiscoInventory = """
        NAME: "c93xx Stack", DESCR: "c93xx Stack"
        PID: C9300-48P         , VID: V02  , SN: FOC2233ZZZQ

        NAME: "Switch 1", DESCR: "C9300-48P"
        PID: C9300-48P         , VID: V02  , SN: FOC2233ZZZQ
        """;

    public const string CiscoInterfaces = """

        Port      Name               Status       Vlan       Duplex  Speed Type
        Gi1/0/1   Uplink zzzqa-sw02  connected    trunk        a-full a-1000 10/100/1000BaseTX
        Gi1/0/2                      notconnect   10             auto   auto 10/100/1000BaseTX
        Te1/1/1                      disabled     1              full    10G SFP-10GBase-SR
        """;

    public const string CiscoIpBrief = """
        Interface              IP-Address      OK? Method Status                Protocol
        Vlan1                  unassigned      YES NVRAM  administratively down down
        Vlan10                 192.0.2.10      YES NVRAM  up                    up
        GigabitEthernet0/0     unassigned      YES NVRAM  down                  down
        """;

    public const string CiscoVlans = """

        VLAN Name                             Status    Ports
        ---- -------------------------------- --------- -------------------------------
        1    default                          active    Te1/1/2, Te1/1/3
        10   Server                           active    Gi1/0/2, Gi1/0/3, Gi1/0/4
                                                        Gi1/0/5
        20   Clients                          active
        1002 fddi-default                     act/unsup
        """;

    public const string CiscoLldp = """
        ------------------------------------------------
        Local Intf: Gi1/0/1
        Chassis id: 0000.5e00.5302
        Port id: Gi1/0/48
        Port Description: Uplink zzzqa-sw01
        System Name: zzzqa-sw02

        System Description:
        Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E8

        Time remaining: 101 seconds
        System Capabilities: B,R
        Enabled Capabilities: B
        Management Addresses:
            IP: 192.0.2.11
        Auto Negotiation - supported, enabled

        ------------------------------------------------
        Local Intf: Gi1/0/7
        Chassis id: 0000.5e00.5399
        Port id: 0000.5e00.5399
        System Name: zzzqa-ap01

        Total entries displayed: 2
        """;

    public const string CiscoCdp = """
        -------------------------
        Device ID: zzzqa-sw02.example.invalid
        Entry address(es):
          IP address: 192.0.2.11
        Platform: cisco WS-C2960X-48FPD-L,  Capabilities: Switch IGMP
        Interface: GigabitEthernet1/0/1,  Port ID (outgoing port): GigabitEthernet1/0/48
        Holdtime : 151 sec
        """;

    public const string CiscoConfig = """
        Building configuration...

        Current configuration : 9876 bytes
        !
        version 17.9
        service password-encryption
        hostname zzzqa-sw01
        !
        enable secret 9 $9$ZZZCANARY1abcdefghijklmnop
        enable password 7 0822455D0A16ZZZCANARY2
        username zzzqa-admin privilege 15 secret 9 $9$ZZZCANARY3xyz
        username zzzqa-ops password 0 ZZZCANARY4
        aaa new-model
        aaa authentication login default group tacacs+ local
        tacacs server ZZZQA-TAC
         address ipv4 198.51.100.5
         key 7 ZZZCANARY5
        radius-server host 198.51.100.6 key ZZZCANARY6
        ip name-server 198.51.100.53 198.51.100.54
        ntp authentication-key 1 md5 ZZZCANARY7 7
        ntp server 198.51.100.123
        logging host 198.51.100.99
        snmp-server community ZZZCANARY8 RO
        snmp-server user zzzqa-snmp ZZZQAGROUP v3 auth sha ZZZCANARY9 priv aes 128 ZZZCANARY10
        snmp-server host 198.51.100.77 version 2c ZZZCANARY11
        key chain ZZZQA-KC
         key 1
          key-string 7 ZZZCANARY12
        interface Vlan10
         ip address 192.0.2.10 255.255.255.0
         ip ospf message-digest-key 1 md5 ZZZCANARY13
        crypto isakmp key ZZZCANARY14 address 198.51.100.200
        crypto pki certificate chain ZZZQA-TP
         certificate self-signed 01
          3082022B ZZZCANARY15 30820194 A0030201 02020101 300D0609 2A864886
          F70D0101 05050030 31312F30 2D060355 04031326 494F532D 53656C66
                quit
        interface Vlan20
         standby 1 authentication ZZZCANARY17
         vrrp 2 authentication text ZZZCANARY18
         glbp 3 authentication text ZZZCANARY19
         ip nhrp authentication ZZZCANARY60
        archive
         path scp://zzzqa:ZZZCANARY61@198.51.100.9/$h-$t
        snmp mib community-map ZZZCANARY62 context zzzqa
        event manager environment _password ZZZCANARY63
        interface FortyGigabitEthernet1/0/1
         description "ZZZQA uplink"
        ip http server
        line vty 0 4
         transport input ssh telnet
         password 7 ZZZCANARY16
        end
        """;

    /// <summary>
    /// Catalyst 9800 (IOS-XE, WLAN-Controller): Zeilen mit Geheimnissen nach Konfigurationsbeispielen von Cisco (Bootstrap-,
    /// WPA3-, MPSK-, iPSK-, 802.1X-AP-, Lokal-EAP-, LDAP-, Lobby- und RADIUS/TACACS-Anleitungen); Static WEP und Typ-9-Secret
    /// nach IOS-XE-Syntax ergänzt (dort nicht wörtlich belegt). Geheimnisse stehen auch mitten in der Zeile (mgmtuser).
    /// </summary>
    public const string C9800Config = """
        Building configuration...
        !
        version 17.12
        hostname zzzqa-wlc01
        username zzzqa-admin privilege 15 password 0 ZZZCANARY20
        username zzzqa-ro privilege 1 secret 9 $9$ZZZCANARY21xyz
        aaa new-model
        radius server ZZZQA-ISE
         address ipv4 198.51.100.5 auth-port 1812 acct-port 1813
         key 0 ZZZCANARY22
         automate-tester username dummy ignore-acct-port probe-on
         key 6 ZZZCANARY23
        radius server ZZZQA-ISE2
         address ipv4 198.51.100.6 auth-port 1812 acct-port 1813
         key ZZZCANARY24
        tacacs server ZZZQA-TAC
         address ipv4 198.51.100.7
         key 0 ZZZCANARY25
        aaa server radius dynamic-author
         client 198.51.100.5 server-key ZZZCANARY26
         client 198.51.100.6 server-key 6 ZZZCANARY27
        ldap server ZZZQA-AD
         ipv4 198.51.100.8
         bind authenticate root-dn zzzqa@example.invalid password 6 ZZZCANARY28
        user-name zzzqa-1x
         password 0 ZZZCANARY29
        aaa attribute list ZZZQA-NMSP
         attribute type password ZZZCANARY30
        nmsp cloud-services server token ZZZCANARY31
        ntp authentication-key 1 hmac-sha2-256 ZZZCANARY32
        ap profile zzzqa-ap
         mgmtuser username zzzqa-ap password 0 ZZZCANARY33 secret 0 ZZZCANARY34
         dot1x username zzzqa-dot1x password 0 ZZZCANARY35
         ssh
        ap profile zzzqa-ap8
         mgmtuser username zzzqa-ap8 password 8 ZZZCANARY36 secret 8 ZZZCANARY37
        wlan ZZZQA-Corp 1 ZZZQA-Corp
         security wpa psk set-key ascii 0 ZZZCANARY38
         security wpa akm psk
         no shutdown
        wlan ZZZQA-Sae 2 ZZZQA-Sae
         no security wpa wpa2
         security wpa wpa3
         security wpa akm sae
         security wpa psk set-key ascii 8 ZZZCANARY39
         no shutdown
        wlan ZZZQA-Hex 3 ZZZQA-Hex
         security wpa psk set-key hex 0 ZZZCANARY40
        wlan ZZZQA-Mpsk 4 ZZZQA-Mpsk
         security wpa wpa2 mpsk
          priority 0 set-key ascii 0 ZZZCANARY41
          priority 3 set-key hex 0 ZZZCANARY42
        wlan ZZZQA-Wep 5 ZZZQA-Wep
         security static-wep-key encryption 104 ascii 0 ZZZCANARY43 1
        wireless mobility group member mac-address 0000.5e00.5301 ip 198.51.100.40 group zzzqa
        end
        """;

    // ---------- Aruba-CX ----------

    public const string CxVersion = """
        -----------------------------------------------------------------------------
        ArubaOS-CX
        (c) Copyright 2017-2024 Hewlett Packard Enterprise Development LP
        -----------------------------------------------------------------------------
        Version      : FL.10.13.1000
        Build Date   : 2024-01-01 00:00:00 UTC
        Build ID     : ArubaOS-CX:FL.10.13.1000:000000000000:202401010000
        Build SHA    : 0000000000000000000000000000000000000000
        Hot Patches  :
        Active Image : primary
        """;

    public const string CxSystem = """
        Hostname                    : zzzqa-cx01
        System Description          : FL.10.13.1000
        System Contact              :
        System Location             :

        Vendor                      : Aruba
        Product Name                : JL658A 6300M 24SFP+ 4SFP56 Swch
        Chassis Serial Nbr          : SG0ZZZQ001
        Base MAC Address            : 00:00:5e:00:53:21
        ArubaOS-CX Version          : FL.10.13.1000

        Time Zone                   : UTC

        Up Time                     : 2 weeks, 1 day, 3 hours, 12 minutes
        CPU Util (%)                : 4
        """;

    public const string CxInterfaces = """
        --------------------------------------------------------------------------------------------------------
        Port       Native  Mode   Type           Enabled Status  Reason                  Speed   Description
                   VLAN                                                                  (Mb/s)
        --------------------------------------------------------------------------------------------------------
        1/1/1      1       trunk  SFP+DAC3       yes     up                              10000   Uplink zzzqa-sw01
        1/1/2      10      access SFP+SR         yes     down    Waiting for link        --      --
        """;

    public const string CxVlans = """
        --------------------------------------------------------------------------------------------
        VLAN  Name                              Status  Reason          Type      Interfaces
        --------------------------------------------------------------------------------------------
        1     DEFAULT_VLAN_1                    up      ok              default   1/1/1
        10    Server                            up      ok              static    1/1/1-1/1/2
        """;

    public const string CxLldp = """
        Port                           : 1/1/1
        Neighbor Entries               : 1
        Neighbor Entries Deleted       : 0
        Neighbor Chassis-Name          : zzzqa-sw01
        Neighbor Chassis-Description   : Cisco IOS Software
        Neighbor Chassis-ID            : 00:00:5e:00:53:01
        Neighbor Management-Address    : 192.0.2.10
        Chassis Capabilities Available : Bridge, Router
        Neighbor Port-ID               : Gi1/0/2
        Neighbor Port-Desc             : Uplink zzzqa-cx01
        TTL                            : 120
        """;

    public const string CxConfig = """
        Current configuration:
        !
        !Version ArubaOS-CX FL.10.13.1000
        !export-password: default
        hostname zzzqa-cx01
        user admin group administrators password ciphertext AQBapZZZCANARY20aaaaaaaaaaaaaaaaaaaaaaaaaaaa
        ntp server 198.51.100.123 iburst
        logging 198.51.100.99
        ip dns server-address 198.51.100.53
        radius-server host 198.51.100.6 key ciphertext AQBapZZZCANARY21bbbbbbbbbbbbbbbbbbbbbb
        tacacs-server host 198.51.100.5 key plaintext ZZZCANARY22
        snmp-server community ZZZCANARY23
        snmpv3 user zzzqa-snmp auth sha auth-pass ciphertext ZZZCANARY24 priv aes priv-pass ciphertext ZZZCANARY25
        ssh server vrf mgmt
        user zzzqa-ops group operators password plaintext ZZZCANARY26
        crypto pki certificate zzzqa
            -----BEGIN CERTIFICATE-----
            MIIBZZZCANARY27kjhasdkjhaskdjhaskjdhaksjdhkajshdkjashdkjah
            -----END CERTIFICATE-----
        vlan 1,10
        interface 1/1/1
            no shutdown
            description Uplink zzzqa-sw01
        """;

    // ---------- ProCurve / ArubaOS-Switch ----------

    public const string ProCurveSystem = """

         Status and Counters - General System Information

          System Name        : zzzqa-hp01
          System Contact     :
          System Location    :

          MAC Age Time (sec) : 300

          Time Zone          : 0
          Daylight Time Rule : None

          Software revision  : WC.16.10.0012        Base MAC Addr      : 00005e-005331
          ROM Version        : WC.16.01.0004        Serial Number      : CN0ZZZQ0P1

          Up Time            : 30 days              Memory   - Total   : 330,059,264
          CPU Util (%)       : 3                               Free    : 159,465,628
        """;

    public const string ProCurveModules = """

         Status and Counters - Module Information

          Chassis: 2930F-24G-PoE+-4SFP+ JL261A         Serial Number:   CN0ZZZQ0P1
        """;

    public const string ProCurveInterfaces = """

         Status and Counters - Port Status

                                  | Intrusion                           MDI  Flow Bcast
          Port         Type       | Alert     Enabled Status Mode       Mode Ctrl Limit
          ------------ ---------- + --------- ------- ------ ---------- ---- ---- -----
          1            100/1000T  | No        Yes     Up     1000FDx    MDIX off  0
          2            100/1000T  | No        Yes     Down   1000FDx    Auto off  0
          25           SFP+SR     | No        Yes     Up     10GigFD    NA   off  0
        """;

    public const string ProCurveVlans = """

         Status and Counters - VLAN Information

          Maximum VLANs to support : 256
          Primary VLAN : DEFAULT_VLAN
          Management VLAN :

          VLAN ID Name                             | Status     Voice Jumbo
          ------- -------------------------------- + ---------- ----- -----
          1       DEFAULT_VLAN                     | Port-based No    No
          10      Server                           | Port-based No    No
        """;

    public const string ProCurveLldp = """

         LLDP Remote Device Information Detail

          Local Port   : 25
          ChassisType  : mac-address
          ChassisId    : 00 00 5e 00 53 21
          PortType     : local
          PortId       : 1/1/2
          SysName      : zzzqa-cx01
          System Descr : Aruba JL658A 6300M FL.10.13.1000
          PortDescr    : 1/1/2

          System Capabilities Supported  : bridge, router
          System Capabilities Enabled    : bridge, router

          Remote Management Address
             Type    : ipv4
             Address : 192.0.2.21
        """;

    public const string ProCurveConfig = """
        Running configuration:

        ; JL261A Configuration Editor; Created on release #WC.16.10.0012
        ; Ver #14:01.4f.f8.1d.9b.3f.bf.bb.ef.7c.59.fc.6b.fb.9f.fc.ff.ff.37.ef:01
        hostname "zzzqa-hp01"
        sntp server priority 1 198.51.100.123
        ip dns server-address priority 1 198.51.100.53
        logging 198.51.100.99
        radius-server host 198.51.100.6 key "ZZZCANARY30"
        snmp-server community "ZZZCANARY31" unrestricted
        snmpv3 user "zzzqa-snmp" auth sha "ZZZCANARY32" priv aes "ZZZCANARY33"
        password manager user-name "zzzqa-admin" sha1 "ZZZCANARY34aaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        password operator user-name "zzzqa-ops" plaintext "ZZZCANARY35"
        vlan 1
           name "DEFAULT_VLAN"
           untagged 1-28
           exit
        """;

    // ---------- HPE Comware ----------

    public const string ComwareVersion = """
        HPE Comware Software, Version 7.1.070, Release 3208P08
        Copyright (c) 2010-2023 Hewlett Packard Enterprise Development LP
        HPE 5130 24G 4SFP+ EI Switch uptime is 0 weeks, 5 days, 3 hours, 1 minute
        Last reboot reason : User reboot

        Boot image: flash:/5130ei-cmw710-boot-r3208p08.bin
        """;

    public const string ComwareManuinfo = """
        Slot 1 CPU 0:
        DEVICE_NAME          : 5130-24G-4SFP+ EI JG932A
        DEVICE_SERIAL_NUMBER : CN0ZZZQ0C1
        MAC_ADDRESS          : 0000-5E00-5341
        MANUFACTURING_DATE   : 2020-01-01
        VENDOR_NAME          : HPE
        """;

    public const string ComwareInterfaces = """
        Brief information on interfaces in route mode:
        Link: ADM - administratively down; Stby - standby
        Protocol: (s) - spoofing
        Interface            Link Protocol Primary IP      Description
        Vlan10               UP   UP       192.0.2.41

        Brief information on interfaces in bridge mode:
        Link: ADM - administratively down; Stby - standby
        Speed: (a) - auto
        Duplex: (a)/A - auto; H - half; F - full
        Type: A - access; T - trunk; H - hybrid
        Interface            Link Speed   Duplex Type PVID Description
        GE1/0/1              UP   1G(a)   F(a)   T    1    Uplink zzzqa-sw01
        GE1/0/2              DOWN auto    A      A    10
        """;

    public const string ComwareVlans = """
        Brief information about all VLANs:
        Supported Minimum VLAN ID: 1
        Supported Maximum VLAN ID: 4094
        Default VLAN ID: 1
        VLAN ID   Name                             Port
        1         VLAN 0001                        GE1/0/1 GE1/0/3
        10        Server                           GE1/0/2
        """;

    public const string ComwareLldp = """
        LLDP neighbor-information of port 1[GigabitEthernet1/0/1]:
        LLDP agent nearest-bridge:
         LLDP neighbor index : 1
         Update time         : 5 days, 3 hours, 0 minutes, 12 seconds
         Chassis type        : MAC address
         Chassis ID          : 0000-5e00-5301
         Port ID type        : Interface name
         Port ID             : Gi1/0/5
         Time to live        : 120
         Port description    : Downlink zzzqa-hp5130
         System name         : zzzqa-sw01
         System description  : Cisco IOS Software
         Management address type           : IPv4
         Management address                : 192.0.2.10
        """;

    public const string ComwareConfig = """
        #
         version 7.1.070, Release 3208P08
        #
         sysname zzzqa-h3c01
        #
         ntp-service unicast-server 198.51.100.123
        #
         info-center loghost 198.51.100.99
        #
         dns server 198.51.100.53
        #
        radius scheme zzzqa
         primary authentication 198.51.100.6
         key authentication cipher $c$3$ZZZCANARY40abcdef==
        #
        hwtacacs scheme zzzqa
         primary authentication 198.51.100.5
         key authentication simple ZZZCANARY41
        #
         snmp-agent community read cipher $c$3$ZZZCANARY42xyz==
         snmp-agent usm-user v3 zzzqa-snmp zzzqa cipher authentication-mode sha ZZZCANARY43 privacy-mode aes128 ZZZCANARY44
         snmp-agent target-host trap address udp-domain 198.51.100.77 params securityname ZZZCANARY45 v2c
        #
        local-user zzzqa-admin class manage
         password hash $h$6$ZZZCANARY46aaaaaaaaaaaaa
         service-type ssh
        #
         public-key peer zzzqa-key
          public-key-code begin
           30819F300D06092A864886F70D010101050003818D0030818902818100ZZZCANARY47
           C1D2E3F4A5B6
          public-key-code end
          peer-public-key end
        #
         telnet server enable
        #
        return
        """;

    // ---------- Dell OS10 ----------

    public const string Os10Version = """
        Dell EMC Networking OS10 Enterprise
        Copyright (c) 1999-2023 by Dell Inc. All Rights Reserved.
        OS Version: 10.5.4.0
        Build Version: 10.5.4.0.98
        Build Time: 2023-01-01T00:00:00+0000
        System Type: S4148F-ON
        Architecture: x86_64
        Up Time: 2 weeks 3 days 04:03:01
        """;

    public const string Os10Inventory = """
        Product               : S4148F-ON
        Description           : S4148F-ON 48x10GbE, 2x40GbE QSFP+, 4x100GbE QSFP28 Interface Module
        Software version      : 10.5.4.0
        Product Base          :
        Product Serial Number :
        Product Part Number   :

        Unit Type                     Part Number  Rev  Piece Part ID         Svc Tag  Exprs Svc Code
        -------------------------------------------------------------------------------------------------
        * 1  S4148F-ON                0ZZZQ1       A00  CN-0ZZZQ1-00000-000-0000  ZZZQ0D1  000 000 000 00
        """;

    public const string Os10Interfaces = """
        --------------------------------------------------------------------------------------------------
        Port            Description     Status   Speed    Duplex   Mode Vlan Tagged-Vlans
        --------------------------------------------------------------------------------------------------
        Eth 1/1/1       Uplink          up       10G      full     T    1    10
        Eth 1/1/2                       down     0        full     A    10   -
        """;

    public const string Os10Vlans = """
        Codes: * - Default VLAN, M - Management VLAN, R - Remote Port Mirroring VLANs,
               @ - Attached to Virtual Network, P - Primary, C - Community, I - Isolated
        Q: A - Access (Untagged), T - Tagged
            NUM    Status    Description                     Q Ports
        *   1      Active                                    A Eth1/1/1-1/1/54
            10     Active    Server                          T Eth1/1/1
        """;

    public const string Os10Lldp = """
        Remote Chassis ID Subtype: Mac address (4)
        Remote Chassis ID: 00:00:5e:00:53:01
        Remote Port Subtype: Interface name (5)
        Remote Port ID: Gi1/0/6
        Remote Port Description: Downlink zzzqa-os10
        Local Port ID: ethernet1/1/1
        Locally assigned remote Neighbor Index: 1
        Remote TTL: 120
        Information valid for next 101 seconds
        Time since last information change of this neighbor: 2 weeks
        Remote System Name: zzzqa-sw01
        Remote System Desc: Cisco IOS Software
        Remote Management Address (IPv4): 192.0.2.10
        --------------------------------------------------------------------------
        """;

    public const string Os10Config = """
        ! Version 10.5.4.0
        ! Last configuration change at Jan  1 00:00:00 2024
        !
        hostname zzzqa-os10
        username admin password $6$rounds=656000$ZZZCANARY50aaaaaaaaaaa role sysadmin priv-lvl 15
        ip name-server 198.51.100.53
        ntp server 198.51.100.123
        logging server 198.51.100.99
        radius-server host 198.51.100.6 key 9 ZZZCANARY51aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        snmp-server community ZZZCANARY52 ro
        snmp-server host 198.51.100.77 traps version 2c ZZZCANARY53 udp-port 162
        snmp-server user zzzqa-snmp zzzqa 3 auth sha ZZZCANARY54 priv aes ZZZCANARY55
        crypto ca-cert zzzqa
        -----BEGIN CERTIFICATE-----
        MIIZZZCANARY56xxxxxxxxxxxxxxxxxxxxxxx
        -----END CERTIFICATE-----
        crypto security-profile zzzqa
         certificate zzzqa-dev
        interface ethernet1/1/1
         description zzzqa-after-profile
        """;
}
