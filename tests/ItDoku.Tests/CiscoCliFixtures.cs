namespace ItDoku.Tests;

/// <summary>
/// Outputs of a Cisco Catalyst 9800 (IOS-XE 17.x) via the SSH CLI, following the examples from Cisco documents (blog "Wireless
/// Catalyst 9800 WLC KPIs", web auth and WPA3 guide, TechNote 213911); anonymized. The configuration contains decoys
/// (ZZZCANARY…) in every line with a key, so that the tests show that none gets into the Wi-Fi model.
/// </summary>
internal static class CiscoCliFixtures
{
    public const string Version = """
        Cisco IOS XE Software, Version 17.09.05
        Cisco IOS Software [Cupertino], C9800 Software (C9800_IOSXE-K9), Version 17.9.5, RELEASE SOFTWARE (fc2)
        Technical Support: http://www.cisco.com/techsupport

        zzzqa-wlc01 uptime is 5 weeks, 1 day, 2 hours, 7 minutes
        System image file is "bootflash:packages.conf"

        cisco C9800-40-K9 (KATAR) processor (revision KATAR) with 9916742K/6147K bytes of memory.
        Processor board ID ZZZQA9840SN
        """;

    public const string Inventory = """
        NAME: "Chassis", DESCR: "Cisco C9800-40-K9 Chassis"
        PID: C9800-40-K9       , VID: V02  , SN: ZZZQA9840SN

        NAME: "Power Supply Module 0", DESCR: "Cisco 750W AC Power Supply"
        PID: C9800-AC-750W     , VID: V01  , SN: ZZZQAPS01
        """;

    public const string IpBrief = """
        Interface              IP-Address      OK? Method Status                Protocol
        GigabitEthernet0       unassigned      YES unset  down                  down
        TenGigabitEthernet0/0/0 unassigned     YES unset  up                    up
        Vlan10                 192.0.2.9       YES NVRAM  up                    up
        """;

    // With timestamp header (exec prompt timestamp), spaces in the location, a long name and an empty location.
    public const string ApSummary = """

        Load for five secs: 0%/0%; one minute: 0%; five minutes: 0%
        Time source is NTP, 09:18:03.363 CET Tue Dec 1 2026

        Number of APs: 3

        AP Name               Slots    AP Model              Ethernet MAC    Radio MAC       Location                          Country     IP Address                                 State
        -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
        zzzqa-ap-hall-fl2-very-long  3 C9130AXI-E            0200.0000.0031  0200.0000.1001  default location                  DE          192.0.2.31                                 Registered
        zzzqa-ap-depot          2      AIR-AP1852I-E-K9      0200.0000.0032  0200.0000.1002                                    DE          192.0.2.32                                 Registered
        zzzqa-ap-new            2      C9120AXI-E            0200.0000.0033  0200.0000.1003  Hall 3, Gate B                    DE          192.0.2.33                                 Downloading
        """;

    public const string ApTags = """

        Number of APs: 3

        AP Name   AP Mac      Site Tag Name     Policy Tag Name     RF Tag Name   Misconfigured    Tag Source
        ----------------------------------------------------------------------------------------------------------
        zzzqa-ap-hall-fl2-very-long  0200.0000.0031   ZZZQA-Main   ZZZQA-PT   default-rf-tag    No      Static
        zzzqa-ap-depot  0200.0000.0032   ZZZQA-Depot   ZZZQA-PT2   default-rf-tag    No      Location
        zzzqa-ap-new  0200.0000.0033   default-site-tag   default-policy-tag   default-rf-tag    Yes     Default
        """;

    public const string Radio24 = """

        AP Name  Mac Address     Slot    Admin State    Oper State    Width    Txpwr           Channel    Mode
        ---------------------------------------------------------------------------------------------------------------------------------------------------------
        zzzqa-ap-hall-fl2-very-long    0200.0000.1001  0       Enabled        Up            20       *1/8 (23 dBm)    (6)*      Local
        zzzqa-ap-depot    0200.0000.1002  0       Disabled       Down          20       *1/8 (20 dBm)    (1)*      Flex
        """;

    // Slot 2 before slot 1: the order in the document comes from the slot number, not from the output.
    public const string Radio5 = """

        AP Name  MAC Address     Slot    Admin State    Oper State    Width    Txpwr           Channel    Mode
        ---------------------------------------------------------------------------------------------------------------------------------------------------------
        zzzqa-ap-hall-fl2-very-long    0200.0000.1001  2       Enabled        Down          20       *1/8 (15 dBm)   (100)*        Local
        zzzqa-ap-hall-fl2-very-long    0200.0000.1001  1       Enabled        Up            40       *2/8 (21 dBm)    (36)*      Local
        zzzqa-ap-depot    0200.0000.1002  1       Enabled        Up            80       *2/8 (19 dBm)    (52)       Flex
        """;

    public const string Rejected = """
                              ^
        % Invalid input detected at '^' marker.
        """;

    public const string WlanSummary = """
        Number of WLANs: 6

        ID    Profile Name    SSID        Status        Security
        -------------------------------------------------------------------------------------------
        1     ZZZQA-Corp      ZZZQA Office  UP          [WPA2][802.1x][AES]
        2     ZZZQA-Psk       ZZZQA Depot   UP          [WPA2][PSK][AES]
        3     ZZZQA-Guest      ZZZQA Guest   UP          [open],[Web Auth]
        4     ZZZQA-Wep       ZZZQA Old     DOWN        [WEP]
        5     ZZZQA-Sae       ZZZQA New     UP          [WPA3][SAE][AES]
        6     ZZZQA-Only       ZZZQA Only    DOWN        [WPA2][PSK][AES]
        """;

    public const string Config = """
        Building configuration...

        Current configuration : 4242 bytes
        !
        version 17.9
        hostname zzzqa-wlc01
        !
        username zzzqa-admin privilege 15 secret 9 $9$ZZZCANARY70abc
        username zzzqa-ro password 0 ZZZCANARY71
        !
        aaa new-model
        aaa group server radius ZZZQA-ISE
         server name ZZZQA-ISE1
         server name ZZZQA-ISE2
        !
        radius server ZZZQA-ISE1
         address ipv4 192.0.2.10 auth-port 1812 acct-port 1813
         key 7 ZZZCANARY72
        !
        radius server ZZZQA-ISE2
         address ipv4 192.0.2.11 auth-port 1812 acct-port 0
         pac key ZZZCANARY73
        !
        radius server ZZZQA-NPS
         address ipv6 2001:db8::10 auth-port 1645
         key ZZZCANARY74
        !
        aaa server radius dynamic-author
         client 192.0.2.10 server-key ZZZCANARY75
        !
        snmp-server community ZZZCANARY76 RO
        !
        wireless profile policy ZZZQA-PP-Office
         vlan 10
         no shutdown
        wireless profile policy ZZZQA-PP-Guest
         vlan ZZZQA-GUEST
         no shutdown
        wireless profile policy ZZZQA-PP-Off
         description "disabled"
        !
        wireless tag policy ZZZQA-PT
         wlan ZZZQA-Corp policy ZZZQA-PP-Office
         wlan ZZZQA-Guest policy ZZZQA-PP-Guest
         wlan ZZZQA-Psk policy ZZZQA-PP-Office
        wireless tag policy ZZZQA-PT2
         wlan ZZZQA-Psk policy ZZZQA-PP-Guest
        !
        wlan ZZZQA-Corp 1 "ZZZQA Office"
         security dot1x authentication-list ZZZQA-ISE
         no shutdown
        wlan ZZZQA-Psk 2 "ZZZQA Depot"
         no security wpa akm dot1x
         security wpa wpa1
         security wpa akm psk
         security wpa psk set-key ascii 8 ZZZCANARY77
         no shutdown
        wlan ZZZQA-Guest 3 "ZZZQA Guest"
         no broadcast-ssid
         no security wpa
         no security wpa wpa2
         no security wpa akm dot1x
         security web-auth authentication-list ZZZQA-WEB
         no shutdown
        wlan ZZZQA-Wep 4 "ZZZQA Old"
         no security wpa
         security static-wep-key encryption 104 ascii 0 ZZZCANARY78 1
         shutdown
        wlan ZZZQA-Sae 5 "ZZZQA New"
         no security wpa akm dot1x
         no security wpa wpa2
         security wpa wpa3
         security wpa akm sae
         security wpa psk set-key ascii 0 ZZZCANARY79
         no shutdown
        wlan ZZZQA-Extra 7 "ZZZQA Extra"
         no security wpa akm dot1x
         security wpa akm psk
         security wpa psk set-key ascii 0 ZZZCANARY80
        !
        ap profile zzzqa-ap
         mgmtuser username zzzqa-ap password 0 ZZZCANARY81 secret 0 ZZZCANARY82
        !
        end
        """;

    public const string Canary = "ZZZCANARY";
}
