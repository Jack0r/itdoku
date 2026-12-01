namespace ItDoku.Tests;

/// <summary>
/// Ausgaben eines Cisco Catalyst 9800 (IOS-XE 17.x) über die SSH-CLI, nach den Beispielen aus Cisco-Dokumenten (Blog „Wireless
/// Catalyst 9800 WLC KPIs“, Web-Auth- und WPA3-Leitfaden, TechNote 213911); anonymisiert. Die Konfiguration enthält Lockvögel
/// (ZZZCANARY…) in jeder Zeile mit einem Schlüssel, damit die Tests zeigen, dass keiner ins WLAN-Modell gelangt.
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

    // Mit Zeitstempel-Kopf (exec prompt timestamp), Leerzeichen im Ort, einem langen Namen und einem leeren Ort.
    public const string ApSummary = """

        Load for five secs: 0%/0%; one minute: 0%; five minutes: 0%
        Time source is NTP, 09:18:03.363 CET Tue Dec 1 2026

        Number of APs: 3

        AP Name               Slots    AP Model              Ethernet MAC    Radio MAC       Location                          Country     IP Address                                 State
        -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
        zzzqa-ap-flur-og2-sehr-lang  3 C9130AXI-E            0200.0000.0031  0200.0000.1001  default location                  DE          192.0.2.31                                 Registered
        zzzqa-ap-lager          2      AIR-AP1852I-E-K9      0200.0000.0032  0200.0000.1002                                    DE          192.0.2.32                                 Registered
        zzzqa-ap-neu            2      C9120AXI-E            0200.0000.0033  0200.0000.1003  Halle 3, Tor B                    DE          192.0.2.33                                 Downloading
        """;

    public const string ApTags = """

        Number of APs: 3

        AP Name   AP Mac      Site Tag Name     Policy Tag Name     RF Tag Name   Misconfigured    Tag Source
        ----------------------------------------------------------------------------------------------------------
        zzzqa-ap-flur-og2-sehr-lang  0200.0000.0031   ZZZQA-Zentrale   ZZZQA-PT   default-rf-tag    No      Static
        zzzqa-ap-lager  0200.0000.0032   ZZZQA-Lager   ZZZQA-PT2   default-rf-tag    No      Location
        zzzqa-ap-neu  0200.0000.0033   default-site-tag   default-policy-tag   default-rf-tag    Yes     Default
        """;

    public const string Radio24 = """

        AP Name  Mac Address     Slot    Admin State    Oper State    Width    Txpwr           Channel    Mode
        ---------------------------------------------------------------------------------------------------------------------------------------------------------
        zzzqa-ap-flur-og2-sehr-lang    0200.0000.1001  0       Enabled        Up            20       *1/8 (23 dBm)    (6)*      Local
        zzzqa-ap-lager    0200.0000.1002  0       Disabled       Down          20       *1/8 (20 dBm)    (1)*      Flex
        """;

    // Slot 2 vor Slot 1: Die Reihenfolge im Dokument kommt aus der Slotnummer, nicht aus der Ausgabe.
    public const string Radio5 = """

        AP Name  MAC Address     Slot    Admin State    Oper State    Width    Txpwr           Channel    Mode
        ---------------------------------------------------------------------------------------------------------------------------------------------------------
        zzzqa-ap-flur-og2-sehr-lang    0200.0000.1001  2       Enabled        Down          20       *1/8 (15 dBm)   (100)*        Local
        zzzqa-ap-flur-og2-sehr-lang    0200.0000.1001  1       Enabled        Up            40       *2/8 (21 dBm)    (36)*      Local
        zzzqa-ap-lager    0200.0000.1002  1       Enabled        Up            80       *2/8 (19 dBm)    (52)       Flex
        """;

    public const string Rejected = """
                              ^
        % Invalid input detected at '^' marker.
        """;

    public const string WlanSummary = """
        Number of WLANs: 6

        ID    Profile Name    SSID        Status        Security
        -------------------------------------------------------------------------------------------
        1     ZZZQA-Corp      ZZZQA Büro    UP          [WPA2][802.1x][AES]
        2     ZZZQA-Psk       ZZZQA Lager   UP          [WPA2][PSK][AES]
        3     ZZZQA-Gast      ZZZQA Gast    UP          [open],[Web Auth]
        4     ZZZQA-Wep       ZZZQA Alt     DOWN        [WEP]
        5     ZZZQA-Sae       ZZZQA Neu     UP          [WPA3][SAE][AES]
        6     ZZZQA-Nur       ZZZQA Nur     DOWN        [WPA2][PSK][AES]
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
        wireless profile policy ZZZQA-PP-Buero
         vlan 10
         no shutdown
        wireless profile policy ZZZQA-PP-Gast
         vlan ZZZQA-GAST
         no shutdown
        wireless profile policy ZZZQA-PP-Aus
         description "abgeschaltet"
        !
        wireless tag policy ZZZQA-PT
         wlan ZZZQA-Corp policy ZZZQA-PP-Buero
         wlan ZZZQA-Gast policy ZZZQA-PP-Gast
         wlan ZZZQA-Psk policy ZZZQA-PP-Buero
        wireless tag policy ZZZQA-PT2
         wlan ZZZQA-Psk policy ZZZQA-PP-Gast
        !
        wlan ZZZQA-Corp 1 "ZZZQA Büro"
         security dot1x authentication-list ZZZQA-ISE
         no shutdown
        wlan ZZZQA-Psk 2 "ZZZQA Lager"
         no security wpa akm dot1x
         security wpa wpa1
         security wpa akm psk
         security wpa psk set-key ascii 8 ZZZCANARY77
         no shutdown
        wlan ZZZQA-Gast 3 "ZZZQA Gast"
         no broadcast-ssid
         no security wpa
         no security wpa wpa2
         no security wpa akm dot1x
         security web-auth authentication-list ZZZQA-WEB
         no shutdown
        wlan ZZZQA-Wep 4 "ZZZQA Alt"
         no security wpa
         security static-wep-key encryption 104 ascii 0 ZZZCANARY78 1
         shutdown
        wlan ZZZQA-Sae 5 "ZZZQA Neu"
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
