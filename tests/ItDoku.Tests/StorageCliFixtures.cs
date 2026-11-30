namespace ItDoku.Tests;

/// <summary>
/// Anonymisierte Beispielausgaben der Speicher-CLIs (Dokumentationsadressen, Namen mit „zzzqa“). Nach Herstellerdokumentation
/// nachgebaut, nicht von echten Systemen mitgeschnitten; die echten Spaltenbreiten und -namen können je Firmware abweichen.
/// Erzeugt mit einem Skript, damit die Spalten genau übereinander stehen.
/// </summary>
internal static class StorageCliFixtures
{
    public const string MsaSystem = """
        System Information
        ------------------
        System Name: ZZZ-QA-MSA01
        System Contact: zzzqa
        System Location: Lager ZZZ
        System Information: Testsystem
        Midplane Serial Number: ZZZQA00MSA0001
        Vendor Name: HPE
        Product ID: MSA 2060 SAS
        Product Brand: MSA Storage
        Enclosure Count: 1
        Health: Degraded
        Health Reason: A disk is degraded.
        Other MC Status: Operational

        Success: Command completed successfully. (2026-11-29 10:00:00)
        """;

    public const string MsaVersions = """
        Controller A Versions
        ---------------------
        Bundle Version: IN100R003
        Build Date: 2026-01-01

        Controller B Versions
        ---------------------
        Bundle Version: IN100R003
        Build Date: 2026-01-01

        Success: Command completed successfully. (2026-11-29 10:00:00)
        """;

    public const string MsaControllers = """
        Controllers
        -----------
        Controller ID: A
        Serial Number: ZZZQA0CTRLA01
        IP Address: 192.0.2.51
        Status: Operational
        Health: OK

        Controllers
        -----------
        Controller ID: B
        Serial Number: ZZZQA0CTRLB01
        IP Address: 192.0.2.52
        Status: Operational
        Health: OK

        Success: Command completed successfully. (2026-11-29 10:00:00)
        """;

    public const string MsaDisks = """
        Location Serial Number  Vendor Description Usage        Size     Disk Group Pool Health
        -----------------------------------------------------------------------------------------
        1.1      ZZZQADISK0001  HPE    SAS         VIRTUAL POOL 600.1GB  dgA01      A    OK
        1.2      ZZZQADISK0002  HPE    SAS         VIRTUAL POOL 600.1GB  dgA01      A    OK
        1.3      ZZZQADISK0003  HPE    SAS         VIRTUAL POOL 600.1GB  dgA01      A    Degraded
        1.4      ZZZQADISK0004  HPE    SAS         GLOBAL SPARE 600.1GB                  OK
        Info: * Rates may vary. This is normal behavior. (2026-11-29 10:00:00)
        """;

    public const string MsaPools = """
        Name  Class    Total Size Avail     Snap Size Disk Groups Volumes Health
        ------------------------------------------------------------------------
        A     Virtual  1798.6GB   798.6GB   0B        1           2       OK
        """;

    public const string MsaDiskGroups = """
        Name   Size      Free      Pool Tier     RAID  Disks Status Health   Health Reason                Health Recommendation
        --------------------------------------------------------------------------------------------------------------------------
        dgA01  1798.6GB  798.6GB   A    Standard RAID5 3     FTDN   Degraded The disk group is degraded.  - Replace the disk.
        """;

    public const string MsaVolumes = """
        Pool Name         Total Size Alloc Size Type  Health Health Reason Health Recommendation
        ----------------------------------------------------------------------------------------
        A    ZZZQA-Vol01  600.0GB    400.2GB    base  OK                   -
        A    ZZZQA-Vol02  400.0GB    100.0GB    base  OK                   -
        """;

    public const string MsaInitiators = """
        Nickname        Discovered Mapped Profile  Host Type ID
        ---------------------------------------------------------------------
        zzzqa-esx01-p1  Yes        Yes    Standard SAS       500605b000000001
        zzzqa-esx02-p1  Yes        No     Standard SAS       500605b000000002
                        Yes        No     Standard SAS       500605b000000003
        """;

    public const string MsaMaps = """
        Volume View [Serial Number (00c0ff00000000000000000000000000) Name (ZZZQA-Vol01) ] Mapping:
           Ports  LUN Access     Identifier       Nickname       Profile
           --------------------------------------------------------------
           A1,B1  1   read-write 500605b000000001 zzzqa-esx01-p1 Standard

        Volume View [Serial Number (00c0ff00000000000000000000000003) Name (ZZZQA-Vol02) ] Mapping:
           Ports  LUN Access     Identifier       Nickname       Profile
           --------------------------------------------------------------
           A2,B2  2   read-only  500605b000000002 zzzqa-esx02-p1 Standard

        Success: Command completed successfully. (2026-11-29 10:00:00)
        """;

    public const string MsaEvents = """
        Show Events Detail

        2026-11-28 08:00:00 [100] #A100: Controller A INFORMATIONAL Disk group scrub completed.
        2026-11-28 09:00:00 [101] #A101: Controller A WARNING A disk reported a predictive failure.
        2026-11-28 09:05:00 [102] #B102: Controller B ERROR Disk group dgA01 is degraded.

        Success: Command completed successfully. (2026-11-29 10:00:00)
        """;

    public const string MsaPager = """
        Press any key to continue (Q to quit)
        """;

    public const string NimbleGroup = """
        Group name: zzzqa-nimble01
        Group leader array: zzzqa-af01
        Group management IP: 192.0.2.60
        Version current: 6.1.2.100-1009998-opt
        Number of arrays: 1
        """;

    public const string NimbleArrays = """
        ------------+-------------+------+----------+---------
        Name         Serial        Model  Version    Status
        ------------+-------------+------+----------+---------
        zzzqa-af01   AF-ZZZQA0001  AF40   6.1.2.100  reachable
        """;

    public const string NimbleControllers = """
        ----+------------+-------------+--------
        Name Array        Hostname      State
        ----+------------+-------------+--------
        A    zzzqa-af01   zzzqa-af01-A  active
        B    zzzqa-af01   zzzqa-af01-B  standby
        """;

    public const string NimbleDisks = """
        -----+-------------+----+--------+------+--------
        Slot# Serial#       Type Disk     Disk   Raid
                                 Size(GB) State  Status
        -----+-------------+----+--------+------+--------
        1     ZZZQASSD0001  SSD   1920.38 in use okay
        2     ZZZQASSD0002  SSD   1920.38 in use okay
        3     ZZZQASSD0003  SSD   1920.38 failed N/A
        """;

    public const string NimblePools = """
        --------+-------------+-------------+-------------
        Name     Capacity      Free          Usage
                 (MiB)         Space(MiB)    (MiB)
        --------+-------------+-------------+-------------
        default        9437184       6291456       3145728
        """;

    public const string NimbleVolumes = """
        ------------+---------+------+---------+--------
        Name         Size      Online Usage     Pool
                     (MiB)            (MiB)
        ------------+---------+------+---------+--------
        zzzqa-ds01     2097152 Yes      1048576 default
        zzzqa-old       102400 No             0 default
        """;

    public const string NimbleInitiatorGroups = """
        --------------+--------+----------
        Name           Protocol Initiators
        --------------+--------+----------
        zzzqa-esx01    iSCSI    1
        zzzqa-esx02    iSCSI    1
        """;

    public const string NimbleVolumeCollections = """
        ----------+-----------+-----------
        Name       Application Replication
                               Partner
        ----------+-----------+-----------
        zzzqa-vc1  VMware      zzzqa-dr01
        zzzqa-vc2  VMware
        """;

    public const string NimblePartners = """
        ----------+---------------+---------
        Name       Hostname        Status
        ----------+---------------+---------
        zzzqa-dr01 198.51.100.60   connected
        """;

    public const string EternusStatus = """
        Summary Status  [Normal]
        """;

    public const string EternusName = """
        Name                 [ZZZ-QA-DX01]
        Installation Site    [Lager ZZZ]
        Contact              [zzzqa]
        Description          []
        """;

    public const string EternusEnclosure = """
        Enclosure View
         Storage System Name               [ZZZ-QA-DX01]
         Model Upgrade Status              [Not Possible]
         Model Name                        [ET103ACU]
         Serial Number                     [ZZZQA46010]
         Device Identification Number      [280000]
         Status                            [Normal]
         Cache Mode                        [Write Back Mode]
         Operation Mode                    [Active]
         CLI Connecting Controller Module  [CM#0]
         Firmware Version                  [V10L87-0000]

         Enclosure                   Status                        Error Code
         Controller Enclosure (2.5") [Normal]                      0x0000
        """;

    public const string EternusDisks = """
        Location        Status                     Size     Type          Usage
        --------------- -------------------------- -------- ------------- ---------
        CE-Disk#0       Available                  1.92TB   2.5 SSD-M     Data
        CE-Disk#1       Available                  1.92TB   2.5 SSD-M     Data
        CE-Disk#2       Present                    1.92TB   2.5 SSD-M     Global HS
        """;

    public const string EternusRaidGroups = """
        RAID Group            RAID       Assigned Status               Total        Free
        No.  Name             Level      CM                            Capacity(MB) Capacity(MB)
        ---- ---------------- ---------- -------- -------------------- ------------ ------------
           0 RG00             RAID5      CM#0     Available                 3434496      3334496
        """;

    public const string EternusPools = """
        TPP  Thin Pool        RAID       Status               Total        Used
        No.  Name             Level                           Capacity(MB) Capacity(MB)
        ---- ---------------- ---------- -------------------- ------------ ------------
           0 TPP01            RAID5      Available                 3145728      1048576
        """;

    public const string EternusVolumes = """
        Volume                  Status           Type   Pool                  Size(MB)
        No.    Name                                     No.  Name
        ------ ---------------- ---------------- ------ ---- ---------------- ----------
             0 ZZZQA-VOL01      Available        TPV       0 TPP01               1048576
             1 ZZZQA-VOL02      Not Ready        TPV       0 TPP01                524288
        """;

    public const string EternusHostAffinity = """
        Port Group          Host Group            LUN  Group          LUN
        No.  Name           No.  Name             No.  Name           Overlap
        ---- -------------- ---- ---------------- ---- -------------- -------
           0 PG_ZZZQA          0 HG_ZZZQA_ESX        0 LG_ZZZQA       No
        """;
}
