using System.Net;
using System.Net.Sockets;
using ItDoku.Core;
using ItDoku.Core.Scope;
using Lextm.SharpSnmpLib;
using Lextm.SharpSnmpLib.Messaging;
using Lextm.SharpSnmpLib.Security;

namespace ItDoku.Transports.Snmp;

/// <summary>Ein gelesener Wert. <paramref name="Raw"/>: Bytes bei Octet-Strings (MAC-Adressen, Port-Bitmaps), sonst null.</summary>
public sealed record SnmpValue(string Oid, string Value, string Type, byte[]? Raw = null)
{
    /// <summary>Kein Wert an dieser Stelle (noSuchObject, noSuchInstance, endOfMibView).</summary>
    public bool IsMissing => Type is nameof(SnmpType.NoSuchObject) or nameof(SnmpType.NoSuchInstance) or nameof(SnmpType.EndOfMibView)
        // Null: v1-artige Agenten geben bei Fehlern die Variablen leer zurück; sonst hieße ein Gerät „Null“.
        or nameof(SnmpType.Null);

    /// <summary>Der Wert ist eine OID (z. B. Alarmtyp), kein Text.</summary>
    public bool IsObjectId => Type == nameof(SnmpType.ObjectIdentifier);
}

/// <summary>Ergebnis eines Walks; <see cref="Truncated"/>, wenn die Obergrenze erreicht wurde.</summary>
public sealed record SnmpWalk(IReadOnlyList<SnmpValue> Values, bool Truncated);

/// <summary>
/// Ergebnis eines Walks durch den Herstellerbaum (Mitschnitt). <see cref="SkippedDenied"/>: so oft lag der nächste Wert in
/// einem gesperrten Baum; er wurde verworfen und der Walk dahinter fortgesetzt.
/// </summary>
public sealed record SnmpVendorWalk(IReadOnlyList<SnmpValue> Values, bool Truncated, int SkippedDenied);

/// <summary>Das Gerät hat nicht geantwortet: kein SNMP, Port gefiltert oder (bei v2c) falsche Community.</summary>
public sealed class SnmpNoResponseException(string message) : System.TimeoutException(message);

/// <summary>Das Gerät hat mit einem Fehlerstatus geantwortet (z. B. genErr); die Tabelle ist nicht vollständig gelesen.</summary>
public sealed class SnmpErrorException(string message) : Exception(message);

/// <summary>
/// SNMP nur lesend: GET und Walk (GETBULK). Diese Klasse bietet bewusst keinen SET-Aufruf an.
/// Unterstützt v2c (Community) und v3 (authPriv mit SHA-2/AES). Gelesen wird nur unterhalb fest erlaubter
/// OID-Bäume (<see cref="AllowedRoots"/>): So bleiben die SNMP-Verwaltungstabellen (Communities, v3-Benutzer,
/// Zugriffsrechte) und herstellereigene Bereiche mit Konfiguration oder Geheimnissen außen vor; aus Herstellerbäumen
/// sind nur einzelne Mess- und Kennwert-Gruppen freigegeben (CDP, USV-Werte von APC und Eaton).
/// Hinweis: Falsche Communities erzeugen auf manchen Geräten Authentication-Failure-Traps.
/// </summary>
public sealed class SafeSnmp
{
    private const int MaxRepetitions = 20;
    /// <summary>Längste übernommene Zeichenkette bzw. Bytefolge je Wert; mehr hat kein Standardobjekt (PortList: 512 Byte).</summary>
    internal const int MaxValueLength = 4096;
    internal const int MaxRawLength = 512;
    /// <summary>Ein verlorenes UDP-Paket soll nicht als „kein SNMP“ gelten: je Anfrage ein zweiter Versuch.</summary>
    private const int Attempts = 2;
    /// <summary>Engine-Zeit für v3 so lange wiederverwenden; Agenten erlauben 150 s Abweichung.</summary>
    private static readonly TimeSpan DiscoveryMaxAge = TimeSpan.FromSeconds(60);

    /// <summary>
    /// Einzelne Objekte aus Herstellerbäumen für die Geräteprofile (Collectors/Snmp/Profiles): nur genau die Skalare
    /// (mit .0) und Tabellenspalten, die ein Profil liest, keine ganzen Teilbäume. Ein Test prüft in beide Richtungen,
    /// dass diese Liste und die Profile übereinstimmen. Steht vor <see cref="AllowedRoots"/> (Reihenfolge der Initialisierung).
    /// </summary>
    internal static IReadOnlyList<string> ProfileRoots { get; } =
    [
        "1.3.6.1.4.1.9.9.13.1.3.1.2", // cisco ciscoEnvMonTemperatureStatusDescr
        "1.3.6.1.4.1.9.9.13.1.3.1.3", // cisco ciscoEnvMonTemperatureStatusValue
        "1.3.6.1.4.1.9.9.13.1.3.1.4", // cisco ciscoEnvMonTemperatureThreshold
        "1.3.6.1.4.1.9.9.13.1.3.1.6", // cisco ciscoEnvMonTemperatureState
        "1.3.6.1.4.1.9.9.13.1.4.1.2", // cisco ciscoEnvMonFanStatusDescr
        "1.3.6.1.4.1.9.9.13.1.4.1.3", // cisco ciscoEnvMonFanState
        "1.3.6.1.4.1.9.9.13.1.5.1.2", // cisco ciscoEnvMonSupplyStatusDescr
        "1.3.6.1.4.1.9.9.13.1.5.1.3", // cisco ciscoEnvMonSupplyState
        "1.3.6.1.4.1.9.9.13.1.5.1.4", // cisco ciscoEnvMonSupplySource
        "1.3.6.1.4.1.9.9.48.1.1.1.2", // cisco ciscoMemoryPoolName
        "1.3.6.1.4.1.9.9.48.1.1.1.5", // cisco ciscoMemoryPoolUsed
        "1.3.6.1.4.1.9.9.48.1.1.1.6", // cisco ciscoMemoryPoolFree
        "1.3.6.1.4.1.9.9.91.1.1.1.1.1", // cisco entSensorType
        "1.3.6.1.4.1.9.9.91.1.1.1.1.2", // cisco entSensorScale
        "1.3.6.1.4.1.9.9.91.1.1.1.1.3", // cisco entSensorPrecision
        "1.3.6.1.4.1.9.9.91.1.1.1.1.4", // cisco entSensorValue
        "1.3.6.1.4.1.9.9.91.1.1.1.1.5", // cisco entSensorStatus
        "1.3.6.1.4.1.9.9.109.1.1.1.1.2", // cisco cpmCPUTotalPhysicalIndex
        "1.3.6.1.4.1.9.9.109.1.1.1.1.8", // cisco cpmCPUTotal5minRev
        "1.3.6.1.4.1.9.9.500.1.1.1.0", // cisco cswMaxSwitchNum
        "1.3.6.1.4.1.9.9.500.1.1.3.0", // cisco cswRingRedundant
        "1.3.6.1.4.1.9.9.500.1.2.1.1.1", // cisco cswSwitchNumCurrent
        "1.3.6.1.4.1.9.9.500.1.2.1.1.3", // cisco cswSwitchRole
        "1.3.6.1.4.1.9.9.500.1.2.1.1.6", // cisco cswSwitchState
        "1.3.6.1.4.1.9.9.500.1.2.1.1.8", // cisco cswSwitchSoftwareImage
        "1.3.6.1.4.1.11.2.14.11.1.2.6.1.4", // hpe-procurve hpicfSensorStatus
        "1.3.6.1.4.1.11.2.14.11.1.2.6.1.7", // hpe-procurve hpicfSensorDescr
        "1.3.6.1.4.1.11.2.14.11.5.1.1.2.1.1.1.5", // hpe-procurve hpLocalMemTotalBytes
        "1.3.6.1.4.1.11.2.14.11.5.1.1.2.1.1.1.6", // hpe-procurve hpLocalMemFreeBytes
        "1.3.6.1.4.1.11.2.14.11.5.1.1.3.0", // hpe-procurve hpSwitchOsVersion
        "1.3.6.1.4.1.11.2.14.11.5.1.1.4.0", // hpe-procurve hpSwitchRomVersion
        "1.3.6.1.4.1.11.2.14.11.5.1.9.6.1.0", // hpe-procurve hpSwitchCpuStat
        "1.3.6.1.4.1.11.2.14.11.5.1.54.2.1.1.4", // hpe-procurve hpicfFanState
        "1.3.6.1.4.1.11.2.14.11.5.1.55.1.1.1.2", // hpe-procurve hpicfPsState
        "1.3.6.1.4.1.11.2.14.11.5.1.55.1.1.1.4", // hpe-procurve hpicfPsTemp
        "1.3.6.1.4.1.11.2.14.11.5.1.55.1.1.1.9", // hpe-procurve hpicfPsModel
        "1.3.6.1.4.1.11.2.14.11.5.1.69.1.3.1.9", // hpe-procurve hpStackMemberState
        "1.3.6.1.4.1.11.2.14.11.5.1.69.1.3.1.10", // hpe-procurve hpStackMemberProductName
        "1.3.6.1.4.1.11.2.14.11.5.1.69.1.3.1.14", // hpe-procurve hpStackMemberSerialNum
        "1.3.6.1.4.1.11.2.14.11.5.1.69.1.3.1.19", // hpe-procurve hpStackMemberOsVersion
        "1.3.6.1.4.1.11.2.36.1.1.2.9.0", // hpe-procurve hpHttpMgSerialNumber
        "1.3.6.1.4.1.674.10895.3000.1.2.100.1.0", // dell-powerconnect productIdentificationDisplayName
        "1.3.6.1.4.1.674.10895.3000.1.2.100.4.0", // dell-powerconnect productIdentificationVersion
        "1.3.6.1.4.1.674.10895.3000.1.2.100.8.1.2", // dell-powerconnect productIdentificationSerialNumber
        "1.3.6.1.4.1.674.10895.3000.1.2.100.8.1.4", // dell-powerconnect productIdentificationServiceTag
        "1.3.6.1.4.1.674.10895.3000.1.2.110.7.1.1.2", // dell-powerconnect envMonFanStatusDescr
        "1.3.6.1.4.1.674.10895.3000.1.2.110.7.1.1.3", // dell-powerconnect envMonFanState
        "1.3.6.1.4.1.674.10895.3000.1.2.110.7.2.1.2", // dell-powerconnect envMonSupplyStatusDescr
        "1.3.6.1.4.1.674.10895.3000.1.2.110.7.2.1.3", // dell-powerconnect envMonSupplyState
        "1.3.6.1.4.1.674.10895.5000.2.6132.1.1.43.1.6.1.3", // dell-powerconnect boxServicesFanItemState
        "1.3.6.1.4.1.674.10895.5000.2.6132.1.1.43.1.7.1.3", // dell-powerconnect boxServicesPowSupplyItemState
        "1.3.6.1.4.1.674.11000.5000.100.4.1.1.3.1.6", // dell-os10 os10ChassisHwRev
        "1.3.6.1.4.1.674.11000.5000.100.4.1.1.3.1.7", // dell-os10 os10ChassisServiceTag
        "1.3.6.1.4.1.674.11000.5000.100.4.1.1.3.1.11", // dell-os10 os10ChassisTemp
        "1.3.6.1.4.1.674.11000.5000.100.4.1.1.3.1.13", // dell-os10 os10ChassisProductSN
        "1.3.6.1.4.1.674.11000.5000.100.4.1.2.1.1.4", // dell-os10 os10PowerSupplyOperStatus
        "1.3.6.1.4.1.674.11000.5000.100.4.1.2.2.1.4", // dell-os10 os10FanTrayOperStatus
        "1.3.6.1.4.1.674.11000.5000.100.4.1.2.3.1.7", // dell-os10 os10FanOperStatus
        "1.3.6.1.4.1.890.1.6.22.1.1.0", // zyxel sysCPUUsage
        "1.3.6.1.4.1.890.1.6.22.1.2.0", // zyxel sysRAMUsage
        "1.3.6.1.4.1.890.1.15.3.1.6.0", // zyxel sysSwVersionString
        "1.3.6.1.4.1.890.1.15.3.1.11.0", // zyxel sysProductModel
        "1.3.6.1.4.1.890.1.15.3.1.12.0", // zyxel sysProductSerialNumber
        "1.3.6.1.4.1.890.1.15.3.1.15.0", // zyxel sysHwVersionString
        "1.3.6.1.4.1.890.1.15.3.2.4.0", // zyxel sysMgmtCPUUsage
        "1.3.6.1.4.1.890.1.15.3.2.5.0", // zyxel sysMgmtMemUsage
        "1.3.6.1.4.1.890.1.15.3.2.6.0", // zyxel sysMgmtFlashUsage
        "1.3.6.1.4.1.890.1.15.3.26.1.1.1.3", // zyxel zyHwMonitorFanRpmCurrentValue
        "1.3.6.1.4.1.890.1.15.3.26.1.1.1.7", // zyxel zyHwMonitorFanRpmStatus
        "1.3.6.1.4.1.890.1.15.3.26.1.2.1.3", // zyxel zyHwMonitorTemperatureCurrentValue
        "1.3.6.1.4.1.890.1.15.3.26.1.2.1.6", // zyxel zyHwMonitorTemperatureHighThreshold
        "1.3.6.1.4.1.890.1.15.3.26.1.2.1.7", // zyxel zyHwMonitorTemperatureStatus
        "1.3.6.1.4.1.890.1.15.3.26.1.4.2.1.2", // zyxel zyHwMonitorPowerSourceType
        "1.3.6.1.4.1.890.1.15.3.26.1.4.2.1.3", // zyxel zyHwMonitorPowerSourceStatus
        "1.3.6.1.4.1.1916.1.1.1.7.0", // extreme extremeOverTemperatureAlarm
        "1.3.6.1.4.1.1916.1.1.1.8.0", // extreme extremeCurrentTemperature
        "1.3.6.1.4.1.1916.1.1.1.9.1.1", // extreme extremeFanNumber
        "1.3.6.1.4.1.1916.1.1.1.9.1.2", // extreme extremeFanOperational
        "1.3.6.1.4.1.1916.1.1.1.9.1.4", // extreme extremeFanSpeed
        "1.3.6.1.4.1.1916.1.1.1.13.0", // extreme extremePrimarySoftwareRev
        "1.3.6.1.4.1.1916.1.1.1.14.0", // extreme extremeSecondarySoftwareRev
        "1.3.6.1.4.1.1916.1.1.1.16.0", // extreme extremeSystemID
        "1.3.6.1.4.1.1916.1.1.1.27.1.2", // extreme extremePowerSupplyStatus
        "1.3.6.1.4.1.1916.1.1.1.27.1.4", // extreme extremePowerSupplySerialNumber
        "1.3.6.1.4.1.1916.1.1.1.32.0", // extreme extremeImageBooted
        "1.3.6.1.4.1.1916.1.1.2.2.1.2", // extreme extremeSlotName
        "1.3.6.1.4.1.1916.1.1.2.2.1.6", // extreme extremeSlotModuleSerialNumber
        "1.3.6.1.4.1.1916.1.32.1.2.0", // extreme extremeCpuMonitorTotalUtilization
        "1.3.6.1.4.1.1916.1.32.2.2.1.2", // extreme extremeMemoryMonitorSystemTotal
        "1.3.6.1.4.1.1916.1.32.2.2.1.3", // extreme extremeMemoryMonitorSystemFree
        "1.3.6.1.4.1.1916.1.33.2.1.3", // extreme extremeStackMemberOperStatus
        "1.3.6.1.4.1.1916.1.33.2.1.4", // extreme extremeStackMemberRole
        "1.3.6.1.4.1.1916.1.33.2.1.7", // extreme extremeStackMemberCurImageVersion
        "1.3.6.1.4.1.1916.1.33.2.1.21", // extreme extremeStackMemberCurrentTemperature
        "1.3.6.1.4.1.2011.5.25.31.1.1.1.1.2", // huawei hwEntityOperStatus
        "1.3.6.1.4.1.2011.5.25.31.1.1.1.1.5", // huawei hwEntityCpuUsage
        "1.3.6.1.4.1.2011.5.25.31.1.1.1.1.7", // huawei hwEntityMemUsage
        "1.3.6.1.4.1.2011.5.25.31.1.1.1.1.11", // huawei hwEntityTemperature
        "1.3.6.1.4.1.2011.5.25.31.1.1.1.1.12", // huawei hwEntityTemperatureThreshold
        "1.3.6.1.4.1.2011.5.25.31.1.1.1.1.19", // huawei hwEntityMemSizeMega
        "1.3.6.1.4.1.2011.5.25.31.1.1.1.1.43", // huawei hwEntityBoardName
        "1.3.6.1.4.1.2011.5.25.31.1.1.10.1.1", // huawei hwEntityFanSlot
        "1.3.6.1.4.1.2011.5.25.31.1.1.10.1.2", // huawei hwEntityFanSn
        "1.3.6.1.4.1.2011.5.25.31.1.1.10.1.5", // huawei hwEntityFanSpeed
        "1.3.6.1.4.1.2011.5.25.31.1.1.10.1.6", // huawei hwEntityFanPresent
        "1.3.6.1.4.1.2011.5.25.31.1.1.10.1.7", // huawei hwEntityFanState
        "1.3.6.1.4.1.2011.5.25.31.1.1.11.3.0", // huawei hwEntityManufacturerOUI
        "1.3.6.1.4.1.2011.5.25.31.1.1.18.1.1", // huawei hwEntityPwrSlot
        "1.3.6.1.4.1.2011.5.25.31.1.1.18.1.2", // huawei hwEntityPwrSn
        "1.3.6.1.4.1.2011.5.25.31.1.1.18.1.5", // huawei hwEntityPwrPresent
        "1.3.6.1.4.1.2011.5.25.31.1.1.18.1.6", // huawei hwEntityPwrState
        "1.3.6.1.4.1.2011.5.25.31.1.1.18.1.9", // huawei hwEntityPwrDesc
        "1.3.6.1.4.1.2011.5.25.31.1.1.26.1.0", // huawei hwLedConfigStatus
        "1.3.6.1.4.1.2011.5.25.183.1.20.1.3", // huawei hwMemberStackRole
        "1.3.6.1.4.1.2011.5.25.183.1.20.1.5", // huawei hwMemberStackDeviceType
        "1.3.6.1.4.1.2011.5.25.188.1.1.0", // huawei hwDeviceEsn
        "1.3.6.1.4.1.2011.5.25.188.1.4.0", // huawei hwProductName
        "1.3.6.1.4.1.2011.5.25.188.1.5.0", // huawei hwProductVersion
        "1.3.6.1.4.1.2356.11.1.47.3.0", // lancom lcsStatusHardwareInfoCpuLoadPercent
        "1.3.6.1.4.1.2356.11.1.47.4.0", // lancom lcsStatusHardwareInfoTotalMemoryKbytes
        "1.3.6.1.4.1.2356.11.1.47.5.0", // lancom lcsStatusHardwareInfoFreeMemoryKbytes
        "1.3.6.1.4.1.2356.11.1.47.6.0", // lancom lcsStatusHardwareInfoModelNumber
        "1.3.6.1.4.1.2356.11.1.47.7.0", // lancom lcsStatusHardwareInfoSerialNumber
        "1.3.6.1.4.1.2356.11.1.47.9.0", // lancom lcsStatusHardwareInfoSwVersion
        "1.3.6.1.4.1.2356.11.1.47.20.0", // lancom lcsStatusHardwareInfoTemperatureDegrees
        "1.3.6.1.4.1.2356.11.3.1.1.2", // lancom lcsFirmwareVersionTableEntryModule
        "1.3.6.1.4.1.2356.11.3.1.1.3", // lancom lcsFirmwareVersionTableEntryVersion
        "1.3.6.1.4.1.2356.11.3.1.1.4", // lancom lcsFirmwareVersionTableEntrySerialNumber
        "1.3.6.1.4.1.2356.14.1.1.1.2.0", // lancom-sx lcsSystemInfoModelName
        "1.3.6.1.4.1.2356.14.1.1.1.10.0", // lancom-sx lcsSystemInfoFirmwareVersion
        "1.3.6.1.4.1.2356.14.1.1.1.11.0", // lancom-sx lcsSystemInfoHardwareVersion
        "1.3.6.1.4.1.2356.14.1.1.1.13.0", // lancom-sx lcsSystemInfoSeriesNumber
        "1.3.6.1.4.1.2356.14.1.1.1.15.0", // lancom-sx lcsSystemInfoMemory
        "1.3.6.1.4.1.2356.14.1.1.1.24.0", // lancom-sx lcsSystemInfoCPULoad
        "1.3.6.1.4.1.2356.14.1.1.1.201.0", // lancom-sx lcsSystemInfoTemperatureSensor1
        "1.3.6.1.4.1.2356.14.1.1.1.202.0", // lancom-sx lcsSystemInfoTemperatureSensor2
        "1.3.6.1.4.1.2356.14.1.1.1.203.0", // lancom-sx lcsSystemInfoTemperatureSensor3
        "1.3.6.1.4.1.2356.14.1.1.1.204.0", // lancom-sx lcsSystemInfoFreeMemory
        "1.3.6.1.4.1.2356.100.1.1.2.1.2", // lancom-sx lcsMonitoringTempUnitState
        "1.3.6.1.4.1.2356.100.1.1.2.1.3", // lancom-sx lcsMonitoringTempUnitTemperature
        "1.3.6.1.4.1.2604.5.1.1.2.0", // sophos-xg sfosDeviceType
        "1.3.6.1.4.1.2604.5.1.1.3.0", // sophos-xg sfosDeviceFWVersion
        "1.3.6.1.4.1.2604.5.1.2.5.1.0", // sophos-xg sfosMemoryCapacity
        "1.3.6.1.4.1.2604.5.1.2.5.2.0", // sophos-xg sfosMemoryPercentUsage
        "1.3.6.1.4.1.2604.5.1.4.1.0", // sophos-xg sfosHAStatus
        "1.3.6.1.4.1.2604.5.1.4.4.0", // sophos-xg sfosDeviceCurrentHAState
        "1.3.6.1.4.1.2604.5.1.4.5.0", // sophos-xg sfosDevicePeerHAState
        "1.3.6.1.4.1.2604.5.1.4.7.0", // sophos-xg sfosDeviceLoadBalancing
        "1.3.6.1.4.1.2604.5.1.5.1.1.0", // sophos-xg sfosBaseFWLicRegStatus
        "1.3.6.1.4.1.2604.5.1.5.1.2.0", // sophos-xg sfosBaseFWLicExpiryDate
        "1.3.6.1.4.1.2604.5.1.5.2.1.0", // sophos-xg sfosNetProtectionLicRegStatus
        "1.3.6.1.4.1.2604.5.1.5.2.2.0", // sophos-xg sfosNetProtectionLicExpiryDate
        "1.3.6.1.4.1.2604.5.1.5.3.1.0", // sophos-xg sfosWebProtectionLicRegStatus
        "1.3.6.1.4.1.2604.5.1.5.3.2.0", // sophos-xg sfosWebProtectionLicExpiryDate
        "1.3.6.1.4.1.2604.5.1.5.4.1.0", // sophos-xg sfosMailProtectionLicRegStatus
        "1.3.6.1.4.1.2604.5.1.5.4.2.0", // sophos-xg sfosMailProtectionLicExpiryDate
        "1.3.6.1.4.1.2604.5.1.5.5.1.0", // sophos-xg sfosWebServerProtectionLicRegStatus
        "1.3.6.1.4.1.2604.5.1.5.5.2.0", // sophos-xg sfosWebServerProtectionLicExpiryDate
        "1.3.6.1.4.1.2604.5.1.5.6.1.0", // sophos-xg sfosSandstromLicRegStatus
        "1.3.6.1.4.1.2604.5.1.5.6.2.0", // sophos-xg sfosSandstromLicExpiryDate
        "1.3.6.1.4.1.2604.5.1.5.7.1.0", // sophos-xg sfosEnhancedSupportLicRegStatus
        "1.3.6.1.4.1.2604.5.1.5.7.2.0", // sophos-xg sfosEnhancedSupportLicExpiryDate
        "1.3.6.1.4.1.2604.5.1.9.1.0", // sophos-xg sfosNPUTemperature
        "1.3.6.1.4.1.2604.5.1.9.2.0", // sophos-xg sfosCPUTemperature
        "1.3.6.1.4.1.2604.5.1.9.3.1.2", // sophos-xg sfosFanSpeed
        "1.3.6.1.4.1.2604.5.1.9.4.1.2", // sophos-xg sfosPowerSupplyStatus
        "1.3.6.1.4.1.2636.3.1.2.0", // juniper jnxBoxDescr
        "1.3.6.1.4.1.2636.3.1.3.0", // juniper jnxBoxSerialNo
        "1.3.6.1.4.1.2636.3.1.4.0", // juniper jnxBoxRevision
        "1.3.6.1.4.1.2636.3.1.8.1.6", // juniper jnxContentsDescr
        "1.3.6.1.4.1.2636.3.1.8.1.7", // juniper jnxContentsSerialNo
        "1.3.6.1.4.1.2636.3.1.8.1.8", // juniper jnxContentsRevision
        "1.3.6.1.4.1.2636.3.1.8.1.10", // juniper jnxContentsPartNo
        "1.3.6.1.4.1.2636.3.1.13.1.5", // juniper jnxOperatingDescr
        "1.3.6.1.4.1.2636.3.1.13.1.6", // juniper jnxOperatingState
        "1.3.6.1.4.1.2636.3.1.13.1.7", // juniper jnxOperatingTemp
        "1.3.6.1.4.1.2636.3.1.13.1.8", // juniper jnxOperatingCPU
        "1.3.6.1.4.1.2636.3.1.13.1.11", // juniper jnxOperatingBuffer
        "1.3.6.1.4.1.2636.3.1.13.1.15", // juniper jnxOperatingMemory
        "1.3.6.1.4.1.2636.3.1.15.1.5", // juniper jnxFruName
        "1.3.6.1.4.1.2636.3.1.15.1.6", // juniper jnxFruType
        "1.3.6.1.4.1.2636.3.1.15.1.8", // juniper jnxFruState
        "1.3.6.1.4.1.2636.3.1.16.0", // juniper jnxBoxKernelMemoryUsedPercent
        "1.3.6.1.4.1.2636.3.40.1.4.1.1.1.2", // juniper jnxVirtualChassisMemberSerialnumber
        "1.3.6.1.4.1.2636.3.40.1.4.1.1.1.3", // juniper jnxVirtualChassisMemberRole
        "1.3.6.1.4.1.2636.3.40.1.4.1.1.1.5", // juniper jnxVirtualChassisMemberSWVersion
        "1.3.6.1.4.1.2636.3.40.1.4.1.1.1.8", // juniper jnxVirtualChassisMemberModel
        "1.3.6.1.4.1.4413.1.1.1.1.1.3.0", // ubiquiti-edgeswitch agentInventoryMachineModel
        "1.3.6.1.4.1.4413.1.1.1.1.1.4.0", // ubiquiti-edgeswitch agentInventorySerialNumber
        "1.3.6.1.4.1.4413.1.1.1.1.1.13.0", // ubiquiti-edgeswitch agentInventorySoftwareVersion
        "1.3.6.1.4.1.4413.1.1.1.1.4.1.0", // ubiquiti-edgeswitch agentSwitchCpuProcessMemFree
        "1.3.6.1.4.1.4413.1.1.1.1.4.2.0", // ubiquiti-edgeswitch agentSwitchCpuProcessMemAvailable
        "1.3.6.1.4.1.4413.1.1.1.1.4.9.0", // ubiquiti-edgeswitch agentSwitchCpuProcessTotalUtilization
        "1.3.6.1.4.1.4413.1.1.43.1.15.1.2", // ubiquiti-edgeswitch boxServicesTempUnitState
        "1.3.6.1.4.1.4413.1.1.43.1.15.1.3", // ubiquiti-edgeswitch boxServicesTempUnitTemperature
        "1.3.6.1.4.1.4526.10.1.1.1.3.0", // netgear agentInventoryMachineModel
        "1.3.6.1.4.1.4526.10.1.1.1.4.0", // netgear agentInventorySerialNumber
        "1.3.6.1.4.1.4526.10.1.1.1.13.0", // netgear agentInventorySoftwareVersion
        "1.3.6.1.4.1.4526.10.1.1.4.1.0", // netgear agentSwitchCpuProcessMemFree
        "1.3.6.1.4.1.4526.10.1.1.4.2.0", // netgear agentSwitchCpuProcessMemAvailable
        "1.3.6.1.4.1.4526.10.1.1.4.9.0", // netgear agentSwitchCpuProcessTotalUtilization
        "1.3.6.1.4.1.4526.10.43.1.6.1.3", // netgear boxServicesFanItemState
        "1.3.6.1.4.1.4526.10.43.1.6.1.4", // netgear boxServicesFanSpeed
        "1.3.6.1.4.1.4526.10.43.1.7.1.3", // netgear boxServicesPowSupplyItemState
        "1.3.6.1.4.1.4526.10.43.1.8.1.4", // netgear boxServicesTempSensorState
        "1.3.6.1.4.1.4526.10.43.1.8.1.5", // netgear boxServicesTempSensorTemperature
        "1.3.6.1.4.1.4526.10.43.1.15.1.2", // netgear boxServicesTempUnitState
        "1.3.6.1.4.1.4526.10.43.1.15.1.3", // netgear boxServicesTempUnitTemperature
        "1.3.6.1.4.1.4526.10.43.1.21.0", // netgear boxServicesFanControlMode
        "1.3.6.1.4.1.6027.3.26.1.3.4.1.2", // dell-os9 dellNetStackUnitNumber
        "1.3.6.1.4.1.6027.3.26.1.3.4.1.4", // dell-os9 dellNetStackUnitMgmtStatus
        "1.3.6.1.4.1.6027.3.26.1.3.4.1.8", // dell-os9 dellNetStackUnitStatus
        "1.3.6.1.4.1.6027.3.26.1.3.4.1.10", // dell-os9 dellNetStackUnitCodeVersion
        "1.3.6.1.4.1.6027.3.26.1.3.4.1.11", // dell-os9 dellNetStackUnitSerialNumber
        "1.3.6.1.4.1.6027.3.26.1.3.4.1.13", // dell-os9 dellNetStackUnitTemp
        "1.3.6.1.4.1.6027.3.26.1.3.4.1.23", // dell-os9 dellNetStackUnitServiceTag
        "1.3.6.1.4.1.6574.1.1.0", // synology systemStatus
        "1.3.6.1.4.1.6574.1.2.0", // synology temperature
        "1.3.6.1.4.1.6574.1.3.0", // synology powerStatus
        "1.3.6.1.4.1.6574.1.4.1.0", // synology systemFanStatus
        "1.3.6.1.4.1.6574.1.4.2.0", // synology cpuFanStatus
        "1.3.6.1.4.1.6574.1.5.1.0", // synology modelName
        "1.3.6.1.4.1.6574.1.5.2.0", // synology serialNumber
        "1.3.6.1.4.1.6574.1.5.3.0", // synology version
        "1.3.6.1.4.1.6574.1.5.4.0", // synology upgradeAvailable
        "1.3.6.1.4.1.6574.2.1.1.2", // synology diskID
        "1.3.6.1.4.1.6574.2.1.1.3", // synology diskModel
        "1.3.6.1.4.1.6574.2.1.1.5", // synology diskStatus
        "1.3.6.1.4.1.6574.2.1.1.6", // synology diskTemperature
        "1.3.6.1.4.1.6574.2.1.1.13", // synology diskHealthStatus
        "1.3.6.1.4.1.6574.3.1.1.2", // synology raidName
        "1.3.6.1.4.1.6574.3.1.1.3", // synology raidStatus
        "1.3.6.1.4.1.6574.3.1.1.4", // synology raidFreeSize
        "1.3.6.1.4.1.6574.3.1.1.5", // synology raidTotalSize
        "1.3.6.1.4.1.12356.100.1.1.1.0", // fortinet fnSysSerial
        "1.3.6.1.4.1.12356.101.4.1.1.0", // fortinet fgSysVersion
        "1.3.6.1.4.1.12356.101.4.1.3.0", // fortinet fgSysCpuUsage
        "1.3.6.1.4.1.12356.101.4.1.4.0", // fortinet fgSysMemUsage
        "1.3.6.1.4.1.12356.101.4.1.5.0", // fortinet fgSysMemCapacity
        "1.3.6.1.4.1.12356.101.4.3.2.1.2", // fortinet fgHwSensorEntName
        "1.3.6.1.4.1.12356.101.4.3.2.1.3", // fortinet fgHwSensorEntValue
        "1.3.6.1.4.1.12356.101.4.3.2.1.4", // fortinet fgHwSensorEntAlarmStatus
        "1.3.6.1.4.1.12356.101.4.6.3.1.2.1.1", // fortinet fgLicContractDesc
        "1.3.6.1.4.1.12356.101.4.6.3.1.2.1.2", // fortinet fgLicContractExpiry
        "1.3.6.1.4.1.12356.101.13.1.1.0", // fortinet fgHaSystemMode
        "1.3.6.1.4.1.12356.101.13.1.7.0", // fortinet fgHaGroupName
        "1.3.6.1.4.1.12356.101.13.2.1.1.2", // fortinet fgHaStatsSerial
        "1.3.6.1.4.1.12356.101.13.2.1.1.11", // fortinet fgHaStatsHostname
        "1.3.6.1.4.1.12356.101.13.2.1.1.12", // fortinet fgHaStatsSyncStatus
        "1.3.6.1.4.1.14823.2.2.1.1.1.4.0", // aruba-controller wlsxSwitchRole
        "1.3.6.1.4.1.14823.2.2.1.1.1.11.1.2", // aruba-controller sysXMemorySize
        "1.3.6.1.4.1.14823.2.2.1.1.1.11.1.3", // aruba-controller sysXMemoryUsed
        "1.3.6.1.4.1.14823.2.2.1.1.1.11.1.4", // aruba-controller sysXMemoryFree
        "1.3.6.1.4.1.14823.2.2.1.1.1.12.0", // aruba-controller wlsxSwitchLicenseSerialNumber
        "1.3.6.1.4.1.14823.2.2.1.2.1.3.0", // aruba-controller wlsxSysExtModelName
        "1.3.6.1.4.1.14823.2.2.1.2.1.10.0", // aruba-controller wlsxSysExtInternalTemparature
        "1.3.6.1.4.1.14823.2.2.1.2.1.13.1.2", // aruba-controller sysExtProcessorDescr
        "1.3.6.1.4.1.14823.2.2.1.2.1.13.1.3", // aruba-controller sysExtProcessorLoad
        "1.3.6.1.4.1.14823.2.2.1.2.1.17.1.2", // aruba-controller sysExtFanStatus
        "1.3.6.1.4.1.14823.2.2.1.2.1.18.1.2", // aruba-controller sysExtPowerSupplyStatus
        "1.3.6.1.4.1.14823.2.2.1.2.1.27.0", // aruba-controller wlsxSysExtHwVersion
        "1.3.6.1.4.1.14823.2.2.1.2.1.28.0", // aruba-controller wlsxSysExtSwVersion
        "1.3.6.1.4.1.14823.2.2.1.2.1.29.0", // aruba-controller wlsxSysExtSerialNumber
        "1.3.6.1.4.1.14988.1.1.3.100.1.2", // mikrotik mtxrGaugeName
        "1.3.6.1.4.1.14988.1.1.3.100.1.3", // mikrotik mtxrGaugeValue
        "1.3.6.1.4.1.14988.1.1.3.100.1.4", // mikrotik mtxrGaugeUnit
        "1.3.6.1.4.1.14988.1.1.4.4.0", // mikrotik mtxrLicVersion
        "1.3.6.1.4.1.14988.1.1.7.3.0", // mikrotik mtxrSerialNumber
        "1.3.6.1.4.1.14988.1.1.7.4.0", // mikrotik mtxrFirmwareVersion
        "1.3.6.1.4.1.14988.1.1.7.9.0", // mikrotik mtxrBoardName
        "1.3.6.1.4.1.24681.1.4.1.1.1.1.1.2.1.3", // qnap enclosureModel
        "1.3.6.1.4.1.24681.1.4.1.1.1.1.1.2.1.3.1", // qnap Probe
        "1.3.6.1.4.1.24681.1.4.1.1.1.1.1.2.1.4", // qnap enclosureSerialNum
        "1.3.6.1.4.1.24681.1.4.1.1.1.1.1.2.1.6", // qnap enclosureName
        "1.3.6.1.4.1.24681.1.4.1.1.1.1.1.2.1.7", // qnap enclosureSystemTemp
        "1.3.6.1.4.1.24681.1.4.1.1.1.1.2.2.1.2", // qnap systemFanID
        "1.3.6.1.4.1.24681.1.4.1.1.1.1.2.2.1.4", // qnap systemFanStatus
        "1.3.6.1.4.1.24681.1.4.1.1.1.1.2.2.1.5", // qnap systemFanSpeed
        "1.3.6.1.4.1.24681.1.4.1.1.1.1.3.2.1.2", // qnap systemPowerID
        "1.3.6.1.4.1.24681.1.4.1.1.1.1.3.2.1.4", // qnap systemPowerStatus
        "1.3.6.1.4.1.24681.1.4.1.1.1.1.5.2.1.2", // qnap diskID
        "1.3.6.1.4.1.24681.1.4.1.1.1.1.5.2.1.4", // qnap diskSummary
        "1.3.6.1.4.1.24681.1.4.1.1.1.1.5.2.1.5", // qnap diskSmartInfo
        "1.3.6.1.4.1.24681.1.4.1.1.1.1.5.2.1.6", // qnap diskTemperture
        "1.3.6.1.4.1.24681.1.4.1.1.1.1.5.2.1.8", // qnap diskModel
        "1.3.6.1.4.1.24681.1.4.1.1.1.1.5.2.1.9", // qnap diskCapacity
        "1.3.6.1.4.1.24681.1.4.1.1.1.2.1.2.1.2", // qnap raidID
        "1.3.6.1.4.1.24681.1.4.1.1.1.2.1.2.1.3", // qnap raidCapacity
        "1.3.6.1.4.1.24681.1.4.1.1.1.2.1.2.1.4", // qnap raidFreeSize
        "1.3.6.1.4.1.24681.1.4.1.1.1.2.1.2.1.5", // qnap raidStatus
        "1.3.6.1.4.1.24681.1.4.1.1.1.2.1.2.1.7", // qnap raidLevel
        "1.3.6.1.4.1.24681.1.4.1.1.1.2.3.2.1.3", // qnap volumeCapacity
        "1.3.6.1.4.1.24681.1.4.1.1.1.2.3.2.1.4", // qnap volumeFreeSize
        "1.3.6.1.4.1.24681.1.4.1.1.1.2.3.2.1.5", // qnap volumeStatus
        "1.3.6.1.4.1.24681.1.4.1.1.1.2.3.2.1.8", // qnap volumeName
        "1.3.6.1.4.1.25461.2.1.2.1.1.0", // paloalto panSysSwVersion
        "1.3.6.1.4.1.25461.2.1.2.1.2.0", // paloalto panSysHwVersion
        "1.3.6.1.4.1.25461.2.1.2.1.3.0", // paloalto panSysSerialNumber
        "1.3.6.1.4.1.25461.2.1.2.1.11.0", // paloalto panSysHAState
        "1.3.6.1.4.1.25461.2.1.2.1.12.0", // paloalto panSysHAPeerState
        "1.3.6.1.4.1.25461.2.1.2.1.13.0", // paloalto panSysHAMode
        "1.3.6.1.4.1.25461.2.1.2.2.1.0", // paloalto panChassisType
        "1.3.6.1.4.1.41112.1.4.1.1.2", // ubiquiti-airos ubntRadioMode
        "1.3.6.1.4.1.41112.1.4.1.1.4", // ubiquiti-airos ubntRadioFreq
        "1.3.6.1.4.1.41112.1.4.1.1.6", // ubiquiti-airos ubntRadioTxPower
        "1.3.6.1.4.1.41112.1.4.1.1.9", // ubiquiti-airos ubntRadioAntenna
        "1.3.6.1.4.1.41112.1.4.8.2.0", // ubiquiti-airos ubntHostNetrole
        "1.3.6.1.4.1.41112.1.4.8.3.0", // ubiquiti-airos ubntHostCpuLoad
        "1.3.6.1.4.1.41112.1.4.8.4.0", // ubiquiti-airos ubntHostTemperature
        "1.3.6.1.4.1.41112.1.5.1.1.0", // ubiquiti-edgeos ubntModel
        "1.3.6.1.4.1.41112.1.5.1.2.0", // ubiquiti-edgeos ubntSerialNumber
        "1.3.6.1.4.1.41112.1.5.1.3.0", // ubiquiti-edgeos ubntVersion
        "1.3.6.1.4.1.41112.1.5.3.2.1.2", // ubiquiti-edgeos ubntPsuType
        "1.3.6.1.4.1.41112.1.5.3.2.1.3", // ubiquiti-edgeos ubntPsuStatus
        "1.3.6.1.4.1.41112.1.5.3.2.1.4", // ubiquiti-edgeos ubntPsuOperStatus
        "1.3.6.1.4.1.41112.1.5.3.2.1.5", // ubiquiti-edgeos ubntPsuVoltage
        "1.3.6.1.4.1.41112.1.5.3.2.1.6", // ubiquiti-edgeos ubntPsuTemperature
        "1.3.6.1.4.1.41112.1.5.4.2.1.2", // ubiquiti-edgeos ubntThermType
        "1.3.6.1.4.1.41112.1.5.4.2.1.3", // ubiquiti-edgeos ubntThermTemperature
        "1.3.6.1.4.1.41112.1.5.5.2.1.2", // ubiquiti-edgeos ubntFanType
        "1.3.6.1.4.1.41112.1.5.5.2.1.3", // ubiquiti-edgeos ubntFanRpm
        "1.3.6.1.4.1.41112.1.6.3.2.0", // ubiquiti-unifi unifiApSystemIsolated
        "1.3.6.1.4.1.41112.1.6.3.3.0", // ubiquiti-unifi unifiApSystemModel
        "1.3.6.1.4.1.41112.1.6.3.4.0", // ubiquiti-unifi unifiApSystemUplink
        "1.3.6.1.4.1.41112.1.6.3.6.0", // ubiquiti-unifi unifiApSystemVersion
        "1.3.6.1.4.1.47196.4.1.1.3.11.2.1.1.3", // aruba-cx arubaWiredPSUName
        "1.3.6.1.4.1.47196.4.1.1.3.11.2.1.1.5", // aruba-cx arubaWiredPSUProductName
        "1.3.6.1.4.1.47196.4.1.1.3.11.2.1.1.6", // aruba-cx arubaWiredPSUSerialNumber
        "1.3.6.1.4.1.47196.4.1.1.3.11.2.1.1.11", // aruba-cx arubaWiredPSUStateEnum
        "1.3.6.1.4.1.47196.4.1.1.3.11.3.1.1.5", // aruba-cx arubaWiredTempSensorName
        "1.3.6.1.4.1.47196.4.1.1.3.11.3.1.1.6", // aruba-cx arubaWiredTempSensorState
        "1.3.6.1.4.1.47196.4.1.1.3.11.3.1.1.7", // aruba-cx arubaWiredTempSensorTemperature
        "1.3.6.1.4.1.47196.4.1.1.3.11.5.1.1.4", // aruba-cx arubaWiredFanName
        "1.3.6.1.4.1.47196.4.1.1.3.11.5.1.1.8", // aruba-cx arubaWiredFanRPM
        "1.3.6.1.4.1.47196.4.1.1.3.11.5.1.1.10", // aruba-cx arubaWiredFanStateEnum
        "1.3.6.1.4.1.47196.4.1.1.3.15.1.1.1.0", // aruba-cx arubaWiredVsfv2OperStatus
        "1.3.6.1.4.1.47196.4.1.1.3.15.1.2.1.2", // aruba-cx arubaWiredVsfv2MemberRole
        "1.3.6.1.4.1.47196.4.1.1.3.15.1.2.1.3", // aruba-cx arubaWiredVsfv2MemberStatus
        "1.3.6.1.4.1.47196.4.1.1.3.15.1.2.1.6", // aruba-cx arubaWiredVsfv2MemberProductName
        "1.3.6.1.4.1.47196.4.1.1.3.15.1.2.1.7", // aruba-cx arubaWiredVsfv2MemberSerialNum
        "1.3.6.1.4.1.47196.4.1.1.3.15.1.2.1.9", // aruba-cx arubaWiredVsfv2MemberCpuUtil
        "1.3.6.1.4.1.47196.4.1.1.3.15.1.2.1.10", // aruba-cx arubaWiredVsfv2MemberMemoryUtil
    ];

    /// <summary>
    /// Cisco AireOS-Controller (WLAN-Kapitel, Collectors/Wlan/AireOsReader): nur einzelne Skalare und Tabellenspalten.
    /// Die Schlüsselspalten derselben Tabellen (PSK, WEP, RADIUS-Secret, Kennwörter) stehen zusätzlich in
    /// <see cref="DeniedRoots"/>. Ein Test gleicht diese Liste mit den Spalten des Lesers ab. Steht vor <see cref="AllowedRoots"/>.
    /// </summary>
    internal static IReadOnlyList<string> WlanRoots { get; } =
    [
        "1.3.6.1.4.1.14179.1.1.1.3.0", // agentInventoryMachineModel
        "1.3.6.1.4.1.14179.1.1.1.4.0", // agentInventorySerialNumber
        "1.3.6.1.4.1.14179.1.1.1.14.0", // agentInventoryProductVersion
        "1.3.6.1.4.1.14179.1.2.13.1.2", // agentInterfaceVlanId (Index: Name)
        "1.3.6.1.4.1.14179.2.1.1.1.2", // bsnDot11EssSsid
        "1.3.6.1.4.1.14179.2.1.1.1.6", // bsnDot11EssAdminStatus
        "1.3.6.1.4.1.14179.2.1.1.1.8", // bsnDot11EssStaticWEPSecurity (an/aus, nicht der Schlüssel)
        "1.3.6.1.4.1.14179.2.1.1.1.13", // bsnDot11Ess8021xSecurity
        "1.3.6.1.4.1.14179.2.1.1.1.14", // bsnDot11Ess8021xEncryptionType
        "1.3.6.1.4.1.14179.2.1.1.1.16", // bsnDot11EssWPASecurity
        "1.3.6.1.4.1.14179.2.1.1.1.29", // bsnDot11EssWebSecurity
        "1.3.6.1.4.1.14179.2.1.1.1.42", // bsnDot11EssInterfaceName
        "1.3.6.1.4.1.14179.2.1.1.1.45", // bsnDot11EssWPAAuthKeyMgmtMode (PSK an/aus)
        "1.3.6.1.4.1.14179.2.1.1.1.51", // bsnDot11EssBroadcastSsid
        "1.3.6.1.4.1.14179.2.1.1.1.53", // bsnDot11EssRSNSecurity
        "1.3.6.1.4.1.14179.2.1.1.1.56", // bsnDot11EssRSNAuthKeyMgmtMode (PSK an/aus)
        "1.3.6.1.4.1.14179.2.2.1.1.3", // bsnAPName
        "1.3.6.1.4.1.14179.2.2.1.1.5", // bsnAPMonitorOnlyMode
        "1.3.6.1.4.1.14179.2.2.1.1.6", // bsnAPOperationStatus
        "1.3.6.1.4.1.14179.2.2.1.1.8", // bsnAPSoftwareVersion
        "1.3.6.1.4.1.14179.2.2.1.1.16", // bsnAPModel
        "1.3.6.1.4.1.14179.2.2.1.1.17", // bsnAPSerialNumber
        "1.3.6.1.4.1.14179.2.2.1.1.19", // bsnApIpAddress
        "1.3.6.1.4.1.14179.2.2.1.1.30", // bsnAPGroupVlanName (AP-Gruppe)
        "1.3.6.1.4.1.14179.2.2.1.1.33", // bsnAPEthernetMacAddress
        "1.3.6.1.4.1.14179.2.2.1.1.37", // bsnAPAdminStatus
        "1.3.6.1.4.1.14179.2.2.2.1.2", // bsnAPIfType
        "1.3.6.1.4.1.14179.2.2.2.1.4", // bsnAPIfPhyChannelNumber
        "1.3.6.1.4.1.14179.2.2.2.1.12", // bsnAPIfOperStatus
        "1.3.6.1.4.1.14179.2.2.2.1.34", // bsnAPIfAdminStatus
        "1.3.6.1.4.1.14179.2.5.1.1.2", // bsnRadiusAuthServerAddress
        "1.3.6.1.4.1.14179.2.5.1.1.3", // bsnRadiusAuthClientServerPortNumber
        "1.3.6.1.4.1.14179.2.5.1.1.5", // bsnRadiusAuthServerStatus
        "1.3.6.1.4.1.14179.2.5.2.1.2", // bsnRadiusAccServerAddress
        "1.3.6.1.4.1.14179.2.5.2.1.3", // bsnRadiusAccClientServerPortNumber
        "1.3.6.1.4.1.14179.2.5.2.1.5", // bsnRadiusAccServerStatus
        "1.3.6.1.4.1.14179.2.5.11.1.3", // bsnLocalManagementUserAccessMode (Index: Name)
        "1.3.6.1.4.1.9.9.512.1.1.1.1.3", // cLWlanProfileName
        "1.3.6.1.4.1.9.9.513.1.2.1.1.23", // cLAp11ChannelBandwidth
        "1.3.6.1.4.1.9.9.521.1.1.1.1.1", // cLWSecDot11EssCckmWpaSupport
        "1.3.6.1.4.1.9.9.521.1.1.1.1.2", // cLWSecDot11EssWpa1Security
        "1.3.6.1.4.1.9.9.521.1.1.1.1.4", // cLWSecDot11EssWpa2Security
        "1.3.6.1.4.1.9.9.521.1.1.1.1.6", // cLWSecDot11EssCckmKeyMgmtMode
        "1.3.6.1.4.1.9.9.521.1.1.1.1.17", // cLWSecDot11EssWpa3Security
    ];

    /// <summary>
    /// Erlaubte OID-Bäume (Standard-MIBs für Netzwerkgeräte und USV). Bewusst nicht: 1.3.6.1.6.3 (SNMP-Rahmen:
    /// Communities, USM-Benutzer, VACM), HOST-RESOURCES (Prozesslisten), herstellereigene Bäume außer CDP und den
    /// USV-Messwerten von APC und Eaton.
    /// </summary>
    public static IReadOnlyList<string> AllowedRoots { get; } =
    [
        "1.3.6.1.2.1.1", // SNMPv2-MIB system
        "1.3.6.1.2.1.2", // IF-MIB interfaces
        "1.3.6.1.2.1.4", // IP-MIB, IP-FORWARD-MIB (Adressen, ARP, Routen)
        "1.3.6.1.2.1.17", // BRIDGE-MIB, Q-BRIDGE-MIB (VLANs, MAC-Tabelle)
        "1.3.6.1.2.1.31", // IF-MIB ifXTable
        // Nur entityPhysical: In entLogicalTable (47.1.2) stehen bei Cisco Communities je VLAN-Kontext.
        "1.3.6.1.2.1.47.1.1", // ENTITY-MIB entityPhysical
        "1.3.6.1.2.1.105", // POWER-ETHERNET-MIB
        "1.0.8802.1.1.2", // LLDP-MIB
        "1.2.840.10006.300.43", // IEEE8023-LAG-MIB
        "1.3.6.1.4.1.9.9.23", // CISCO-CDP-MIB (Nachbarn; viele Hersteller sprechen CDP)
        // HOST-RESOURCES nur die Datenträgertabelle (Speichersysteme), Spalte für Spalte; Prozesse und Software bleiben gesperrt.
        "1.3.6.1.2.1.25.2.3.1.2", // hrStorageType
        "1.3.6.1.2.1.25.2.3.1.3", // hrStorageDescr
        "1.3.6.1.2.1.25.2.3.1.4", // hrStorageAllocationUnits
        "1.3.6.1.2.1.25.2.3.1.5", // hrStorageSize
        "1.3.6.1.2.1.25.2.3.1.6", // hrStorageUsed

        // USV. Nur Mess- und Kennwerte; Steuerung, Konfiguration und Test-Start bleiben außen vor (lesen könnte sie
        // nichts auslösen, aber dort stehen z. B. bei APC das Frontpanel-Kennwort und Trap-Communities).
        "1.3.6.1.2.1.33.1.1", // UPS-MIB upsIdent
        "1.3.6.1.2.1.33.1.2", // UPS-MIB upsBattery
        "1.3.6.1.2.1.33.1.3", // UPS-MIB upsInput
        "1.3.6.1.2.1.33.1.4", // UPS-MIB upsOutput
        "1.3.6.1.2.1.33.1.6", // UPS-MIB upsAlarm
        "1.3.6.1.2.1.33.1.7.3", // upsTestResultsSummary
        "1.3.6.1.2.1.33.1.7.4", // upsTestResultsDetail
        "1.3.6.1.2.1.33.1.9.5", // upsConfigOutputVA (Nennleistung)
        "1.3.6.1.2.1.33.1.9.6", // upsConfigOutputPower
        "1.3.6.1.4.1.318.1.1.1.1", // APC PowerNet upsIdent
        "1.3.6.1.4.1.318.1.1.1.2", // APC upsBattery
        "1.3.6.1.4.1.318.1.1.1.3", // APC upsInput
        "1.3.6.1.4.1.318.1.1.1.4", // APC upsOutput
        "1.3.6.1.4.1.318.1.1.1.7.2.3", // APC upsAdvTestDiagnosticsResults
        "1.3.6.1.4.1.318.1.1.1.7.2.4", // APC upsAdvTestLastDiagnosticsDate
        "1.3.6.1.4.1.534.1.1", // Eaton XUPS xupsIdent
        "1.3.6.1.4.1.534.1.2", // XUPS xupsBattery
        "1.3.6.1.4.1.534.1.3", // XUPS xupsInput
        "1.3.6.1.4.1.534.1.4", // XUPS xupsOutput
        "1.3.6.1.4.1.534.1.6.1", // xupsEnvAmbientTemp (der Rest von xupsEnvironment sind Kontakt-Beschreibungen)
        "1.3.6.1.4.1.534.1.7.1", // xupsAlarms (Anzahl; die Alarmtabelle wird nicht gelesen)
        "1.3.6.1.4.1.534.1.8.2", // xupsTestBatteryStatus
        "1.3.6.1.4.1.534.1.10.3", // xupsConfigOutputWatts (Nennleistung)

        .. ProfileRoots,
        .. WlanRoots,
    ];

    private readonly TransportSettings _ctx;
    private readonly IPEndPoint _endpoint;
    private readonly CredentialProfile _credential;
    public string Host { get; }

    private SafeSnmp(TransportSettings ctx, string host, IPEndPoint endpoint, CredentialProfile credential, Action<SnmpValue>? recorder)
    {
        _recorder = recorder;
        _ctx = ctx;
        Host = host;
        _endpoint = endpoint;
        _credential = credential;
    }

    /// <param name="recorder">Mitschnitt: nimmt jeden Wert auf, den diese Verbindung zurückgibt (siehe <see cref="Record"/>).
    /// Nur hier festzulegen; die Klasse hat bewusst keine Methode mit „Set“ im Namen (Architekturtest).</param>
    public static async Task<SafeSnmp> CreateAsync(TransportSettings ctx, string host, CredentialProfile credential, CancellationToken ct, int port = 161,
        Action<SnmpValue>? recorder = null)
    {
        if (credential.Kind is not (CredentialKind.SnmpCommunity or CredentialKind.SnmpV3))
            throw new ArgumentException($"Profil {credential.Name} ist kein SNMP-Profil");
        AuthErrors.EnsureUsable(credential);
        var ip = await ScopedResolver.ResolveAllowedAsync(host, ctx.Scope, ct).ConfigureAwait(false);
        // Nachweis im Audit: tatsächliche Adresse, nicht nur der Name.
        ctx.Audit.Record(host, "SNMP", $"Ziel {ip}:{port}", "ok");
        return new SafeSnmp(ctx, host, new IPEndPoint(ip, port), credential, recorder);
    }

    /// <summary>
    /// Gesperrte Bäume, unabhängig von der Freigabe: Objekte, die schon beim Lesen etwas auslösen (Skripte, Befehle)
    /// oder Geheimnisse enthalten. Sie gehen vor jeder Freigabe; die Geräteprofile nennen sie zusätzlich je Hersteller
    /// (ein Test prüft, dass jede dort genannte Sperre hier steht). Ein Walk, der vor einem dieser Bäume endet, kann
    /// sie trotzdem als Überhang streifen; deshalb lesen Profile Herstellertabellen möglichst per GET (siehe Collectors).
    /// </summary>
    public static IReadOnlyList<string> DeniedRoots { get; } =
    [
        "1.3.6.1.4.1.8072.1.3", // NET-SNMP-EXTEND-MIB nsExtend: führt Befehle beim Lesen aus
        "1.3.6.1.4.1.2021.2", // UCD-SNMP-MIB prTable (Prozessprüfung mit Befehl)
        "1.3.6.1.4.1.2021.8", // UCD-SNMP-MIB extTable: führt Befehle beim Lesen aus
        "1.3.6.1.2.1.25.1.4", // HOST-RESOURCES hrSystemInitialLoadParameters (Kernel-Befehlszeile)
        "1.3.6.1.2.1.25.4", // HOST-RESOURCES hrSWRun (Prozesse mit Parametern)
        "1.3.6.1.2.1.25.5", // hrSWRunPerf
        "1.3.6.1.2.1.25.6", // hrSWInstalled
        "1.3.6.1.6.3", // SNMP-Rahmen: Communities, USM-Benutzer, VACM

        // Aus den Geräteprofilen (je Hersteller recherchiert; Wirkung beim Lesen, Geheimnisse, Steuerung):
        "1.3.6.1.4.1.9.9.10", // cisco ciscoFlashMIB: Steuerung
        "1.3.6.1.4.1.9.9.41", // cisco ciscoSyslogMIB: Log
        "1.3.6.1.4.1.9.9.43", // cisco ciscoConfigManMIB: Konfiguration
        "1.3.6.1.4.1.9.9.96", // cisco ciscoConfigCopyMIB: Kennwort
        "1.3.6.1.4.1.9.9.171", // cisco ciscoIpSecFlowMonitorMIB: VPN
        "1.3.6.1.4.1.9.10.56", // cisco ciscoAAAServerMIB: Kennwort
        "1.3.6.1.4.1.11.2.14.4", // hpe-procurve icfSecurity: Kennwort
        "1.3.6.1.4.1.11.2.14.11.5.1.7", // hpe-procurve hpConfig: Steuerung
        "1.3.6.1.4.1.11.2.14.11.5.1.19", // hpe-procurve hpicfUsrAuthMIB: Kennwort
        "1.3.6.1.4.1.11.2.14.11.5.1.38", // hpe-procurve hpicfSnmpMIB: Community
        "1.3.6.1.4.1.674.10895.5000.2.6132.1.1.1.2", // dell-powerconnect agentConfigGroup (Dell-FASTPATH, nicht belegt): Kennwort
        "1.3.6.1.4.1.890.1.6.22.2", // zyxel zldIpSecVPN: VPN
        "1.3.6.1.4.1.890.1.15.3.2.1", // zyxel sysMgmtReboot: Steuerung
        "1.3.6.1.4.1.890.1.15.3.2.2", // zyxel sysMgmtConfigSave: Steuerung
        "1.3.6.1.4.1.890.1.15.3.2.3", // zyxel sysMgmtRestoreDefaultConfig: Steuerung
        "1.3.6.1.4.1.890.1.15.3.2.16", // zyxel sysMgmtUsers: Benutzer
        "1.3.6.1.4.1.890.1.15.3.26.4", // zyxel zyxelHwMonitorSetup: Steuerung
        // Cisco AireOS (AIRESPACE- und CISCO-LWAPP-MIBs, nach den MIB-Dateien): Schlüssel, Kennwörter, Clients, Rogues, Sitzungen.
        "1.3.6.1.4.1.9.9.512.1.10.2", // cLAPGroupNtpAuthKeyConfigTable: Schlüssel
        "1.3.6.1.4.1.9.9.513.1.1.1.1.37", // cLApNsiKey: Schlüssel
        "1.3.6.1.4.1.9.9.513.1.1.1.1.87", // cLApCtsSxpDefaultPassword: Kennwort
        "1.3.6.1.4.1.9.9.513.1.4", // CISCO-LWAPP-AP-MIB Zugangsdaten der APs: Kennwort
        "1.3.6.1.4.1.9.9.513.1.7", // 802.1X-Supplicant der APs: Kennwort
        "1.3.6.1.4.1.9.9.513.1.8", // cLApSeClientTable: Clients mit Benutzer und Adresse
        "1.3.6.1.4.1.9.9.513.1.11", // ciscoLwappPacketDumpInfo: FTP-Benutzer und -Kennwort
        "1.3.6.1.4.1.9.9.513.1.16.1.1.3", // cLApProfileCredentialGlobalUserName: Benutzer
        "1.3.6.1.4.1.9.9.513.1.16.1.1.4", // cLApProfileCredentialGlobalPassword: Kennwort
        "1.3.6.1.4.1.9.9.513.1.16.1.1.5", // cLApProfileCredentialGlobalSecret: Kennwort
        "1.3.6.1.4.1.9.9.513.1.16.1.1.39", // cLApProfile802dot1xSupplicantUsername: Benutzer
        "1.3.6.1.4.1.9.9.513.1.16.1.1.40", // cLApProfile802dot1xSupplicantPassword: Kennwort
        "1.3.6.1.4.1.9.9.513.1.17", // Paketmitschnitt-Profile der APs: FTP-Benutzer und -Kennwort
        "1.3.6.1.4.1.9.9.521.1.1.1.1.8", // cLWSecDot11EssPsk: PSK
        "1.3.6.1.4.1.9.9.521.1.1.2.1.5", // cLWSecDot11EssCkipKey: Schlüssel
        "1.3.6.1.4.1.9.9.521.1.1.5", // cLWSecMPskKeysTable: Schlüssel
        "1.3.6.1.4.1.9.9.618.1.1", // CISCO-LWAPP-SYS-MIB Übertragungen: Schlüssel, Kennwörter
        "1.3.6.1.4.1.14179.1.1.2.4", // agentTrapLogTable: Ereignistexte (Benutzer, Adressen)
        "1.3.6.1.4.1.14179.1.2.1.1", // agentLoginSessionTable: Sitzungen mit Benutzer und Adresse
        "1.3.6.1.4.1.14179.1.2.3.18", // agentNetworkSecureWebPassword: Kennwort
        "1.3.6.1.4.1.14179.1.2.5.5", // agentSnmpCommunityConfigTable: Communities
        "1.3.6.1.4.1.14179.1.2.5.6", // agentSnmpTrapReceiverConfigTable: Trap-Empfänger mit Community
        "1.3.6.1.4.1.14179.1.2.6.2", // agentSnmpV3UserConfigTable: Kennwörter
        "1.3.6.1.4.1.14179.1.2.9", // agentTransfer: Ziele, Schlüssel der Konfigurationsdatei, Steuerung
        "1.3.6.1.4.1.14179.2.1.1.1.10", // bsnDot11EssStaticWEPDefaultKey: WEP-Schlüssel
        "1.3.6.1.4.1.14179.2.1.1.1.22", // bsnDot11EssVpnSharedKey: Schlüssel
        "1.3.6.1.4.1.14179.2.1.1.1.46", // bsnDot11EssWPAAuthPresharedKey: PSK
        "1.3.6.1.4.1.14179.2.1.1.1.50", // bsnDot11EssWPAAuthPresharedKeyHex: PSK
        "1.3.6.1.4.1.14179.2.1.1.1.57", // bsnDot11EssRSNAuthPresharedKey: PSK
        "1.3.6.1.4.1.14179.2.1.1.1.58", // bsnDot11EssRSNAuthPresharedKeyHex: PSK
        "1.3.6.1.4.1.14179.2.1.4", // bsnMobileStationTable: Clients
        "1.3.6.1.4.1.14179.2.1.5", // bsnMobileStationPerRadioPerVapTable: Clients
        "1.3.6.1.4.1.14179.2.1.6", // bsnMobileStationStatsTable: Clients
        "1.3.6.1.4.1.14179.2.1.7", // bsnRogueAPTable: fremde Geräte
        "1.3.6.1.4.1.14179.2.1.8", // bsnRogueAPAirespaceAPTable: fremde Geräte
        "1.3.6.1.4.1.14179.2.1.10", // bsnMobileStationByIpTable: Clients
        "1.3.6.1.4.1.14179.2.1.11", // bsnMobileStationRssiDataTable: Clients
        "1.3.6.1.4.1.14179.2.1.12", // bsnWatchListClientTable: Clients
        "1.3.6.1.4.1.14179.2.1.13", // bsnMobileStationByUsernameTable: Clients
        "1.3.6.1.4.1.14179.2.1.14", // bsnRogueClientTable: fremde Clients
        "1.3.6.1.4.1.14179.2.1.15", // bsnRogueClientAirespaceAPTable: fremde Clients
        "1.3.6.1.4.1.14179.2.1.16", // bsnRogueClientPerRogueAPTable: fremde Clients
        "1.3.6.1.4.1.14179.2.1.21", // bsnMobileStationExtStatsTable: Clients
        "1.3.6.1.4.1.14179.2.3.1.47.2", // bsnBridgingSharedSecretKey: Schlüssel
        "1.3.6.1.4.1.14179.2.5.1.1.4", // bsnRadiusAuthServerKey: RADIUS-Secret
        "1.3.6.1.4.1.14179.2.5.1.1.18", // bsnRadiusAuthServerKeyWrapKEKkey: Schlüssel
        "1.3.6.1.4.1.14179.2.5.1.1.19", // bsnRadiusAuthServerKeyWrapMACKkey: Schlüssel
        "1.3.6.1.4.1.14179.2.5.2.1.4", // bsnRadiusAccServerKey: RADIUS-Secret
        "1.3.6.1.4.1.14179.2.5.5", // bsnUsersTable: Kennwörter
        "1.3.6.1.4.1.14179.2.5.6", // bsnBlackListClientTable: Clients
        "1.3.6.1.4.1.14179.2.5.9", // bsnMacFilterTable: Clients mit Beschreibung
        "1.3.6.1.4.1.14179.2.5.10", // bsnLocalNetUserTable: Kennwörter
        "1.3.6.1.4.1.14179.2.5.11.1.2", // bsnLocalManagementUserPassword: Kennwort
        "1.3.6.1.4.1.14179.2.5.19", // bsnExternalPolicyServerTable: Schlüssel
        "1.3.6.1.4.1.14179.2.5.22", // bsnAPAuthorizationTable: Schlüssel
        "1.3.6.1.4.1.14179.2.9", // bsnIpsec: Zertifikate, Kennwort
        "1.3.6.1.4.1.1916.1.1.1.6", // extreme extremeConfigToUseOnReboot: Steuerung
        "1.3.6.1.4.1.1916.1.1.1.42", // extreme extremeRebootTable: Steuerung
        "1.3.6.1.4.1.1916.1.1.1.43", // extreme extremeDownloadImageTable: Steuerung
        "1.3.6.1.4.1.1916.1.1.1.44", // extreme extremeInstallImageTable: Steuerung
        "1.3.6.1.4.1.1916.1.1.1.53", // extreme extremeAutoSave: Konfiguration
        "1.3.6.1.4.1.1916.1.10", // extreme extremeFileTransfer: Steuerung
        "1.3.6.1.4.1.1916.1.23", // extreme extremeSnmpv3: Schlüssel
        "1.3.6.1.4.1.1916.1.33.2.1.11", // extreme extremeStackMemberCurConfig: Konfiguration
        "1.3.6.1.4.1.2011.5.2", // huawei hwAaa: Kennwort
        "1.3.6.1.4.1.2011.5.25.31.1.1.3.1.19", // huawei hwEntityOpticalUserEeprom: Steuerung
        "1.3.6.1.4.1.2011.5.25.31.1.1.5", // huawei hwMonitorOutputTable: Schlüssel
        "1.3.6.1.4.1.2011.5.25.31.1.1.7", // huawei hwVirtualCableTestTable: Steuerung
        "1.3.6.1.4.1.2011.5.25.31.1.1.29", // huawei hwUploadDiagnosticsTable: Steuerung
        "1.3.6.1.4.1.2011.5.25.31.1.1.30", // huawei hwDownloadDiagnosticsTable: Steuerung
        "1.3.6.1.4.1.2011.5.25.164", // huawei hwSnmpExtMIB: Community
        "1.3.6.1.4.1.2011.5.25.183.1.30", // huawei hwStackUpgradeTable: Kennwort
        "1.3.6.1.4.1.2011.6.3", // huawei hwDev: Community
        "1.3.6.1.4.1.2011.6.9", // huawei hwFlash: Steuerung
        "1.3.6.1.4.1.2011.6.10", // huawei hwConfig: Konfiguration
        "1.3.6.1.4.1.2011.6.35", // huawei hwSyslog (HUAWEI-SYSLOG-MIB): Log
        "1.3.6.1.4.1.2356.11.1.46", // lancom lcsStatusIeee8021x: Clients
        "1.3.6.1.4.1.2356.11.1.56", // lancom lcsStatusAccounting: Benutzer
        "1.3.6.1.4.1.2356.11.1.301", // lancom lcsStatusLastAdminLoginsTable: Benutzer
        "1.3.6.1.4.1.2356.11.2", // lancom lcsSetup: Kennwort
        "1.3.6.1.4.1.2356.11.4", // lancom lcsOther: Steuerung
        "1.3.6.1.4.1.2356.14.1.3", // lancom-sx lcsSystemAccount: Kennwort
        "1.3.6.1.4.1.2356.14.1.5", // lancom-sx lcsSyslog: Log
        "1.3.6.1.4.1.2356.14.1.6", // lancom-sx lcsSnmp: Community
        "1.3.6.1.4.1.2356.14.2", // lancom-sx lcsConfiguration: Kennwort
        "1.3.6.1.4.1.2356.14.3", // lancom-sx lcsSecurity: Benutzer
        "1.3.6.1.4.1.2356.14.4", // lancom-sx lcsMaintenance: Steuerung
        "1.3.6.1.4.1.2356.100.2", // lancom-sx lcsConfiguration: Konfiguration
        "1.3.6.1.4.1.2604.5.1.1.4", // sophos-xg sfosDeviceAppKey: Schlüssel
        "1.3.6.1.4.1.2604.5.1.2.6", // sophos-xg sfosLiveUsersCount: Benutzer
        "1.3.6.1.4.1.2604.5.1.4.2", // sophos-xg sfosDeviceCurrentAppKey: Schlüssel
        "1.3.6.1.4.1.2604.5.1.4.3", // sophos-xg sfosDevicePeerAppKey: Schlüssel
        "1.3.6.1.4.1.2604.5.1.4.8", // sophos-xg sfosDeviceHAPort: Konfiguration
        "1.3.6.1.4.1.2604.5.1.4.9", // sophos-xg sfosDeviceHACurrentIP: Konfiguration
        "1.3.6.1.4.1.2604.5.1.4.10", // sophos-xg sfosDeviceHAPeerIP: Konfiguration
        "1.3.6.1.4.1.2604.5.1.4.11", // sophos-xg sfosDeviceHAMonitoringPort: Konfiguration
        "1.3.6.1.4.1.2604.5.1.6", // sophos-xg sfosXGTunnelInfo: VPN
        "1.3.6.1.4.1.2604.5.1.7", // sophos-xg sfosXGWiFiInfo: Clients
        "1.3.6.1.4.1.2604.5.1.8", // sophos-xg sfosXGTrap: Log
        "1.3.6.1.4.1.2636.3.18", // juniper jnxCfgMgmt: Konfiguration
        "1.3.6.1.4.1.2636.3.35", // juniper jnxSyslog: Log
        "1.3.6.1.4.1.2636.3.51.1", // juniper jnxUserAAAMib: Benutzer
        "1.3.6.1.4.1.2636.3.63.1", // juniper jnxLicenseMIB: Schlüssel
        "1.3.6.1.4.1.4413.1.1.1.1.2", // ubiquiti-edgeswitch agentTrapLogGroup: Log
        "1.3.6.1.4.1.4413.1.1.1.2", // ubiquiti-edgeswitch agentConfigGroup: Kennwort
        "1.3.6.1.4.1.4413.1.1.1.3", // ubiquiti-edgeswitch agentSystemGroup: Steuerung
        "1.3.6.1.4.1.4413.1.1.43.4", // ubiquiti-edgeswitch boxsLocatorLedConfigGroup: Steuerung
        "1.3.6.1.4.1.4526.10.1.1.2", // netgear agentTrapLogGroup: Log
        "1.3.6.1.4.1.4526.10.1.2", // netgear agentConfigGroup: Kennwort
        "1.3.6.1.4.1.4526.10.1.3", // netgear agentSystemGroup: Steuerung
        "1.3.6.1.4.1.6027.3.5", // dell-os9 f10CopyConfigMib: Konfiguration
        "1.3.6.1.4.1.6027.3.30", // dell-os9 dellNetSyslogMib: Log
        "1.3.6.1.4.1.6574.4", // synology SYNOLOGY-UPS-MIB (Teilbaum): USV am NAS; die USV selbst steht im eigenen Kapitel
        "1.3.6.1.4.1.6574.6", // synology SYNOLOGY-SERVICES-MIB (Teilbaum): Dienste mit angemeldeten Benutzern
        "1.3.6.1.4.1.6574.201", // synology Teilbaum 201 (Recherche): nicht nötig, Inhalt nicht dokumentiert
        "1.3.6.1.4.1.12356.100.1.2.100", // fortinet fnAdmin: Benutzer
        "1.3.6.1.4.1.12356.101.3.2.2", // fortinet fgVdTpTable: Konfiguration
        "1.3.6.1.4.1.12356.101.5", // fortinet fgFirewall: Konfiguration
        "1.3.6.1.4.1.12356.101.6", // fortinet fgMgmt: Benutzer
        "1.3.6.1.4.1.12356.101.12", // fortinet fgVpn: VPN
        "1.3.6.1.4.1.12356.101.18", // fortinet fgDevice: Clients
        "1.3.6.1.4.1.12356.101.21", // fortinet fgLog: Log
        "1.3.6.1.4.1.12356.101.22", // fortinet fgConfig: Konfiguration
        "1.3.6.1.4.1.12356.101.23", // fortinet fgDhcp: Clients
        "1.3.6.1.4.1.14823.2.2.1.1.1.8", // aruba-controller wlsxSwitchLicenseTable: Schlüssel
        "1.3.6.1.4.1.14823.2.2.1.1.2", // aruba-controller wlsxUserInfoGroup: Benutzer
        "1.3.6.1.4.1.14823.2.2.1.1.5.4.1.1", // aruba-controller iapBranchKey: Schlüssel
        "1.3.6.1.4.1.14823.2.2.1.2.1.20", // aruba-controller wlsxSysExtSwitchLicenseTable: Schlüssel
        "1.3.6.1.4.1.14823.2.2.1.4", // aruba-controller wlsxUserMIB: Benutzer
        "1.3.6.1.4.1.14823.2.2.1.8", // aruba-controller wlsxAuthMIB: Benutzer
        "1.3.6.1.4.1.14988.1.1.1", // mikrotik mtxrWireless: Clients
        "1.3.6.1.4.1.14988.1.1.5", // mikrotik mtxrHotspot: Benutzer
        "1.3.6.1.4.1.14988.1.1.6", // mikrotik mtxrDHCP: Clients
        "1.3.6.1.4.1.14988.1.1.7.1", // mikrotik mtxrSystemReboot: Steuerung
        "1.3.6.1.4.1.14988.1.1.7.2", // mikrotik mtxrUSBPowerReset: Steuerung
        "1.3.6.1.4.1.14988.1.1.7.5", // mikrotik mtxrNote: Freitext
        "1.3.6.1.4.1.14988.1.1.8", // mikrotik mtxrScripts: Skript
        "1.3.6.1.4.1.14988.1.1.12", // mikrotik mtxrGps: Standort
        "1.3.6.1.4.1.14988.1.1.16", // mikrotik mtxrLTEModem: Teilnehmerdaten
        "1.3.6.1.4.1.14988.1.1.18", // mikrotik mtxrScriptRun: führt beim Lesen ein Skript aus
        "1.3.6.1.4.1.14988.1.1.20", // mikrotik mtxrIPSec: VPN
        "1.3.6.1.4.1.24681.1.1", // qnap systemEventMsg: Ereignistexte (Benutzernamen, Adressen)
        "1.3.6.1.4.1.25461.2.1.2.3", // paloalto panSession: Sitzungen
        "1.3.6.1.4.1.25461.2.1.2.4", // paloalto panMgmt: Steuerung
        "1.3.6.1.4.1.25461.2.1.2.5", // paloalto panGlobalProtect: VPN
        "1.3.6.1.4.1.25461.2.1.2.6", // paloalto panLogCollector: Log
        "1.3.6.1.4.1.25461.2.1.2.7", // paloalto panDeviceLogging: Log
        "1.3.6.1.4.1.25461.2.1.2.8", // paloalto panSSLBroker: Schlüssel
        "1.3.6.1.4.1.41112.1.4.5", // ubiquiti-airos ubntWlStatTable: Clients/Netze
        "1.3.6.1.4.1.41112.1.4.7", // ubiquiti-airos ubntStaTable: Clients
        "1.3.6.1.4.1.41112.1.4.9", // ubiquiti-airos ubntGpsInfo: Standort
        "1.3.6.1.4.1.41112.1.6.1.2", // ubiquiti-unifi unifiVapTable: Clients/Netze
        "1.3.6.1.4.1.47196.4.1.1.3.16", // aruba-cx arubaWiredAAAMIB: Kennwort
        "1.3.6.1.4.1.47196.4.1.1.3.17", // aruba-cx arubaWiredPortAccessMIB: Benutzer
        "1.3.6.1.4.1.47196.4.1.1.3.19", // aruba-cx arubaWiredMacNotifyMIB: Clients
        "1.3.6.1.4.1.47196.4.1.1.3.20", // aruba-cx arubaWiredConfigMIB: Konfiguration
        "1.3.6.1.4.1.47196.4.1.1.3.21", // aruba-cx arubaWiredPortSecurityMIB: Clients
        "1.3.6.1.4.1.47196.4.1.1.3.26", // aruba-cx arubaWiredSwitchImage: Steuerung
        "1.3.6.1.4.1.55062.1.14", // qnap QTS-MIB (Teilbaum Dienste): Dienste und Freigaben
    ];

    /// <summary>
    /// Liegt die OID in einem erlaubten und keinem gesperrten Baum? (Punktgrenze: „1.3.6.1.2.1.10“ liegt nicht unter
    /// „1.3.6.1.2.1.1“.)
    /// </summary>
    public static bool IsAllowed(string oid) => IsAllowed(oid, AllowedRoots, DeniedRoots);

    /// <summary>Die Regel selbst: Sperre vor Freigabe.</summary>
    internal static bool IsAllowed(string oid, IEnumerable<string> allowed, IEnumerable<string> denied) =>
        !denied.Any(r => IsUnder(oid, r)) && allowed.Any(r => IsUnder(oid, r));

    /// <summary>OID gleich oder unterhalb von <paramref name="root"/>, an Punktgrenzen.</summary>
    public static bool IsUnder(string oid, string root) => oid == root || oid.StartsWith(root + ".", StringComparison.Ordinal);

    private static void EnsureAllowed(string oid)
    {
        if (!IsAllowed(oid)) throw new ReadOnlyViolationException($"SNMP-OID {oid} liegt außerhalb der freigegebenen Bereiche");
    }

    /// <summary>
    /// Ein Walk darf keine Sperre unter sich haben: Er holt alles unterhalb der Wurzel, die Prüfung der Wurzel allein
    /// ließe eine künftige breite Freigabe still an einer Sperre vorbeilesen.
    /// </summary>
    internal static bool CanWalk(string rootOid, IEnumerable<string> allowed, IEnumerable<string> denied) =>
        IsAllowed(rootOid, allowed, denied) && !denied.Any(d => IsUnder(d, rootOid));

    public async Task<IReadOnlyList<SnmpValue>> GetAsync(IEnumerable<string> oids, CancellationToken ct)
    {
        AuthErrors.EnsureUsable(_credential);
        var list = oids.ToList();
        foreach (var o in list) EnsureAllowed(o);
        var vars = list.Select(o => new Variable(new ObjectIdentifier(o))).ToList();
        var opText = "GET " + string.Join(",", list);
        try
        {
            var reply = await SendAsync(async (priv, report, token) =>
            {
                ISnmpMessage request = _credential.Kind == CredentialKind.SnmpCommunity
                    ? new GetRequestMessage(Messenger.NextRequestId, VersionCode.V2, Community(), vars)
                    : new GetRequestMessage(VersionCode.V3, Messenger.NextMessageId, Messenger.NextRequestId, User(), OctetString.Empty, vars, priv!,
                        Messenger.MaxMessageSize, report!);
                return await request.GetResponseAsync(_endpoint, token).ConfigureAwait(false);
            }, opText, ct).ConfigureAwait(false);
            var status = reply.Pdu().ErrorStatus.ToInt32();
            if (status != 0) throw new SnmpErrorException($"{Host}: Gerät meldet Fehler {(ErrorCode)status} bei GET");
            // Nur die angefragten Objekte, je eines: Was ein Gerät darüber hinaus schickt, liegt womöglich außerhalb der Freigabe.
            var asked = list.ToHashSet(StringComparer.Ordinal);
            var answered = reply.Pdu().Variables.Where(v => asked.Remove(v.Id.ToString())).ToArray();
            var result = answered.Select(Convert).ToArray();
            foreach (var v in answered) Record(v);
            _ctx.Audit.Record(Host, "SNMP", opText, $"{result.Length} Werte");
            return result;
        }
        catch (Exception ex) when (IsForeign(ex))
        {
            _ctx.Audit.Record(Host, "SNMP", opText, "Fehler", ex.GetType().Name);
            throw Shielded(ex, "GET");
        }
    }

    /// <summary>Fehler der Bibliothek (nicht eigene, nicht Abbruch).</summary>
    private static bool IsForeign(Exception ex) =>
        ex is not (AuthenticationFailedException or ReadOnlyViolationException or ScopeViolationException or SnmpNoResponseException
            or SnmpErrorException or OperationCanceledException);

    /// <summary>
    /// Fester Text statt der Meldung der Bibliothek: Die könnte Teile der Nachricht (Community, Rohbytes) enthalten und
    /// ginge sonst über die Hinweise ins Dokument. Ohne InnerException aus demselben Grund.
    /// </summary>
    private SnmpErrorException Shielded(Exception ex, string op) => new($"{Host}: SNMP-Antwort nicht lesbar ({op}, {ex.GetType().Name})");

    /// <summary>
    /// Liest einen Teilbaum mit GETBULK, höchstens <paramref name="maxValues"/> Werte (MAC- und ARP-Tabellen können
    /// sehr groß sein). Bricht ab, wenn der Agent nicht vorankommt (fehlerhafte Agenten liefern dieselbe OID erneut).
    /// <paramref name="singleSteps"/>: jede Runde nur eine Zeile, damit am Ende höchstens ein Objekt hinter dem Baum
    /// vom Gerät geholt wird (für Herstellerbäume, in deren Nachbarschaft Objekte mit Wirkung beim Lesen liegen können).
    /// </summary>
    public async Task<SnmpWalk> WalkAsync(string rootOid, CancellationToken ct, int maxValues = 10_000, bool singleSteps = false)
    {
        AuthErrors.EnsureUsable(_credential);
        EnsureAllowed(rootOid);
        if (!CanWalk(rootOid, AllowedRoots, DeniedRoots))
            throw new ReadOnlyViolationException($"SNMP-Walk ab {rootOid} würde einen gesperrten Bereich einschließen");
        var root = new ObjectIdentifier(rootOid);
        var list = new List<SnmpValue>();
        var current = root;
        var truncated = false;
        var shrunk = false;
        // Erste Runde mit einer Zeile: Ist die Tabelle leer, kommt so nur ein Wert hinter dem Baum zurück statt 20
        // (GETBULK liefert stets die folgenden Objekte, auch außerhalb der Freigabe; sie werden verworfen).
        var repetitions = 1;
        try
        {
            while (true)
            {
                var start = current;
                var reps = repetitions;
                var reply = await SendAsync(async (priv, report, token) =>
                {
                    var vars = new List<Variable> { new(start) };
                    ISnmpMessage request = _credential.Kind == CredentialKind.SnmpCommunity
                        ? new GetBulkRequestMessage(Messenger.NextRequestId, VersionCode.V2, Community(), 0, reps, vars)
                        : new GetBulkRequestMessage(VersionCode.V3, Messenger.NextMessageId, Messenger.NextRequestId, User(), OctetString.Empty, 0,
                            reps, vars, priv!, Messenger.MaxMessageSize, report!);
                    return await request.GetResponseAsync(_endpoint, token).ConfigureAwait(false);
                }, $"WALK {rootOid}", ct).ConfigureAwait(false);
                var pdu = reply.Pdu();
                var status = pdu.ErrorStatus.ToInt32();
                if (status == (int)ErrorCode.TooBig && repetitions > 1)
                {
                    // Antwort zu groß für das Gerät: mit weniger Zeilen je Runde erneut, danach nicht wieder hoch.
                    repetitions = Math.Max(1, repetitions / 4);
                    shrunk = true;
                    continue;
                }
                // Sonst nicht still enden: Eine halb gelesene Tabelle sähe vollständig aus.
                if (status != 0) throw new SnmpErrorException($"{Host}: Gerät meldet Fehler {(ErrorCode)status} beim Lesen von {rootOid}");
                var progressed = false;
                var done = pdu.Variables.Count == 0;
                foreach (var v in pdu.Variables)
                {
                    if (v.Data.TypeCode == SnmpType.EndOfMibView || !IsBelow(v.Id, root) || v.Id.CompareTo(current) <= 0)
                    {
                        done = true;
                        break;
                    }
                    if (list.Count >= maxValues)
                    {
                        truncated = true;
                        done = true;
                        break;
                    }
                    list.Add(Convert(v));
                    Record(v);
                    current = v.Id;
                    progressed = true;
                }
                if (done || !progressed) break;
                if (!shrunk && !singleSteps) repetitions = MaxRepetitions;
            }
            _ctx.Audit.Record(Host, "SNMP", $"WALK {rootOid}", $"{list.Count} Werte{(truncated ? " (gekürzt)" : "")}");
            return new SnmpWalk(list, truncated);
        }
        catch (Exception ex) when (ex is not (AuthenticationFailedException or ReadOnlyViolationException or SnmpNoResponseException
                                       or ScopeViolationException or OperationCanceledException))
        {
            _ctx.Audit.Record(Host, "SNMP", $"WALK {rootOid}", "Fehler", ex.GetType().Name);
            if (IsForeign(ex)) throw Shielded(ex, "WALK");
            throw;
        }
    }

    private readonly Action<SnmpValue>? _recorder;

    /// <summary>
    /// Gibt jeden Wert, den diese Instanz an den Aufrufer zurückgibt (GET, Walk, Herstellerbaum), an den Mitschnitt weiter,
    /// mit den Bytes von Octet-Strings bis <see cref="MaxValueLength"/>; fehlende Werte nicht. So enthält er genau das
    /// Gelesene, nach denselben Freigaben und Sperren.
    /// </summary>
    private void Record(Variable v)
    {
        if (_recorder is not { } recorder) return;
        var value = Convert(v);
        if (value.IsMissing) return;
        var raw = v.Data is OctetString s ? s.GetRaw() : null;
        recorder(value with { Raw = raw is { Length: > MaxValueLength } ? raw[..MaxValueLength] : raw });
    }

    /// <summary>
    /// Gesperrte Bäume, deren Objekte schon beim Lesen etwas ausführen. Ein Walk nähert sich einem gesperrten Baum immer
    /// bis zu dessen erstem Objekt (GETNEXT holt das nächste vorhandene, wo immer es liegt); bei diesen Bäumen wäre schon
    /// das zu viel. Ein Herstellerbaum, der einen davon enthält, wird deshalb gar nicht gelesen.
    /// </summary>
    public static IReadOnlyList<string> ReadEffectRoots { get; } =
    [
        "1.3.6.1.4.1.8072.1.3", // NET-SNMP-EXTEND-MIB nsExtend
        "1.3.6.1.4.1.2021.2", // UCD-SNMP-MIB prTable
        "1.3.6.1.4.1.2021.8", // UCD-SNMP-MIB extTable
        "1.3.6.1.4.1.14988.1.1.18", // mikrotik mtxrScriptRun
    ];

    /// <summary>
    /// Hersteller, deren Baum Zugangsdaten im Klartext lesbar ablegt (Benutzer, Kennwörter, Communities, Mail- und
    /// Trap-Ziele der Netzwerkkarte) und für die keine vollständige Sperrliste recherchiert ist: Ihr Herstellerbaum wird
    /// nicht gelesen. Die gelesenen Werte (Modell, Seriennummer, Zustand) kommen weiter in den Mitschnitt.
    /// </summary>
    public static IReadOnlyList<string> SecretVendorRoots { get; } =
    [
        "1.3.6.1.4.1.318", // APC PowerNet
        "1.3.6.1.4.1.534", // Eaton XUPS
        "1.3.6.1.4.1.705", // MGE (heute Eaton)
        "1.3.6.1.4.1.14179", // Airespace (Cisco AireOS): PSKs, RADIUS-Secrets, Kennwörter; nur die gesperrten sind recherchiert
    ];

    /// <summary>Höchstzahl Werte je Herstellerbaum; Cisco- oder Huawei-Bäume können sehr groß sein.</summary>
    public const int VendorWalkMaxValues = 20_000;

    private static readonly System.Text.RegularExpressions.Regex VendorRootPattern = new(@"^1\.3\.6\.1\.4\.1\.[1-9][0-9]{0,8}$");

    /// <summary>Warum der Herstellerbaum unter <paramref name="root"/> nicht gelesen wird, oder null.</summary>
    public static string? VendorWalkRefusal(string root)
    {
        if (!VendorRootPattern.IsMatch(root)) return "keine Herstellerkennung (erwartet 1.3.6.1.4.1.<Nummer>)";
        if (ReadEffectRoots.Any(r => IsUnder(r, root))) return "der Baum enthält Objekte, die beim Lesen Befehle oder Skripte ausführen";
        if (DeniedRoots.Any(d => IsUnder(root, d))) return "der Baum ist gesperrt";
        if (SecretVendorRoots.Any(r => IsUnder(root, r))) return "der Hersteller legt Zugangsdaten in seinem Baum ab";
        return null;
    }

    /// <summary>
    /// Liest den Baum eines Herstellers (genau 1.3.6.1.4.1.&lt;Nummer&gt;, aus sysObjectID) für den Mitschnitt, auch außerhalb
    /// von <see cref="AllowedRoots"/>. Nur wenn der Lauf es ausdrücklich erlaubt (<see cref="TransportSettings.AllowSnmpVendorWalk"/>).
    /// Die Sperren gelten weiter: Jede Runde holt nur ein Objekt; liegt es in einem gesperrten Baum, wird es verworfen und
    /// der Walk hinter diesem Baum fortgesetzt. Das Gerät hat damit höchstens ein Objekt je gesperrtem Baum gelesen.
    /// </summary>
    public async Task<SnmpVendorWalk> WalkVendorTreeAsync(string root, CancellationToken ct, int maxValues = VendorWalkMaxValues)
    {
        AuthErrors.EnsureUsable(_credential);
        if (!_ctx.AllowSnmpVendorWalk)
            throw new ReadOnlyViolationException("SNMP-Herstellerbaum nur mit ausdrücklich gewähltem Mitschnitt");
        if (VendorWalkRefusal(root) is { } reason)
            throw new ReadOnlyViolationException($"SNMP-Herstellerbaum {root} wird nicht gelesen: {reason}");
        var rootId = new ObjectIdentifier(root);
        var denied = DeniedRoots.Where(d => IsUnder(d, root)).ToList();
        var list = new List<SnmpValue>();
        var current = rootId;
        var truncated = false;
        var skipped = 0;
        var opText = $"WALK {root} (Herstellerbaum)";
        try
        {
            while (true)
            {
                var start = current;
                var reply = await SendAsync(async (priv, report, token) =>
                {
                    var vars = new List<Variable> { new(start) };
                    ISnmpMessage request = _credential.Kind == CredentialKind.SnmpCommunity
                        ? new GetBulkRequestMessage(Messenger.NextRequestId, VersionCode.V2, Community(), 0, 1, vars)
                        : new GetBulkRequestMessage(VersionCode.V3, Messenger.NextMessageId, Messenger.NextRequestId, User(), OctetString.Empty, 0,
                            1, vars, priv!, Messenger.MaxMessageSize, report!);
                    return await request.GetResponseAsync(_endpoint, token).ConfigureAwait(false);
                }, opText, ct).ConfigureAwait(false);
                var pdu = reply.Pdu();
                var status = pdu.ErrorStatus.ToInt32();
                if (status != 0) throw new SnmpErrorException($"{Host}: Gerät meldet Fehler {(ErrorCode)status} beim Lesen von {root}");
                if (pdu.Variables.Count == 0) break;
                var v = pdu.Variables[0];
                if (v.Data.TypeCode == SnmpType.EndOfMibView || !IsBelow(v.Id, rootId) || v.Id.CompareTo(current) <= 0) break;
                var id = v.Id.ToString();
                if (denied.Where(d => IsUnder(id, d)).MinBy(d => d.Length) is { } hit)
                {
                    // Verwerfen (weder zurückgeben noch mitschneiden) und hinter dem gesperrten Baum weiter: GETNEXT ab dem
                    // folgenden Geschwisterknoten liefert das erste Objekt nach dem ganzen Teilbaum.
                    skipped++;
                    current = new ObjectIdentifier(Successor(hit));
                    continue;
                }
                if (list.Count >= maxValues)
                {
                    truncated = true;
                    break;
                }
                list.Add(Convert(v));
                Record(v);
                current = v.Id;
            }
            _ctx.Audit.Record(Host, "SNMP", opText, $"{list.Count} Werte{(truncated ? " (gekürzt)" : "")}, {skipped} gesperrte Bäume übersprungen");
            return new SnmpVendorWalk(list, truncated, skipped);
        }
        catch (OperationCanceledException)
        {
            // Zeitbudget oder Abbruch des Laufs: Im Audit steht, wie weit gelesen wurde.
            _ctx.Audit.Record(Host, "SNMP", opText, $"abgebrochen nach {list.Count} Werten, {skipped} gesperrte Bäume übersprungen");
            throw;
        }
        catch (Exception ex) when (ex is not (AuthenticationFailedException or ReadOnlyViolationException or SnmpNoResponseException
                                       or ScopeViolationException or OperationCanceledException))
        {
            _ctx.Audit.Record(Host, "SNMP", opText, "Fehler", ex.GetType().Name);
            if (IsForeign(ex)) throw Shielded(ex, "WALK");
            throw;
        }
    }

    /// <summary>Nächster Geschwisterknoten (letzte Stelle + 1): liegt hinter dem ganzen Teilbaum von <paramref name="oid"/>.</summary>
    internal static string Successor(string oid)
    {
        var dot = oid.LastIndexOf('.');
        return oid[..(dot + 1)] + checked(uint.Parse(oid[(dot + 1)..], System.Globalization.CultureInfo.InvariantCulture) + 1)
            .ToString(System.Globalization.CultureInfo.InvariantCulture);
    }

    private static bool IsBelow(ObjectIdentifier oid, ObjectIdentifier root)
    {
        var a = oid.ToNumerical();
        var r = root.ToNumerical();
        return a.Length > r.Length && a.AsSpan(0, r.Length).SequenceEqual(r);
    }

    private (IPrivacyProvider Priv, ISnmpMessage Report, DateTimeOffset At)? _v3;

    /// <summary>
    /// Eine Anfrage mit Zeitlimit und einem zweiten Versuch. Bei v3 zuerst die Engine-Erkennung (ohne Geheimnis):
    /// Antwortet dort niemand, geht auch keine Anmeldung hinaus.
    /// </summary>
    private async Task<ISnmpMessage> SendAsync(Func<IPrivacyProvider?, ISnmpMessage?, CancellationToken, Task<ISnmpMessage>> send, string opText,
        CancellationToken ct)
    {
        for (var attempt = 1; ; attempt++)
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(_ctx.Timeout);
            try
            {
                if (_credential.Kind == CredentialKind.SnmpCommunity) return await send(null, null, cts.Token).ConfigureAwait(false);
                var (priv, report) = await V3Async(cts.Token).ConfigureAwait(false);
                var reply = await send(priv, report, cts.Token).ConfigureAwait(false);
                if (IsNotInTimeWindow(reply))
                {
                    // RFC 3414, 3.2 Schritt 7: Gerät neu gestartet (oder Uhr abgelaufen). Keine Ablehnung: Sonst gälte nach
                    // jedem Neustart das richtige Profil hier als falsch. Der Report trägt die aktuelle Engine-Zeit (manche
                    // Engines nennen sie erst dort, nicht schon bei der Erkennung); erst wenn das nicht reicht, neu erkennen.
                    _v3 = (priv, reply, DateTimeOffset.UtcNow);
                    reply = await send(priv, reply, cts.Token).ConfigureAwait(false);
                    if (IsNotInTimeWindow(reply))
                    {
                        _v3 = null;
                        (priv, report) = await V3Async(cts.Token).ConfigureAwait(false);
                        reply = await send(priv, report, cts.Token).ConfigureAwait(false);
                    }
                }
                ThrowOnV3Error(reply);
                return reply;
            }
            catch (SocketException ex) when (ex.SocketErrorCode is SocketError.ConnectionReset or SocketError.HostUnreachable
                                                 or SocketError.NetworkUnreachable)
            {
                // ICMP „Port bzw. Host nicht erreichbar“: eindeutig kein SNMP, ohne zweiten Versuch.
                _ctx.Audit.Record(Host, "SNMP", opText, "keine Antwort", ex.SocketErrorCode.ToString());
                throw new SnmpNoResponseException($"{Host}: {SnmpTexts.NoAnswer} ({opText.Split(' ')[0]}, Port nicht erreichbar)");
            }
            catch (OperationCanceledException) when (cts.IsCancellationRequested && !ct.IsCancellationRequested)
            {
                if (attempt < Attempts) continue;
                _ctx.Audit.Record(Host, "SNMP", opText, "keine Antwort");
                throw new SnmpNoResponseException($"{Host}: {SnmpTexts.NoAnswer} ({opText.Split(' ')[0]})");
            }
        }
    }

    private async Task<(IPrivacyProvider Priv, ISnmpMessage Report)> V3Async(CancellationToken ct)
    {
        if (_v3 is { } cached && DateTimeOffset.UtcNow - cached.At < DiscoveryMaxAge) return (cached.Priv, cached.Report);
        var discovery = Messenger.GetNextDiscovery(SnmpType.GetRequestPdu);
        var report = await discovery.GetResponseAsync(_endpoint, ct).ConfigureAwait(false);
        IAuthenticationProvider auth = _credential.SnmpAuth switch
        {
            SnmpAuthProtocol.None => DefaultAuthenticationProvider.Instance,
#pragma warning disable CS0618 // MD5/SHA-1 sind veraltet, aber auf vielen Bestandsgeräten die einzige Option
            SnmpAuthProtocol.Md5 => new MD5AuthenticationProvider(new OctetString(_credential.RevealSecret())),
            SnmpAuthProtocol.Sha1 => new SHA1AuthenticationProvider(new OctetString(_credential.RevealSecret())),
#pragma warning restore CS0618
            SnmpAuthProtocol.Sha256 => new SHA256AuthenticationProvider(new OctetString(_credential.RevealSecret())),
            SnmpAuthProtocol.Sha384 => new SHA384AuthenticationProvider(new OctetString(_credential.RevealSecret())),
            SnmpAuthProtocol.Sha512 => new SHA512AuthenticationProvider(new OctetString(_credential.RevealSecret())),
            _ => throw new ArgumentOutOfRangeException(nameof(_credential.SnmpAuth)),
        };
        var privPhrase = new OctetString(_credential.RevealPrivacySecret());
        IPrivacyProvider priv = _credential.SnmpPriv switch
        {
            SnmpPrivProtocol.None => new DefaultPrivacyProvider(auth),
#pragma warning disable CS0618 // DES ist veraltet, aber auf Altgeräten noch im Einsatz
            SnmpPrivProtocol.Des => new DESPrivacyProvider(privPhrase, auth),
#pragma warning restore CS0618
            SnmpPrivProtocol.Aes128 => new AESPrivacyProvider(privPhrase, auth),
            SnmpPrivProtocol.Aes192 => new AES192PrivacyProvider(privPhrase, auth),
            SnmpPrivProtocol.Aes256 => new AES256PrivacyProvider(privPhrase, auth),
            _ => throw new ArgumentOutOfRangeException(nameof(_credential.SnmpPriv)),
        };
        _v3 = (priv, report, DateTimeOffset.UtcNow);
        return (priv, report);
    }

    private const string NotInTimeWindows = "1.3.6.1.6.3.15.1.1.2.0";

    private static bool IsNotInTimeWindow(ISnmpMessage reply) =>
        reply.Pdu().TypeCode == SnmpType.ReportPdu && reply.Pdu().Variables.Any(v => v.Id.ToString() == NotInTimeWindows);

    /// <summary>
    /// USM-Reports, die „dieses Profil passt hier nicht“ heißen (RFC 3414): unsupportedSecLevels, unknownUserNames,
    /// wrongDigests, decryptionErrors. Andere Reports (z. B. unknownEngineIDs) sind keine Ablehnung des Profils.
    /// </summary>
    private static readonly HashSet<string> RejectionReports =
        ["1.3.6.1.6.3.15.1.1.1.0", "1.3.6.1.6.3.15.1.1.3.0", "1.3.6.1.6.3.15.1.1.5.0", "1.3.6.1.6.3.15.1.1.6.0"];

    private void ThrowOnV3Error(ISnmpMessage reply)
    {
        if (reply.Pdu().TypeCode != SnmpType.ReportPdu) return;
        _v3 = null;
        if (!reply.Pdu().Variables.Any(v => RejectionReports.Contains(v.Id.ToString())))
        {
            _ctx.Audit.Record(Host, "SNMP", "v3-Anmeldung", "Report");
            throw new SnmpErrorException($"{Host}: SNMPv3-Gerät meldet einen Fehler (Report {string.Join(",", reply.Pdu().Variables.Select(v => v.Id))})");
        }
        // v3-Konten gehören dem Gerät: Die Ablehnung gilt nur hier (wie bei BMCs), das Profil bleibt für die übrigen
        // Geräte nutzbar. Reports sind nicht authentifiziert; ein gefälschter wirkt deshalb auch nur an diesem Gerät.
        _ctx.Audit.Record(Host, "SNMP", "v3-Anmeldung", "abgelehnt");
        throw AuthErrors.RejectedHere(Host, "SNMPv3");
    }

    private OctetString? _community;

    /// <summary>Einmal je Instanz: jede Anfrage eine neue Klartext-Kopie hinterließe tausende im Speicher.</summary>
    private OctetString Community() => _community ??= new(_credential.RevealSecret());

    private OctetString User() => new(_credential.UserName ?? "");

    // TimeTicks als Zahl (Hundertstelsekunden): ToString() der Bibliothek liefert einen formatierten Text.
    // Längen begrenzt: Ein Gerät, das riesige Werte schickt, soll nicht den Speicher des ganzen Laufs füllen.
    private static SnmpValue Convert(Variable v)
    {
        var text = v.Data is TimeTicks t ? t.ToUInt32().ToString(System.Globalization.CultureInfo.InvariantCulture) : v.Data.ToString();
        if (text.Length > MaxValueLength) text = text[..MaxValueLength];
        var raw = v.Data is OctetString s ? s.GetRaw() : null;
        return new(v.Id.ToString(), text, v.Data.TypeCode.ToString(), raw is { Length: > MaxRawLength } ? null : raw);
    }
}
