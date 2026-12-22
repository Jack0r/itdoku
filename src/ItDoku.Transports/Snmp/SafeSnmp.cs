using System.Net;
using System.Net.Sockets;
using ItDoku.Core;
using ItDoku.Core.Scope;
using Lextm.SharpSnmpLib;
using Lextm.SharpSnmpLib.Messaging;
using Lextm.SharpSnmpLib.Security;

namespace ItDoku.Transports.Snmp;

/// <summary>A value that was read. <paramref name="Raw"/>: bytes for octet strings (MAC addresses, port bitmaps), otherwise
/// null.</summary>
public sealed record SnmpValue(string Oid, string Value, string Type, byte[]? Raw = null)
{
    /// <summary>No value at this position (noSuchObject, noSuchInstance, endOfMibView).</summary>
    public bool IsMissing => Type is nameof(SnmpType.NoSuchObject) or nameof(SnmpType.NoSuchInstance) or nameof(SnmpType.EndOfMibView)
        // Null: v1-style agents return the variables empty on errors; otherwise a device would be named "Null".
        or nameof(SnmpType.Null);

    /// <summary>The value is an OID (e.g. alarm type), not text.</summary>
    public bool IsObjectId => Type == nameof(SnmpType.ObjectIdentifier);
}

/// <summary>Result of a walk; <see cref="Truncated"/> if the upper limit was reached.</summary>
public sealed record SnmpWalk(IReadOnlyList<SnmpValue> Values, bool Truncated);

/// <summary>
/// Result of a walk through the vendor tree (capture). <see cref="SkippedDenied"/>: how often the next value was in a denied
/// tree; it was discarded and the walk continued after that tree.
/// </summary>
public sealed record SnmpVendorWalk(IReadOnlyList<SnmpValue> Values, bool Truncated, int SkippedDenied);

/// <summary>The device did not answer: no SNMP, port filtered or (with v2c) wrong community.</summary>
public sealed class SnmpNoResponseException(string message) : System.TimeoutException(message);

/// <summary>The device answered with an error status (e.g. genErr); the table has not been read completely.</summary>
public sealed class SnmpErrorException(string message) : Exception(message);

/// <summary>
/// SNMP read-only: GET and walk (GETBULK). This class deliberately offers no SET call. Supports v2c (community) and v3
/// (authPriv with SHA-2/AES). Reading happens only below firmly allowed OID trees (<see cref="AllowedRoots"/>): this keeps the
/// SNMP administration tables (communities, v3 users, access rights) and vendor-specific areas with configuration or secrets
/// out; from vendor trees only individual measurement and identification groups are allowed (CDP, UPS values of APC and Eaton).
/// Note: wrong communities cause authentication failure traps on some devices.
/// </summary>
public sealed class SafeSnmp
{
    private const int MaxRepetitions = 20;
    /// <summary>Longest string or byte sequence taken per value; no standard object has more (PortList: 512 bytes).</summary>
    internal const int MaxValueLength = 4096;
    internal const int MaxRawLength = 512;
    /// <summary>A lost UDP packet shall not count as "no SNMP": a second attempt per request.</summary>
    private const int Attempts = 2;
    /// <summary>Reuse the engine time for v3 for this long; agents allow 150 s of deviation.</summary>
    private static readonly TimeSpan DiscoveryMaxAge = TimeSpan.FromSeconds(60);

    /// <summary>
    /// Individual objects from vendor trees for the device profiles (Collectors/Snmp/Profiles): only exactly the scalars (with
    /// .0) and table columns a profile reads, no whole subtrees. A test checks in both directions that this list and the
    /// profiles match. Comes before <see cref="AllowedRoots"/> (initialization order).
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
    /// Cisco AireOS controller (wireless chapter, Collectors/Wlan/AireOsReader): only individual scalars and table columns. The
    /// key columns of the same tables (PSK, WEP, RADIUS secret, passwords) are additionally listed in <see
    /// cref="DeniedRoots"/>. A test compares this list with the columns of the reader. Comes before <see cref="AllowedRoots"/>.
    /// </summary>
    internal static IReadOnlyList<string> WlanRoots { get; } =
    [
        "1.3.6.1.4.1.14179.1.1.1.3.0", // agentInventoryMachineModel
        "1.3.6.1.4.1.14179.1.1.1.4.0", // agentInventorySerialNumber
        "1.3.6.1.4.1.14179.1.1.1.14.0", // agentInventoryProductVersion
        "1.3.6.1.4.1.14179.1.2.13.1.2", // agentInterfaceVlanId (index: name)
        "1.3.6.1.4.1.14179.2.1.1.1.2", // bsnDot11EssSsid
        "1.3.6.1.4.1.14179.2.1.1.1.6", // bsnDot11EssAdminStatus
        "1.3.6.1.4.1.14179.2.1.1.1.8", // bsnDot11EssStaticWEPSecurity (on/off, not the key)
        "1.3.6.1.4.1.14179.2.1.1.1.13", // bsnDot11Ess8021xSecurity
        "1.3.6.1.4.1.14179.2.1.1.1.14", // bsnDot11Ess8021xEncryptionType
        "1.3.6.1.4.1.14179.2.1.1.1.16", // bsnDot11EssWPASecurity
        "1.3.6.1.4.1.14179.2.1.1.1.29", // bsnDot11EssWebSecurity
        "1.3.6.1.4.1.14179.2.1.1.1.42", // bsnDot11EssInterfaceName
        "1.3.6.1.4.1.14179.2.1.1.1.45", // bsnDot11EssWPAAuthKeyMgmtMode (PSK on/off)
        "1.3.6.1.4.1.14179.2.1.1.1.51", // bsnDot11EssBroadcastSsid
        "1.3.6.1.4.1.14179.2.1.1.1.53", // bsnDot11EssRSNSecurity
        "1.3.6.1.4.1.14179.2.1.1.1.56", // bsnDot11EssRSNAuthKeyMgmtMode (PSK on/off)
        "1.3.6.1.4.1.14179.2.2.1.1.3", // bsnAPName
        "1.3.6.1.4.1.14179.2.2.1.1.5", // bsnAPMonitorOnlyMode
        "1.3.6.1.4.1.14179.2.2.1.1.6", // bsnAPOperationStatus
        "1.3.6.1.4.1.14179.2.2.1.1.8", // bsnAPSoftwareVersion
        "1.3.6.1.4.1.14179.2.2.1.1.16", // bsnAPModel
        "1.3.6.1.4.1.14179.2.2.1.1.17", // bsnAPSerialNumber
        "1.3.6.1.4.1.14179.2.2.1.1.19", // bsnApIpAddress
        "1.3.6.1.4.1.14179.2.2.1.1.30", // bsnAPGroupVlanName (AP group)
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
        "1.3.6.1.4.1.14179.2.5.11.1.3", // bsnLocalManagementUserAccessMode (index: name)
        "1.3.6.1.4.1.9.9.512.1.1.1.1.3", // cLWlanProfileName
        "1.3.6.1.4.1.9.9.513.1.2.1.1.23", // cLAp11ChannelBandwidth
        "1.3.6.1.4.1.9.9.521.1.1.1.1.1", // cLWSecDot11EssCckmWpaSupport
        "1.3.6.1.4.1.9.9.521.1.1.1.1.2", // cLWSecDot11EssWpa1Security
        "1.3.6.1.4.1.9.9.521.1.1.1.1.4", // cLWSecDot11EssWpa2Security
        "1.3.6.1.4.1.9.9.521.1.1.1.1.6", // cLWSecDot11EssCckmKeyMgmtMode
        "1.3.6.1.4.1.9.9.521.1.1.1.1.17", // cLWSecDot11EssWpa3Security
    ];

    /// <summary>
    /// Allowed OID trees (standard MIBs for network devices and UPS). Deliberately not: 1.3.6.1.6.3 (SNMP framework:
    /// communities, USM users, VACM), HOST-RESOURCES (process lists), vendor-specific trees except CDP and the UPS measurements
    /// of APC and Eaton.
    /// </summary>
    public static IReadOnlyList<string> AllowedRoots { get; } =
    [
        "1.3.6.1.2.1.1", // SNMPv2-MIB system
        "1.3.6.1.2.1.2", // IF-MIB interfaces
        "1.3.6.1.2.1.4", // IP-MIB, IP-FORWARD-MIB (addresses, ARP, routes)
        "1.3.6.1.2.1.17", // BRIDGE-MIB, Q-BRIDGE-MIB (VLANs, MAC table)
        "1.3.6.1.2.1.31", // IF-MIB ifXTable
        // Only entityPhysical: on Cisco, entLogicalTable (47.1.2) holds communities per VLAN context.
        "1.3.6.1.2.1.47.1.1", // ENTITY-MIB entityPhysical
        "1.3.6.1.2.1.105", // POWER-ETHERNET-MIB
        "1.0.8802.1.1.2", // LLDP-MIB
        "1.2.840.10006.300.43", // IEEE8023-LAG-MIB
        "1.3.6.1.4.1.9.9.23", // CISCO-CDP-MIB (neighbors; many vendors speak CDP)
        // HOST-RESOURCES only the storage table (storage systems), column by column; processes and software stay denied.
        "1.3.6.1.2.1.25.2.3.1.2", // hrStorageType
        "1.3.6.1.2.1.25.2.3.1.3", // hrStorageDescr
        "1.3.6.1.2.1.25.2.3.1.4", // hrStorageAllocationUnits
        "1.3.6.1.2.1.25.2.3.1.5", // hrStorageSize
        "1.3.6.1.2.1.25.2.3.1.6", // hrStorageUsed

        // UPS. Only measurements and identification values; control, configuration and test start stay out (reading them could
        // not trigger anything, but e.g. on APC they hold the front panel password and trap communities).
        "1.3.6.1.2.1.33.1.1", // UPS-MIB upsIdent
        "1.3.6.1.2.1.33.1.2", // UPS-MIB upsBattery
        "1.3.6.1.2.1.33.1.3", // UPS-MIB upsInput
        "1.3.6.1.2.1.33.1.4", // UPS-MIB upsOutput
        "1.3.6.1.2.1.33.1.6", // UPS-MIB upsAlarm
        "1.3.6.1.2.1.33.1.7.3", // upsTestResultsSummary
        "1.3.6.1.2.1.33.1.7.4", // upsTestResultsDetail
        "1.3.6.1.2.1.33.1.9.5", // upsConfigOutputVA (rated power)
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
        "1.3.6.1.4.1.534.1.6.1", // xupsEnvAmbientTemp (the rest of xupsEnvironment are contact descriptions)
        "1.3.6.1.4.1.534.1.7.1", // xupsAlarms (count; the alarm table is not read)
        "1.3.6.1.4.1.534.1.8.2", // xupsTestBatteryStatus
        "1.3.6.1.4.1.534.1.10.3", // xupsConfigOutputWatts (rated power)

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

    /// <param name="recorder">Capture: records every value this connection returns (see <see cref="Record"/>).
    /// Can only be set here; the class deliberately has no method with "Set" in its name (architecture test).</param>
    public static async Task<SafeSnmp> CreateAsync(TransportSettings ctx, string host, CredentialProfile credential, CancellationToken ct, int port = 161,
        Action<SnmpValue>? recorder = null)
    {
        if (credential.Kind is not (CredentialKind.SnmpCommunity or CredentialKind.SnmpV3))
            throw new ArgumentException(Tr($"Profile {credential.Name} is not an SNMP profile"));
        AuthErrors.EnsureUsable(credential);
        var ip = await ScopedResolver.ResolveAllowedAsync(host, ctx.Scope, ct).ConfigureAwait(false);
        // Evidence in the audit: the actual address, not just the name.
        ctx.Audit.Record(host, "SNMP", Tr($"Target {ip}:{port}"), "ok");
        return new SafeSnmp(ctx, host, new IPEndPoint(ip, port), credential, recorder);
    }

    /// <summary>
    /// Denied trees, independent of the allow list: objects that already trigger something when read (scripts, commands) or
    /// contain secrets. They take precedence over every allowance; the device profiles additionally name them per vendor (a
    /// test checks that every block named there is listed here). A walk that ends before one of these trees can still touch it
    /// as an overshoot; therefore profiles read vendor tables by GET where possible (see Collectors).
    /// </summary>
    public static IReadOnlyList<string> DeniedRoots { get; } =
    [
        "1.3.6.1.4.1.8072.1.3", // NET-SNMP-EXTEND-MIB nsExtend: executes commands when read
        "1.3.6.1.4.1.2021.2", // UCD-SNMP-MIB prTable (process check with command)
        "1.3.6.1.4.1.2021.8", // UCD-SNMP-MIB extTable: executes commands when read
        "1.3.6.1.2.1.25.1.4", // HOST-RESOURCES hrSystemInitialLoadParameters (kernel command line)
        "1.3.6.1.2.1.25.4", // HOST-RESOURCES hrSWRun (processes with parameters)
        "1.3.6.1.2.1.25.5", // hrSWRunPerf
        "1.3.6.1.2.1.25.6", // hrSWInstalled
        "1.3.6.1.6.3", // SNMP framework: communities, USM users, VACM

        // From the device profiles (researched per vendor; effect on reading, secrets, control):
        "1.3.6.1.4.1.9.9.10", // cisco ciscoFlashMIB: control
        "1.3.6.1.4.1.9.9.41", // cisco ciscoSyslogMIB: Log
        "1.3.6.1.4.1.9.9.43", // cisco ciscoConfigManMIB: configuration
        "1.3.6.1.4.1.9.9.96", // cisco ciscoConfigCopyMIB: password
        "1.3.6.1.4.1.9.9.171", // cisco ciscoIpSecFlowMonitorMIB: VPN
        "1.3.6.1.4.1.9.10.56", // cisco ciscoAAAServerMIB: password
        "1.3.6.1.4.1.11.2.14.4", // hpe-procurve icfSecurity: password
        "1.3.6.1.4.1.11.2.14.11.5.1.7", // hpe-procurve hpConfig: control
        "1.3.6.1.4.1.11.2.14.11.5.1.19", // hpe-procurve hpicfUsrAuthMIB: password
        "1.3.6.1.4.1.11.2.14.11.5.1.38", // hpe-procurve hpicfSnmpMIB: Community
        "1.3.6.1.4.1.674.10895.5000.2.6132.1.1.1.2", // dell-powerconnect agentConfigGroup (Dell FASTPATH, not confirmed): password
        "1.3.6.1.4.1.890.1.6.22.2", // zyxel zldIpSecVPN: VPN
        "1.3.6.1.4.1.890.1.15.3.2.1", // zyxel sysMgmtReboot: control
        "1.3.6.1.4.1.890.1.15.3.2.2", // zyxel sysMgmtConfigSave: control
        "1.3.6.1.4.1.890.1.15.3.2.3", // zyxel sysMgmtRestoreDefaultConfig: control
        "1.3.6.1.4.1.890.1.15.3.2.16", // zyxel sysMgmtUsers: users
        "1.3.6.1.4.1.890.1.15.3.26.4", // zyxel zyxelHwMonitorSetup: control
        // Cisco AireOS (AIRESPACE and CISCO-LWAPP MIBs, according to the MIB files): keys, passwords, clients, rogues,
        // sessions.
        "1.3.6.1.4.1.9.9.512.1.10.2", // cLAPGroupNtpAuthKeyConfigTable: keys
        "1.3.6.1.4.1.9.9.513.1.1.1.1.37", // cLApNsiKey: key
        "1.3.6.1.4.1.9.9.513.1.1.1.1.87", // cLApCtsSxpDefaultPassword: password
        "1.3.6.1.4.1.9.9.513.1.4", // CISCO-LWAPP-AP-MIB credentials of the APs: password
        "1.3.6.1.4.1.9.9.513.1.7", // 802.1X supplicant of the APs: password
        "1.3.6.1.4.1.9.9.513.1.8", // cLApSeClientTable: clients with user and address
        "1.3.6.1.4.1.9.9.513.1.11", // ciscoLwappPacketDumpInfo: FTP user and password
        "1.3.6.1.4.1.9.9.513.1.16.1.1.3", // cLApProfileCredentialGlobalUserName: users
        "1.3.6.1.4.1.9.9.513.1.16.1.1.4", // cLApProfileCredentialGlobalPassword: password
        "1.3.6.1.4.1.9.9.513.1.16.1.1.5", // cLApProfileCredentialGlobalSecret: password
        "1.3.6.1.4.1.9.9.513.1.16.1.1.39", // cLApProfile802dot1xSupplicantUsername: users
        "1.3.6.1.4.1.9.9.513.1.16.1.1.40", // cLApProfile802dot1xSupplicantPassword: password
        "1.3.6.1.4.1.9.9.513.1.17", // Packet capture profiles of the APs: FTP user and password
        "1.3.6.1.4.1.9.9.521.1.1.1.1.8", // cLWSecDot11EssPsk: PSK
        "1.3.6.1.4.1.9.9.521.1.1.2.1.5", // cLWSecDot11EssCkipKey: key
        "1.3.6.1.4.1.9.9.521.1.1.5", // cLWSecMPskKeysTable: keys
        "1.3.6.1.4.1.9.9.618.1.1", // CISCO-LWAPP-SYS-MIB transfers: keys, passwords
        "1.3.6.1.4.1.14179.1.1.2.4", // agentTrapLogTable: event texts (users, addresses)
        "1.3.6.1.4.1.14179.1.2.1.1", // agentLoginSessionTable: sessions with user and address
        "1.3.6.1.4.1.14179.1.2.3.18", // agentNetworkSecureWebPassword: password
        "1.3.6.1.4.1.14179.1.2.5.5", // agentSnmpCommunityConfigTable: communities
        "1.3.6.1.4.1.14179.1.2.5.6", // agentSnmpTrapReceiverConfigTable: trap receivers with community
        "1.3.6.1.4.1.14179.1.2.6.2", // agentSnmpV3UserConfigTable: passwords
        "1.3.6.1.4.1.14179.1.2.9", // agentTransfer: destinations, key of the configuration file, control
        "1.3.6.1.4.1.14179.2.1.1.1.10", // bsnDot11EssStaticWEPDefaultKey: WEP key
        "1.3.6.1.4.1.14179.2.1.1.1.22", // bsnDot11EssVpnSharedKey: key
        "1.3.6.1.4.1.14179.2.1.1.1.46", // bsnDot11EssWPAAuthPresharedKey: PSK
        "1.3.6.1.4.1.14179.2.1.1.1.50", // bsnDot11EssWPAAuthPresharedKeyHex: PSK
        "1.3.6.1.4.1.14179.2.1.1.1.57", // bsnDot11EssRSNAuthPresharedKey: PSK
        "1.3.6.1.4.1.14179.2.1.1.1.58", // bsnDot11EssRSNAuthPresharedKeyHex: PSK
        "1.3.6.1.4.1.14179.2.1.4", // bsnMobileStationTable: clients
        "1.3.6.1.4.1.14179.2.1.5", // bsnMobileStationPerRadioPerVapTable: clients
        "1.3.6.1.4.1.14179.2.1.6", // bsnMobileStationStatsTable: clients
        "1.3.6.1.4.1.14179.2.1.7", // bsnRogueAPTable: foreign devices
        "1.3.6.1.4.1.14179.2.1.8", // bsnRogueAPAirespaceAPTable: foreign devices
        "1.3.6.1.4.1.14179.2.1.10", // bsnMobileStationByIpTable: clients
        "1.3.6.1.4.1.14179.2.1.11", // bsnMobileStationRssiDataTable: clients
        "1.3.6.1.4.1.14179.2.1.12", // bsnWatchListClientTable: clients
        "1.3.6.1.4.1.14179.2.1.13", // bsnMobileStationByUsernameTable: clients
        "1.3.6.1.4.1.14179.2.1.14", // bsnRogueClientTable: foreign clients
        "1.3.6.1.4.1.14179.2.1.15", // bsnRogueClientAirespaceAPTable: foreign clients
        "1.3.6.1.4.1.14179.2.1.16", // bsnRogueClientPerRogueAPTable: foreign clients
        "1.3.6.1.4.1.14179.2.1.21", // bsnMobileStationExtStatsTable: clients
        "1.3.6.1.4.1.14179.2.3.1.47.2", // bsnBridgingSharedSecretKey: key
        "1.3.6.1.4.1.14179.2.5.1.1.4", // bsnRadiusAuthServerKey: RADIUS secret
        "1.3.6.1.4.1.14179.2.5.1.1.18", // bsnRadiusAuthServerKeyWrapKEKkey: key
        "1.3.6.1.4.1.14179.2.5.1.1.19", // bsnRadiusAuthServerKeyWrapMACKkey: key
        "1.3.6.1.4.1.14179.2.5.2.1.4", // bsnRadiusAccServerKey: RADIUS secret
        "1.3.6.1.4.1.14179.2.5.5", // bsnUsersTable: passwords
        "1.3.6.1.4.1.14179.2.5.6", // bsnBlackListClientTable: clients
        "1.3.6.1.4.1.14179.2.5.9", // bsnMacFilterTable: clients with description
        "1.3.6.1.4.1.14179.2.5.10", // bsnLocalNetUserTable: passwords
        "1.3.6.1.4.1.14179.2.5.11.1.2", // bsnLocalManagementUserPassword: password
        "1.3.6.1.4.1.14179.2.5.19", // bsnExternalPolicyServerTable: keys
        "1.3.6.1.4.1.14179.2.5.22", // bsnAPAuthorizationTable: keys
        "1.3.6.1.4.1.14179.2.9", // bsnIpsec: certificates, password
        "1.3.6.1.4.1.1916.1.1.1.6", // extreme extremeConfigToUseOnReboot: control
        "1.3.6.1.4.1.1916.1.1.1.42", // extreme extremeRebootTable: control
        "1.3.6.1.4.1.1916.1.1.1.43", // extreme extremeDownloadImageTable: control
        "1.3.6.1.4.1.1916.1.1.1.44", // extreme extremeInstallImageTable: control
        "1.3.6.1.4.1.1916.1.1.1.53", // extreme extremeAutoSave: configuration
        "1.3.6.1.4.1.1916.1.10", // extreme extremeFileTransfer: control
        "1.3.6.1.4.1.1916.1.23", // extreme extremeSnmpv3: key
        "1.3.6.1.4.1.1916.1.33.2.1.11", // extreme extremeStackMemberCurConfig: configuration
        "1.3.6.1.4.1.2011.5.2", // huawei hwAaa: password
        "1.3.6.1.4.1.2011.5.25.31.1.1.3.1.19", // huawei hwEntityOpticalUserEeprom: control
        "1.3.6.1.4.1.2011.5.25.31.1.1.5", // huawei hwMonitorOutputTable: keys
        "1.3.6.1.4.1.2011.5.25.31.1.1.7", // huawei hwVirtualCableTestTable: control
        "1.3.6.1.4.1.2011.5.25.31.1.1.29", // huawei hwUploadDiagnosticsTable: control
        "1.3.6.1.4.1.2011.5.25.31.1.1.30", // huawei hwDownloadDiagnosticsTable: control
        "1.3.6.1.4.1.2011.5.25.164", // huawei hwSnmpExtMIB: Community
        "1.3.6.1.4.1.2011.5.25.183.1.30", // huawei hwStackUpgradeTable: password
        "1.3.6.1.4.1.2011.6.3", // huawei hwDev: Community
        "1.3.6.1.4.1.2011.6.9", // huawei hwFlash: control
        "1.3.6.1.4.1.2011.6.10", // huawei hwConfig: configuration
        "1.3.6.1.4.1.2011.6.35", // huawei hwSyslog (HUAWEI-SYSLOG-MIB): Log
        "1.3.6.1.4.1.2356.11.1.46", // lancom lcsStatusIeee8021x: clients
        "1.3.6.1.4.1.2356.11.1.56", // lancom lcsStatusAccounting: users
        "1.3.6.1.4.1.2356.11.1.301", // lancom lcsStatusLastAdminLoginsTable: users
        "1.3.6.1.4.1.2356.11.2", // lancom lcsSetup: password
        "1.3.6.1.4.1.2356.11.4", // lancom lcsOther: control
        "1.3.6.1.4.1.2356.14.1.3", // lancom-sx lcsSystemAccount: password
        "1.3.6.1.4.1.2356.14.1.5", // lancom-sx lcsSyslog: Log
        "1.3.6.1.4.1.2356.14.1.6", // lancom-sx lcsSnmp: Community
        "1.3.6.1.4.1.2356.14.2", // lancom-sx lcsConfiguration: password
        "1.3.6.1.4.1.2356.14.3", // lancom-sx lcsSecurity: users
        "1.3.6.1.4.1.2356.14.4", // lancom-sx lcsMaintenance: control
        "1.3.6.1.4.1.2356.100.2", // lancom-sx lcsConfiguration: configuration
        "1.3.6.1.4.1.2604.5.1.1.4", // sophos-xg sfosDeviceAppKey: key
        "1.3.6.1.4.1.2604.5.1.2.6", // sophos-xg sfosLiveUsersCount: users
        "1.3.6.1.4.1.2604.5.1.4.2", // sophos-xg sfosDeviceCurrentAppKey: key
        "1.3.6.1.4.1.2604.5.1.4.3", // sophos-xg sfosDevicePeerAppKey: key
        "1.3.6.1.4.1.2604.5.1.4.8", // sophos-xg sfosDeviceHAPort: configuration
        "1.3.6.1.4.1.2604.5.1.4.9", // sophos-xg sfosDeviceHACurrentIP: configuration
        "1.3.6.1.4.1.2604.5.1.4.10", // sophos-xg sfosDeviceHAPeerIP: configuration
        "1.3.6.1.4.1.2604.5.1.4.11", // sophos-xg sfosDeviceHAMonitoringPort: configuration
        "1.3.6.1.4.1.2604.5.1.6", // sophos-xg sfosXGTunnelInfo: VPN
        "1.3.6.1.4.1.2604.5.1.7", // sophos-xg sfosXGWiFiInfo: clients
        "1.3.6.1.4.1.2604.5.1.8", // sophos-xg sfosXGTrap: Log
        "1.3.6.1.4.1.2636.3.18", // juniper jnxCfgMgmt: configuration
        "1.3.6.1.4.1.2636.3.35", // juniper jnxSyslog: Log
        "1.3.6.1.4.1.2636.3.51.1", // juniper jnxUserAAAMib: users
        "1.3.6.1.4.1.2636.3.63.1", // juniper jnxLicenseMIB: key
        "1.3.6.1.4.1.4413.1.1.1.1.2", // ubiquiti-edgeswitch agentTrapLogGroup: Log
        "1.3.6.1.4.1.4413.1.1.1.2", // ubiquiti-edgeswitch agentConfigGroup: password
        "1.3.6.1.4.1.4413.1.1.1.3", // ubiquiti-edgeswitch agentSystemGroup: control
        "1.3.6.1.4.1.4413.1.1.43.4", // ubiquiti-edgeswitch boxsLocatorLedConfigGroup: control
        "1.3.6.1.4.1.4526.10.1.1.2", // netgear agentTrapLogGroup: Log
        "1.3.6.1.4.1.4526.10.1.2", // netgear agentConfigGroup: password
        "1.3.6.1.4.1.4526.10.1.3", // netgear agentSystemGroup: control
        "1.3.6.1.4.1.6027.3.5", // dell-os9 f10CopyConfigMib: configuration
        "1.3.6.1.4.1.6027.3.30", // dell-os9 dellNetSyslogMib: Log
        "1.3.6.1.4.1.6574.4", // synology SYNOLOGY-UPS-MIB (subtree): UPS on the NAS; the UPS itself is in its own chapter
        "1.3.6.1.4.1.6574.6", // synology SYNOLOGY-SERVICES-MIB (subtree): services with signed-in users
        "1.3.6.1.4.1.6574.201", // synology subtree 201 (research): not needed, content not documented
        "1.3.6.1.4.1.12356.100.1.2.100", // fortinet fnAdmin: users
        "1.3.6.1.4.1.12356.101.3.2.2", // fortinet fgVdTpTable: configuration
        "1.3.6.1.4.1.12356.101.5", // fortinet fgFirewall: configuration
        "1.3.6.1.4.1.12356.101.6", // fortinet fgMgmt: users
        "1.3.6.1.4.1.12356.101.12", // fortinet fgVpn: VPN
        "1.3.6.1.4.1.12356.101.18", // fortinet fgDevice: clients
        "1.3.6.1.4.1.12356.101.21", // fortinet fgLog: Log
        "1.3.6.1.4.1.12356.101.22", // fortinet fgConfig: configuration
        "1.3.6.1.4.1.12356.101.23", // fortinet fgDhcp: clients
        "1.3.6.1.4.1.14823.2.2.1.1.1.8", // aruba-controller wlsxSwitchLicenseTable: keys
        "1.3.6.1.4.1.14823.2.2.1.1.2", // aruba-controller wlsxUserInfoGroup: users
        "1.3.6.1.4.1.14823.2.2.1.1.5.4.1.1", // aruba-controller iapBranchKey: key
        "1.3.6.1.4.1.14823.2.2.1.2.1.20", // aruba-controller wlsxSysExtSwitchLicenseTable: keys
        "1.3.6.1.4.1.14823.2.2.1.4", // aruba-controller wlsxUserMIB: users
        "1.3.6.1.4.1.14823.2.2.1.8", // aruba-controller wlsxAuthMIB: users
        "1.3.6.1.4.1.14988.1.1.1", // mikrotik mtxrWireless: clients
        "1.3.6.1.4.1.14988.1.1.5", // mikrotik mtxrHotspot: users
        "1.3.6.1.4.1.14988.1.1.6", // mikrotik mtxrDHCP: clients
        "1.3.6.1.4.1.14988.1.1.7.1", // mikrotik mtxrSystemReboot: control
        "1.3.6.1.4.1.14988.1.1.7.2", // mikrotik mtxrUSBPowerReset: control
        "1.3.6.1.4.1.14988.1.1.7.5", // mikrotik mtxrNote: free text
        "1.3.6.1.4.1.14988.1.1.8", // mikrotik mtxrScripts: script
        "1.3.6.1.4.1.14988.1.1.12", // mikrotik mtxrGps: location
        "1.3.6.1.4.1.14988.1.1.16", // mikrotik mtxrLTEModem: subscriber data
        "1.3.6.1.4.1.14988.1.1.18", // mikrotik mtxrScriptRun: runs a script when read
        "1.3.6.1.4.1.14988.1.1.20", // mikrotik mtxrIPSec: VPN
        "1.3.6.1.4.1.24681.1.1", // qnap systemEventMsg: event texts (user names, addresses)
        "1.3.6.1.4.1.25461.2.1.2.3", // paloalto panSession: sessions
        "1.3.6.1.4.1.25461.2.1.2.4", // paloalto panMgmt: control
        "1.3.6.1.4.1.25461.2.1.2.5", // paloalto panGlobalProtect: VPN
        "1.3.6.1.4.1.25461.2.1.2.6", // paloalto panLogCollector: Log
        "1.3.6.1.4.1.25461.2.1.2.7", // paloalto panDeviceLogging: Log
        "1.3.6.1.4.1.25461.2.1.2.8", // paloalto panSSLBroker: key
        "1.3.6.1.4.1.41112.1.4.5", // ubiquiti-airos ubntWlStatTable: clients/networks
        "1.3.6.1.4.1.41112.1.4.7", // ubiquiti-airos ubntStaTable: clients
        "1.3.6.1.4.1.41112.1.4.9", // ubiquiti-airos ubntGpsInfo: location
        "1.3.6.1.4.1.41112.1.6.1.2", // ubiquiti-unifi unifiVapTable: clients/networks
        "1.3.6.1.4.1.47196.4.1.1.3.16", // aruba-cx arubaWiredAAAMIB: password
        "1.3.6.1.4.1.47196.4.1.1.3.17", // aruba-cx arubaWiredPortAccessMIB: users
        "1.3.6.1.4.1.47196.4.1.1.3.19", // aruba-cx arubaWiredMacNotifyMIB: clients
        "1.3.6.1.4.1.47196.4.1.1.3.20", // aruba-cx arubaWiredConfigMIB: configuration
        "1.3.6.1.4.1.47196.4.1.1.3.21", // aruba-cx arubaWiredPortSecurityMIB: clients
        "1.3.6.1.4.1.47196.4.1.1.3.26", // aruba-cx arubaWiredSwitchImage: control
        "1.3.6.1.4.1.55062.1.14", // qnap QTS-MIB (services subtree): services and shares
    ];

    /// <summary>
    /// Is the OID in an allowed and in no denied tree? (Dot boundary: "1.3.6.1.2.1.10" is not below "1.3.6.1.2.1.1".)
    /// </summary>
    public static bool IsAllowed(string oid) => IsAllowed(oid, AllowedRoots, DeniedRoots);

    /// <summary>The rule itself: block before allowance.</summary>
    internal static bool IsAllowed(string oid, IEnumerable<string> allowed, IEnumerable<string> denied) =>
        !denied.Any(r => IsUnder(oid, r)) && allowed.Any(r => IsUnder(oid, r));

    /// <summary>OID equal to or below <paramref name="root"/>, at dot boundaries.</summary>
    public static bool IsUnder(string oid, string root) => oid == root || oid.StartsWith(root + ".", StringComparison.Ordinal);

    private static void EnsureAllowed(string oid)
    {
        if (!IsAllowed(oid)) throw new ReadOnlyViolationException(Tr($"SNMP OID {oid} is outside the permitted ranges"));
    }

    /// <summary>
    /// A walk must not have a block below it: it fetches everything below the root, and checking the root alone would silently
    /// let a future broad allowance read past a block.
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
            if (status != 0) throw new SnmpErrorException(Tr($"{Host}: device reports error {(ErrorCode)status} on GET"));
            // Only the requested objects, one each: whatever a device sends beyond that may lie outside the allowance.
            var asked = list.ToHashSet(StringComparer.Ordinal);
            var answered = reply.Pdu().Variables.Where(v => asked.Remove(v.Id.ToString())).ToArray();
            var result = answered.Select(Convert).ToArray();
            foreach (var v in answered) Record(v);
            _ctx.Audit.Record(Host, "SNMP", opText, Tr($"{result.Length} values"));
            return result;
        }
        catch (Exception ex) when (IsForeign(ex))
        {
            _ctx.Audit.Record(Host, "SNMP", opText, Tr("Error"), ex.GetType().Name);
            throw Shielded(ex, "GET");
        }
    }

    /// <summary>Error of the library (not our own, not a cancellation).</summary>
    private static bool IsForeign(Exception ex) =>
        ex is not (AuthenticationFailedException or ReadOnlyViolationException or ScopeViolationException or SnmpNoResponseException
            or SnmpErrorException or OperationCanceledException);

    /// <summary>
    /// Fixed text instead of the library's message: that one could contain parts of the message (community, raw bytes) and
    /// would otherwise reach the document through the notes. Without InnerException for the same reason.
    /// </summary>
    private SnmpErrorException Shielded(Exception ex, string op) => new(Tr($"{Host}: SNMP response not readable ({op}, "
                                                                         + $"{ex.GetType().Name})"));

    /// <summary>
    /// Reads a subtree with GETBULK, at most <paramref name="maxValues"/> values (MAC and ARP tables can be very large). Stops
    /// if the agent makes no progress (faulty agents return the same OID again).
    /// <paramref name="singleSteps"/>: only one row per round, so that at the end at most one object beyond the tree is fetched
    /// from the device (for vendor trees whose neighborhood may hold objects with an effect on reading).
    /// </summary>
    public async Task<SnmpWalk> WalkAsync(string rootOid, CancellationToken ct, int maxValues = 10_000, bool singleSteps = false)
    {
        AuthErrors.EnsureUsable(_credential);
        EnsureAllowed(rootOid);
        if (!CanWalk(rootOid, AllowedRoots, DeniedRoots))
            throw new ReadOnlyViolationException(Tr($"SNMP walk from {rootOid} would include a blocked range"));
        var root = new ObjectIdentifier(rootOid);
        var list = new List<SnmpValue>();
        var current = root;
        var truncated = false;
        var shrunk = false;
        // First round with one row: if the table is empty, only one value beyond the tree comes back instead of 20 (GETBULK
        // always returns the following objects, also outside the allowance; they are discarded).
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
                    // Answer too large for the device: again with fewer rows per round, then do not go up again.
                    repetitions = Math.Max(1, repetitions / 4);
                    shrunk = true;
                    continue;
                }
                // Otherwise do not end silently: a half-read table would look complete.
                if (status != 0) throw new SnmpErrorException(Tr($"{Host}: device reports error {(ErrorCode)status} while reading "
                                                                 + $"{rootOid}"));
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
            _ctx.Audit.Record(Host, "SNMP", $"WALK {rootOid}", Tr($"{list.Count} values{(truncated ? Tr(" (truncated)") : "")}"));
            return new SnmpWalk(list, truncated);
        }
        catch (Exception ex) when (ex is not (AuthenticationFailedException or ReadOnlyViolationException or SnmpNoResponseException
                                       or ScopeViolationException or OperationCanceledException))
        {
            _ctx.Audit.Record(Host, "SNMP", $"WALK {rootOid}", Tr("Error"), ex.GetType().Name);
            if (IsForeign(ex)) throw Shielded(ex, "WALK");
            throw;
        }
    }

    private readonly Action<SnmpValue>? _recorder;

    /// <summary>
    /// Passes every value this instance returns to the caller (GET, walk, vendor tree) on to the capture, with the bytes of
    /// octet strings up to <see cref="MaxValueLength"/>; not missing values. So it contains exactly what was read, under the
    /// same allowances and blocks.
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
    /// Denied trees whose objects already execute something when read. A walk always approaches a denied tree up to its first
    /// object (GETNEXT fetches the next existing one, wherever it is); with these trees even that would be too much. A vendor
    /// tree containing one of them is therefore not read at all.
    /// </summary>
    public static IReadOnlyList<string> ReadEffectRoots { get; } =
    [
        "1.3.6.1.4.1.8072.1.3", // NET-SNMP-EXTEND-MIB nsExtend
        "1.3.6.1.4.1.2021.2", // UCD-SNMP-MIB prTable
        "1.3.6.1.4.1.2021.8", // UCD-SNMP-MIB extTable
        "1.3.6.1.4.1.14988.1.1.18", // mikrotik mtxrScriptRun
    ];

    /// <summary>
    /// Vendors whose tree stores credentials readable in clear text (users, passwords, communities, mail and trap targets of
    /// the network card) and for which no complete block list has been researched: their vendor tree is not read. The values
    /// that are read (model, serial number, state) still go into the capture.
    /// </summary>
    public static IReadOnlyList<string> SecretVendorRoots { get; } =
    [
        "1.3.6.1.4.1.318", // APC PowerNet
        "1.3.6.1.4.1.534", // Eaton XUPS
        "1.3.6.1.4.1.705", // MGE (today Eaton)
        "1.3.6.1.4.1.14179", // Airespace (Cisco AireOS): PSKs, RADIUS secrets, passwords; only the denied ones are researched
    ];

    /// <summary>Maximum number of values per vendor tree; Cisco or Huawei trees can be very large.</summary>
    public const int VendorWalkMaxValues = 20_000;

    private static readonly System.Text.RegularExpressions.Regex VendorRootPattern = new(@"^1\.3\.6\.1\.4\.1\.[1-9][0-9]{0,8}$");

    /// <summary>Why the vendor tree under <paramref name="root"/> is not read, or null.</summary>
    public static string? VendorWalkRefusal(string root)
    {
        if (!VendorRootPattern.IsMatch(root)) return Tr("no vendor identifier (expected 1.3.6.1.4.1.<number>)");
        if (ReadEffectRoots.Any(r => IsUnder(r, root))) return Tr("the tree contains objects that execute commands or scripts when "
                                                                  + "read");
        if (DeniedRoots.Any(d => IsUnder(root, d))) return Tr("the tree is blocked");
        if (SecretVendorRoots.Any(r => IsUnder(root, r))) return Tr("the vendor stores credentials in its tree");
        return null;
    }

    /// <summary>
    /// Reads the tree of a vendor (exactly 1.3.6.1.4.1.&lt;number&gt;, from sysObjectID) for the capture, also outside <see
    /// cref="AllowedRoots"/>. Only if the run explicitly allows it (<see cref="TransportSettings.AllowSnmpVendorWalk"/>). The
    /// blocks still apply: each round fetches only one object; if it is in a denied tree, it is discarded and the walk
    /// continues after that tree. The device has thus read at most one object per denied tree.
    /// </summary>
    public async Task<SnmpVendorWalk> WalkVendorTreeAsync(string root, CancellationToken ct, int maxValues = VendorWalkMaxValues)
    {
        AuthErrors.EnsureUsable(_credential);
        if (!_ctx.AllowSnmpVendorWalk)
            throw new ReadOnlyViolationException(Tr("SNMP vendor tree only with an explicitly selected capture"));
        if (VendorWalkRefusal(root) is { } reason)
            throw new ReadOnlyViolationException(Tr($"SNMP vendor tree {root} is not read: {reason}"));
        var rootId = new ObjectIdentifier(root);
        var denied = DeniedRoots.Where(d => IsUnder(d, root)).ToList();
        var list = new List<SnmpValue>();
        var current = rootId;
        var truncated = false;
        var skipped = 0;
        var opText = Tr($"WALK {root} (vendor tree)");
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
                if (status != 0) throw new SnmpErrorException(Tr($"{Host}: device reports error {(ErrorCode)status} while reading "
                                                                 + $"{root}"));
                if (pdu.Variables.Count == 0) break;
                var v = pdu.Variables[0];
                if (v.Data.TypeCode == SnmpType.EndOfMibView || !IsBelow(v.Id, rootId) || v.Id.CompareTo(current) <= 0) break;
                var id = v.Id.ToString();
                if (denied.Where(d => IsUnder(id, d)).MinBy(d => d.Length) is { } hit)
                {
                    // Discard (neither return nor capture) and continue after the denied tree: GETNEXT from the following
                    // sibling node returns the first object after the whole subtree.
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
            _ctx.Audit.Record(Host, "SNMP", opText, Tr($"{list.Count} values{(truncated ? Tr(" (truncated)") : "")}, {skipped} "
                                                       + $"blocked trees skipped"));
            return new SnmpVendorWalk(list, truncated, skipped);
        }
        catch (OperationCanceledException)
        {
            // Time budget or cancellation of the run: the audit records how far reading got.
            _ctx.Audit.Record(Host, "SNMP", opText, Tr($"canceled after {list.Count} values, {skipped} blocked trees skipped"));
            throw;
        }
        catch (Exception ex) when (ex is not (AuthenticationFailedException or ReadOnlyViolationException or SnmpNoResponseException
                                       or ScopeViolationException or OperationCanceledException))
        {
            _ctx.Audit.Record(Host, "SNMP", opText, Tr("Error"), ex.GetType().Name);
            if (IsForeign(ex)) throw Shielded(ex, "WALK");
            throw;
        }
    }

    /// <summary>Next sibling node (last position + 1): lies after the whole subtree of <paramref name="oid"/>.</summary>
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
    /// A request with time limit and a second attempt. With v3 first the engine discovery (without secret): if nobody answers
    /// there, no logon goes out either.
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
                    // RFC 3414, 3.2 step 7: device restarted (or clock expired). No rejection: otherwise the correct profile
                    // would count as wrong here after every restart. The report carries the current engine time (some engines
                    // state it only there, not already at discovery); only if that is not enough, discover again.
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
                // ICMP "port or host unreachable": clearly no SNMP, without a second attempt.
                _ctx.Audit.Record(Host, "SNMP", opText, Tr("no response"), ex.SocketErrorCode.ToString());
                throw new SnmpNoResponseException(Tr($"{Host}: {SnmpTexts.NoAnswer} ({opText.Split(' ')[0]}, port unreachable)"));
            }
            catch (OperationCanceledException) when (cts.IsCancellationRequested && !ct.IsCancellationRequested)
            {
                if (attempt < Attempts) continue;
                _ctx.Audit.Record(Host, "SNMP", opText, Tr("no response"));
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
#pragma warning disable CS0618 // MD5/SHA-1 are outdated, but the only option on many existing devices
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
#pragma warning disable CS0618 // DES is outdated, but still in use on old devices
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
    /// USM reports that mean "this profile does not fit here" (RFC 3414): unsupportedSecLevels, unknownUserNames, wrongDigests,
    /// decryptionErrors. Other reports (e.g. unknownEngineIDs) are no rejection of the profile.
    /// </summary>
    private static readonly HashSet<string> RejectionReports =
        ["1.3.6.1.6.3.15.1.1.1.0", "1.3.6.1.6.3.15.1.1.3.0", "1.3.6.1.6.3.15.1.1.5.0", "1.3.6.1.6.3.15.1.1.6.0"];

    private void ThrowOnV3Error(ISnmpMessage reply)
    {
        if (reply.Pdu().TypeCode != SnmpType.ReportPdu) return;
        _v3 = null;
        if (!reply.Pdu().Variables.Any(v => RejectionReports.Contains(v.Id.ToString())))
        {
            _ctx.Audit.Record(Host, "SNMP", Tr("v3 logon"), "Report");
            throw new SnmpErrorException(Tr($"{Host}: SNMPv3 device reports an error (report "
                                            + $"{string.Join(",", reply.Pdu().Variables.Select(v => v.Id))})"));
        }
        // v3 accounts belong to the device: the rejection applies only here (as with BMCs), the profile stays usable for the
        // other devices. Reports are not authenticated; a forged one therefore also affects only this device.
        _ctx.Audit.Record(Host, "SNMP", Tr("v3 logon"), Tr("rejected"));
        throw AuthErrors.RejectedHere(Host, "SNMPv3");
    }

    private OctetString? _community;

    /// <summary>Once per instance: a new plain-text copy per request would leave thousands in memory.</summary>
    private OctetString Community() => _community ??= new(_credential.RevealSecret());

    private OctetString User() => new(_credential.UserName ?? "");

    // TimeTicks as a number (hundredths of a second): the library's ToString() returns a formatted text.
    // Lengths limited: a device sending huge values shall not fill the memory of the whole run.
    private static SnmpValue Convert(Variable v)
    {
        var text = v.Data is TimeTicks t ? t.ToUInt32().ToString(System.Globalization.CultureInfo.InvariantCulture) : v.Data.ToString();
        if (text.Length > MaxValueLength) text = text[..MaxValueLength];
        var raw = v.Data is OctetString s ? s.GetRaw() : null;
        return new(v.Id.ToString(), text, v.Data.TypeCode.ToString(), raw is { Length: > MaxRawLength } ? null : raw);
    }
}
