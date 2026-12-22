using System.Text.RegularExpressions;

namespace ItDoku.Transports.Windows;

/// <summary>
/// Blocked WMI classes. The MSI provider (Win32_Product and related classes) starts a consistency check of all MSI packages
/// when enumerating and repairs them if necessary (event MsiInstaller 1035), i.e. a change to the target system.
/// Abstract CIM_ base classes are blocked entirely because they include subclasses (SELECT * FROM CIM_Product contains
/// Win32_Product). Applies to WQL and remote scripts.
/// </summary>
public static partial class CimClassPolicy
{
    public static string? BlockedClassIn(string text)
    {
        var m = Blocked().Match(text);
        return m.Success ? m.Value : null;
    }

    [GeneratedRegex(
        @"\b(CIM_\w+|Win32_Product\w*|Win32_SoftwareElement\w*|Win32_SoftwareFeature\w*|Win32_Patch\w*|Win32_Property|" +
        @"Win32_ApplicationService|Win32_ActionCheck|Win32_CheckCheck|Win32_ShortcutAction|Win32_ODBC\w*|Win32_Binary|" +
        @"Win32_\w+(Action|Specification\w*)|Win32_LaunchCondition|Win32_Condition|Win32_ReserveCost|Win32_ServiceControl|" +
        // Associations of the MSI provider (msi.mof) that refer to Win32_Product/Win32_SoftwareElement
        @"Win32_InstalledSoftwareElement|Win32_ApplicationCommandLine|Win32_CommandLineAccess|Win32_MSIResource|" +
        @"Win32_SettingCheck|Win32_ManagedSystemElementResource|Win32_ShortcutSAP|" +
        // SCCM network access account: credentials (DPAPI-encrypted), not documentation content
        @"CCM_NetworkAccessAccount)\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Blocked();
}
