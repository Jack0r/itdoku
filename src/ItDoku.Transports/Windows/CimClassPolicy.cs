using System.Text.RegularExpressions;

namespace ItDoku.Transports.Windows;

/// <summary>
/// Gesperrte WMI-Klassen. Der MSI-Provider (Win32_Product und verwandte Klassen) startet beim
/// Aufzählen eine Konsistenzprüfung aller MSI-Pakete und repariert sie gegebenenfalls
/// (Ereignis MsiInstaller 1035), also eine Änderung am Zielsystem.
/// Abstrakte CIM_-Basisklassen sind ganz gesperrt, weil sie Unterklassen mitliefern
/// (SELECT * FROM CIM_Product enthält Win32_Product). Gilt für WQL und Remote-Skripte.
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
        // Assoziationen des MSI-Providers (msi.mof), die auf Win32_Product/Win32_SoftwareElement verweisen
        @"Win32_InstalledSoftwareElement|Win32_ApplicationCommandLine|Win32_CommandLineAccess|Win32_MSIResource|" +
        @"Win32_SettingCheck|Win32_ManagedSystemElementResource|Win32_ShortcutSAP|" +
        // SCCM-Netzwerkzugriffskonto: Zugangsdaten (DPAPI-verschlüsselt), kein Doku-Inhalt
        @"CCM_NetworkAccessAccount)\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Blocked();
}
