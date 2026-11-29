namespace ItDoku.Core.Model;

/// <summary>
/// Erkennung virtueller Maschinen an Hersteller und Modell (WMI Win32_ComputerSystem, Linux DMI). Eine Regel für Windows
/// und Linux, damit Dokument und Karte dieselbe Antwort geben.
/// </summary>
public static class VirtualHardware
{
    public static bool IsVirtual(string? vendor, string? model)
    {
        model ??= "";
        vendor ??= "";
        return model.Contains("Virtual", StringComparison.OrdinalIgnoreCase) || model.Contains("VMware", StringComparison.OrdinalIgnoreCase)
            || vendor.Contains("QEMU", StringComparison.OrdinalIgnoreCase) || vendor.Contains("Xen", StringComparison.OrdinalIgnoreCase)
            || model.Contains("KVM", StringComparison.OrdinalIgnoreCase) || model.Contains("Standard PC", StringComparison.OrdinalIgnoreCase);
    }
}
