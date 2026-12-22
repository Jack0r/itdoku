namespace ItDoku.Core.Model;

/// <summary>
/// Detection of virtual machines by manufacturer and model (WMI Win32_ComputerSystem, Linux DMI). One rule for Windows and
/// Linux, so that document and map give the same answer.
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
