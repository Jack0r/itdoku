using ItDoku.Transports.Windows;

namespace ItDoku.Collectors.Windows;

internal static class CimNamespaces
{
    /// <summary>
    /// Does the namespace exist (e.g. root\virtualization\v2)? Step by step via __NAMESPACE, so that a missing role is skipped
    /// without a failed attempt and without an "Invalid namespace" hint.
    /// </summary>
    public static bool Exists(ICimReader cim, string path)
    {
        var parts = path.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        var parent = parts[0];
        foreach (var name in parts.Skip(1))
        {
            if (cim.Query(parent, $"SELECT Name FROM __NAMESPACE WHERE Name = '{name.Replace("'", "\\'")}'").Count == 0) return false;
            parent += @"\" + name;
        }
        return true;
    }
}
