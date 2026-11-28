using ItDoku.Transports.Windows;

namespace ItDoku.Collectors.Windows;

internal static class CimNamespaces
{
    /// <summary>
    /// Gibt es den Namespace (z. B. root\virtualization\v2)? Schritt für Schritt über __NAMESPACE, damit eine
    /// fehlende Rolle ohne Fehlversuch und ohne Hinweis „Ungültiger Namespace“ übersprungen wird.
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
