namespace ItDoku.Core.Model;

/// <summary>
/// Pfade, die ITDoku von sich aus (ohne Wahl des Bedieners im Dialog) anfassen darf: nur lokale. Schon das Prüfen eines
/// Netzwerkpfads wäre eine Verbindung mit Anmeldung des Bedieners ohne Zielbereich-Prüfung (SMB, WebDAV bis ins Internet).
/// </summary>
public static class LocalPaths
{
    /// <summary>Freigabe, Gerätepfad oder verbundenes Netzlaufwerk; im Zweifel (unlesbarer Pfad) ebenfalls.</summary>
    public static bool IsNetworkPath(string path)
    {
        var p = path.Trim().Replace('/', '\\');
        if (p.StartsWith(@"\\", StringComparison.Ordinal)) return true;
        try
        {
            return Path.GetPathRoot(Path.GetFullPath(p)) is { Length: > 0 } root && new DriveInfo(root).DriveType == DriveType.Network;
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or NotSupportedException or System.Security.SecurityException or UnauthorizedAccessException)
        {
            return true;
        }
    }

    /// <summary>
    /// Lokal und ohne Verknüpfung auf dem Weg, die ins Netz zeigt. Geprüft wird von der Wurzel abwärts, damit nie ein
    /// Pfadteil hinter einer solchen Verknüpfung angefasst wird; lokale Junctions (z. B. umgeleitete Ordner) bleiben erlaubt.
    /// </summary>
    public static bool IsLocal(string path)
    {
        if (IsNetworkPath(path)) return false;
        try
        {
            var full = Path.GetFullPath(path);
            var root = Path.GetPathRoot(full)!;
            var current = root;
            foreach (var part in full[root.Length..].Split(Path.DirectorySeparatorChar, StringSplitOptions.RemoveEmptyEntries))
            {
                current = Path.Combine(current, part);
                var info = new DirectoryInfo(current);
                // GetFileAttributes folgt dem letzten Pfadteil nicht: Der Link selbst wird gelesen, nicht sein Ziel.
                if (!info.Exists) return true;
                if ((info.Attributes & FileAttributes.ReparsePoint) != 0 && info.LinkTarget is { } target && IsNetworkPath(target)) return false;
            }
            return true;
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or NotSupportedException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            return false;
        }
    }

    /// <summary>Datei, die selbst eine Verknüpfung ist (wird nie gelesen: Ihr Ziel kann eine Freigabe sein).</summary>
    public static bool IsLinkFile(string path)
    {
        try
        {
            return File.Exists(path) && (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return true;
        }
    }
}
