namespace ItDoku.Core.Model;

/// <summary>
/// Pfade, die ITDoku von sich aus (ohne Wahl des Bedieners im Dialog) anfassen darf: nur lokale. Schon das Prüfen eines
/// Netzwerkpfads wäre eine Verbindung mit Anmeldung des Bedieners ohne Zielbereich-Prüfung (SMB, WebDAV bis ins Internet).
/// Bewusst streng und im Zweifel „nicht lokal“: Verknüpfungen (Junctions, symbolische Links, auch Ketten und relative Ziele)
/// lassen sich ohne Auflösen nicht sicher beurteilen, deshalb gilt jeder Pfad über eine Verknüpfung als nicht lokal.
/// </summary>
public static class LocalPaths
{
    /// <summary>Nur rein lexikalisch: Freigabe, Geräte- oder NT-Pfad. Fasst nichts an (auch kein GetFullPath, das bei „~“ Kurznamen auflöst).</summary>
    public static bool IsNetworkSyntax(string path)
    {
        var p = path.Trim().Replace('/', '\\');
        return p.StartsWith(@"\\", StringComparison.Ordinal) || p.StartsWith(@"\??\", StringComparison.Ordinal);
    }

    /// <summary>Freigabe, Gerätepfad, verbundenes Netzlaufwerk oder ein Laufwerk unbekannter Art; im Zweifel (unlesbarer Pfad) ebenfalls.</summary>
    public static bool IsNetworkPath(string path)
    {
        if (IsNetworkSyntax(path)) return true;
        try
        {
            var p = path.Trim().Replace('/', '\\');
            // Erlaubnisliste statt Sperrliste: Ein getrenntes Netzlaufwerk meldet „unbekannt“, ein umgeleitetes Laufwerk „kein Stamm“.
            return Path.GetPathRoot(Path.GetFullPath(p)) is not { Length: > 0 } root
                   || new DriveInfo(root).DriveType is not (DriveType.Fixed or DriveType.Removable or DriveType.CDRom or DriveType.Ram);
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or NotSupportedException or System.Security.SecurityException or UnauthorizedAccessException)
        {
            return true;
        }
    }

    /// <summary>
    /// Lokal und ohne Verknüpfung auf dem Weg. Geprüft wird von der Wurzel abwärts mit den Attributen des jeweiligen Pfadteils
    /// selbst (Datei oder Ordner; der letzte Teil wird dabei nicht aufgelöst), damit nie ein Teil hinter einer Verknüpfung
    /// angefasst wird.
    /// </summary>
    public static bool IsLocal(string path)
    {
        if (IsNetworkPath(path)) return false;
        try
        {
            var full = Path.GetFullPath(path.Trim());
            var root = Path.GetPathRoot(full)!;
            var current = root;
            foreach (var part in full[root.Length..].Split(Path.DirectorySeparatorChar, StringSplitOptions.RemoveEmptyEntries))
            {
                current = Path.Combine(current, part);
                FileAttributes attributes;
                try
                {
                    attributes = File.GetAttributes(current);
                }
                catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
                {
                    return true; // Der Rest gibt es noch nicht: nichts, was umleiten könnte.
                }
                if ((attributes & FileAttributes.ReparsePoint) != 0) return false;
            }
            return true;
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or NotSupportedException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            return false;
        }
    }

    /// <summary>Datei oder Ordner, der selbst eine Verknüpfung ist (wird nie gelesen: Ihr Ziel kann eine Freigabe sein).</summary>
    public static bool IsLink(string path)
    {
        try
        {
            return (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0;
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return false;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return true;
        }
    }
}
