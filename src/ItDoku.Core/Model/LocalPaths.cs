namespace ItDoku.Core.Model;

/// <summary>
/// Paths that ITDoku may touch on its own (without the operator choosing them in a dialog): local ones only. Merely checking a
/// network path would be a connection with the operator's logon without a target range check (SMB, WebDAV all the way to the
/// internet). Deliberately strict and "not local" when in doubt: links (junctions, symbolic links, also chains and relative
/// targets) cannot be judged safely without resolving them, so any path through a link counts as not local.
/// </summary>
public static class LocalPaths
{
    /// <summary>Purely lexical: share, device or NT path. Touches nothing (not even GetFullPath, which resolves short names for
    /// "~").</summary>
    public static bool IsNetworkSyntax(string path)
    {
        var p = path.Trim().Replace('/', '\\');
        return p.StartsWith(@"\\", StringComparison.Ordinal) || p.StartsWith(@"\??\", StringComparison.Ordinal);
    }

    /// <summary>Share, device path, mapped network drive or a drive of unknown type; also when in doubt (unreadable
    /// path).</summary>
    public static bool IsNetworkPath(string path)
    {
        if (IsNetworkSyntax(path)) return true;
        try
        {
            var p = path.Trim().Replace('/', '\\');
            // Allow list instead of block list: a disconnected network drive reports "unknown", a redirected drive "no root".
            return Path.GetPathRoot(Path.GetFullPath(p)) is not { Length: > 0 } root
                   || new DriveInfo(root).DriveType is not (DriveType.Fixed or DriveType.Removable or DriveType.CDRom or DriveType.Ram);
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or NotSupportedException or System.Security.SecurityException or UnauthorizedAccessException)
        {
            return true;
        }
    }

    /// <summary>
    /// Local and without a link on the way. Checked from the root downwards using the attributes of each path component itself
    /// (file or folder; the last component is not resolved), so that no component behind a link is ever touched.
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
                    return true; // The rest does not exist yet: nothing that could redirect.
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

    /// <summary>File or folder that is itself a link (never read: its target can be a share).</summary>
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
