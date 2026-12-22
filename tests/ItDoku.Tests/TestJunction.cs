namespace ItDoku.Tests;

/// <summary>Creates a junction (unlike a symbolic link, needs no permissions).</summary>
internal static class TestJunction
{
    public static void Create(string link, string target) => Mklink("/J", link, target);

    /// <summary>Hard link to a file on the same drive (also needs no permissions).</summary>
    public static void HardLink(string link, string target) => Mklink("/H", link, target);

    /// <summary>
    /// Symbolic link to a file. Not possible without developer mode or admin rights: then visibly skipped instead of
    /// silently green.
    /// </summary>
    public static void SymbolicLinkOrSkip(string link, string target)
    {
        try
        {
            File.CreateSymbolicLink(link, target);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Assert.Skip($"Symbolische Links brauchen den Entwicklermodus oder Adminrechte ({ex.Message}).");
        }
    }

    private static void Mklink(string kind, string link, string target)
    {
        using var mklink = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("cmd.exe")
        {
            ArgumentList = { "/c", "mklink", kind, link, target },
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true,
        })!;
        mklink.StandardOutput.ReadToEnd();
        mklink.WaitForExit();
        Assert.Equal(0, mklink.ExitCode);
    }
}
