namespace ItDoku.Tests;

/// <summary>Legt eine Junction an (braucht anders als ein symbolischer Link keine Rechte).</summary>
internal static class TestJunction
{
    public static void Create(string link, string target) => Mklink("/J", link, target);

    /// <summary>Hardlink auf eine Datei desselben Laufwerks (braucht ebenfalls keine Rechte).</summary>
    public static void HardLink(string link, string target) => Mklink("/H", link, target);

    /// <summary>
    /// Symbolischer Link auf eine Datei. Ohne Entwicklermodus oder Adminrechte nicht möglich: dann sichtbar übersprungen statt
    /// still grün.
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
