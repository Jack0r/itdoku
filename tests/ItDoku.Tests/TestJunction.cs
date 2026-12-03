namespace ItDoku.Tests;

/// <summary>Legt eine Junction an (braucht anders als ein symbolischer Link keine Rechte).</summary>
internal static class TestJunction
{
    public static void Create(string link, string target)
    {
        using var mklink = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("cmd.exe")
        {
            ArgumentList = { "/c", "mklink", "/J", link, target },
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true,
        })!;
        mklink.StandardOutput.ReadToEnd();
        mklink.WaitForExit();
        Assert.Equal(0, mklink.ExitCode);
    }
}
