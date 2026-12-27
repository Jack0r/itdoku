using System.Reflection;

namespace ItDoku.Transports.Windows;

/// <summary>
/// The CIM runtime of Microsoft (Microsoft.Management.Infrastructure). Its license does not allow passing it on, so a downloaded
/// package comes without it; "get-microsoft-files.cmd" in the program folder fetches it. Without it everything except Windows
/// systems can be read. Code that names a type from it must not run (not even be compiled at runtime) before a check here.
/// </summary>
public static class CimRuntime
{
    public const string Script = "get-microsoft-files.cmd";

    private const string Library = "Microsoft.Management.Infrastructure";
    private const string Unmanaged = "microsoft.management.infrastructure.native.unmanaged.dll";
    private static readonly Lazy<(bool Ok, string? Error)> Loaded = new(() => Load(Library, Library + ".Native"));

    public static bool IsPresent => Loaded.Value.Ok;

    /// <summary>What to do so that Windows systems can be read; null if they can.</summary>
    public static string? Problem =>
        IsPresent ? null : Describe(IsComplete(AppContext.BaseDirectory), Loaded.Value.Error);

    // All three: a copy that stopped halfway is a case for the script again.
    internal static bool IsComplete(string folder) =>
        new[] { Library + ".dll", Library + ".Native.dll", Unmanaged }.All(f => File.Exists(Path.Combine(folder, f)));

    // Files that are there but blocked (AppLocker, WDAC) must not send the user back to the script.
    internal static string Describe(bool complete, string? error) => complete && error is not null
        ? Tr($"The CIM files from Microsoft are there but cannot be loaded (blocked by AppLocker or WDAC?): {error}")
        : Tr($"The CIM files from Microsoft are missing. Run {Script} from the program folder once on your own computer (needs the internet), then restart ITDoku.");

    /// <exception cref="InvalidOperationException">The files are missing or blocked.</exception>
    public static void EnsurePresent()
    {
        if (Problem is { } problem) throw new InvalidOperationException(problem);
    }

    internal static (bool Ok, string? Error) Load(params string[] assemblies)
    {
        try
        {
            // By loading instead of by path: next to the program in the package, below "runtimes" during development.
            foreach (var name in assemblies)
            {
                var location = Assembly.Load(name).Location;
                var folder = Path.GetDirectoryName(location) + Path.DirectorySeparatorChar;
                // PowerShell also finds the copy that comes with Windows. It loads, but fails under .NET with the first query.
                if (!folder.StartsWith(AppContext.BaseDirectory, StringComparison.OrdinalIgnoreCase)) return (false, location);
                if (folder.Equals(AppContext.BaseDirectory, StringComparison.OrdinalIgnoreCase) && !File.Exists(folder + Unmanaged)) return (false, null);
            }
            return (true, null);
        }
        catch (Exception ex) // any: whatever keeps them from loading, Windows cannot be read and the rest must go on
        {
            return (false, ex.Message);
        }
    }
}
