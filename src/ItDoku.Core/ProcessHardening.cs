namespace ItDoku.Core;

/// <summary>
/// Must run first in Main, before any PowerShell type is loaded:
/// the embedded PowerShell SDK reads these variables only when loading.
/// Goal: no telemetry, no update check and no files in the jump host's user profile
/// (module cache and temporary files go into the app's working folder).
/// </summary>
public static class ProcessHardening
{
    public static string WorkDirectory { get; private set; } = "";

    public static void Apply(string workDirectory)
    {
        WorkDirectory = Path.GetFullPath(workDirectory);
        var temp = Path.Combine(WorkDirectory, "tmp");
        var psCache = Path.Combine(WorkDirectory, "ps");
        Directory.CreateDirectory(temp);
        Directory.CreateDirectory(psCache);

        Set("POWERSHELL_TELEMETRY_OPTOUT", "1");
        Set("POWERSHELL_UPDATECHECK", "Off");
        Set("POWERSHELL_CLI_TELEMETRY_OPTOUT", "1");
        Set("DOTNET_CLI_TELEMETRY_OPTOUT", "1");
        // Without this variable PowerShell writes the module analysis cache to %LOCALAPPDATA%.
        Set("PSModuleAnalysisCachePath", Path.Combine(psCache, "ModuleAnalysisCache"));
        // Do not load modules from the user profile or the system: only what we ship.
        Set("PSModulePath", Path.Combine(AppContext.BaseDirectory, "Modules"));
        // Path.GetTempPath() reads TMP/TEMP: own temporary files stay in the working folder.
        Set("TMP", temp);
        Set("TEMP", temp);
    }

    private static void Set(string name, string value) =>
        Environment.SetEnvironmentVariable(name, value, EnvironmentVariableTarget.Process);

    /// <summary>Default working folder: next to the EXE (portable, e.g. USB stick).</summary>
    public static string DefaultWorkDirectory() =>
        Path.Combine(AppContext.BaseDirectory, "_work");
}
