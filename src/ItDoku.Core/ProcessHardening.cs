namespace ItDoku.Core;

/// <summary>
/// Muss als Erstes in Main laufen, bevor irgendein PowerShell-Typ geladen wird:
/// Das eingebettete PowerShell-SDK liest diese Variablen nur beim Laden.
/// Ziel: keine Telemetrie, kein Update-Check und keine Dateien im Benutzerprofil
/// des Jump-Hosts (Modul-Cache, Temp-Dateien landen im Arbeitsordner der App).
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
        // Ohne diese Variable schreibt PowerShell den Modul-Analyse-Cache nach %LOCALAPPDATA%.
        Set("PSModuleAnalysisCachePath", Path.Combine(psCache, "ModuleAnalysisCache"));
        // Keine Module aus dem Benutzerprofil oder dem System laden: nur, was wir mitbringen.
        Set("PSModulePath", Path.Combine(AppContext.BaseDirectory, "Modules"));
        // Path.GetTempPath() liest TMP/TEMP: eigene Temp-Dateien bleiben im Arbeitsordner.
        Set("TMP", temp);
        Set("TEMP", temp);
    }

    private static void Set(string name, string value) =>
        Environment.SetEnvironmentVariable(name, value, EnvironmentVariableTarget.Process);

    /// <summary>Standard-Arbeitsordner: neben der EXE (portabel, z. B. USB-Stick).</summary>
    public static string DefaultWorkDirectory() =>
        Path.Combine(AppContext.BaseDirectory, "_work");
}
