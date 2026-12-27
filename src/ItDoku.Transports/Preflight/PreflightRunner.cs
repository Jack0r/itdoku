using System.Management.Automation;
using System.Management.Automation.Runspaces;
using System.ServiceProcess;
using ItDoku.Core;
using ItDoku.Transports.Windows;
using Microsoft.Win32;

namespace ItDoku.Transports.Preflight;

/// <summary>
/// Checks at startup what is possible on this computer, so that a run does not fail midway on blocks (AppLocker, language mode,
/// write permissions).
/// Only reads; changes nothing on the system.
/// </summary>
public static class PreflightRunner
{
    public static IReadOnlyList<PreflightResult> Run(string outputDirectory)
    {
        var results = new List<PreflightResult>
        {
            new(Tr("Operating system"), CheckStatus.Info, Environment.OSVersion.VersionString),
            CheckDomain(),
            CheckOutput(outputDirectory),
            CheckAppLocker(),
            CheckLanguageMode(),
            CheckCim(CimRuntime.Problem),
            CheckWinRmClient(),
        };
        return results;
    }

    private static PreflightResult CheckDomain()
    {
        var user = $@"{Environment.UserDomainName}\{Environment.UserName}";
        try
        {
            var domain = System.DirectoryServices.ActiveDirectory.Domain.GetComputerDomain();
            return new(Tr("Domain"), CheckStatus.Ok, Tr($"Computer in domain {domain.Name}, signed in as {user}"));
        }
        catch (Exception)
        {
            return new(Tr("Domain"), CheckStatus.Warning,
                Tr($"Computer is not in a domain (signed in as {user}). Kerberos logon to Windows systems only with 'runas /netonly'."));
        }
    }

    private static PreflightResult CheckOutput(string dir)
    {
        try
        {
            Directory.CreateDirectory(dir);
            var probe = Path.Combine(dir, $".schreibtest-{Guid.NewGuid():N}");
            File.WriteAllText(probe, "");
            File.Delete(probe);
            var root = Path.GetPathRoot(Path.GetFullPath(dir));
            var drive = root is null ? null : new DriveInfo(root);
            if (drive is { DriveType: DriveType.Removable })
                return new(Tr("Output folder"), CheckStatus.Ok, Tr($"{dir} (removable drive)"));
            return new(Tr("Output folder"), CheckStatus.Warning,
                Tr($"{dir} is not on a removable drive. Results contain customer data: remove them from the computer after the run."));
        }
        catch (Exception ex)
        {
            return new(Tr("Output folder"), CheckStatus.Error, Tr($"{dir} is not writable: {ex.Message}"));
        }
    }

    private static PreflightResult CheckAppLocker()
    {
        // AppLocker policies are under SrpV2; existing subkeys = configured rule collections.
        using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Windows\SrpV2");
        var collections = key?.GetSubKeyNames().Where(n => key.OpenSubKey(n)?.ValueCount > 0 || key.OpenSubKey(n)?.SubKeyCount > 0).ToArray() ?? [];
        return collections.Length == 0
            ? new("AppLocker", CheckStatus.Ok, Tr("No AppLocker rules configured"))
            : new("AppLocker", CheckStatus.Warning, Tr($"AppLocker rules active ({string.Join(", ", collections)}). Unless the "
                                                       + $"publisher signature is allowed, parts may be blocked."));
    }

    private static PreflightResult CheckLanguageMode()
    {
        try
        {
            using var rs = RunspaceFactory.CreateRunspace(InitialSessionState.CreateDefault2());
            rs.Open();
            var mode = rs.SessionStateProxy.LanguageMode;
            return mode == PSLanguageMode.FullLanguage
                ? new("PowerShell", CheckStatus.Ok, Tr($"Embedded PowerShell {PSVersionInfo()} in {mode} mode"))
                : new("PowerShell", CheckStatus.Warning, Tr($"Embedded PowerShell is running in {mode} mode. Local scripts are "
                                                            + $"restricted; remote queries run in the mode of the target server."));
        }
        catch (Exception ex)
        {
            return new("PowerShell", CheckStatus.Error, Tr($"Embedded PowerShell does not start: {ex.Message}"));
        }
    }

    internal static PreflightResult CheckCim(string? problem) => problem is null
        ? new(Tr("CIM files"), CheckStatus.Ok, Tr("Present, Windows systems can be read"))
        : new(Tr("CIM files"), CheckStatus.Warning, Tr($"Windows systems cannot be read. {problem}"));

    private static string PSVersionInfo() =>
        typeof(PSObject).Assembly.GetName().Version?.ToString() ?? "?";

    private static PreflightResult CheckWinRmClient()
    {
        // The WinRM client does not necessarily need the local service; the status helps with troubleshooting though.
        try
        {
            using var sc = new ServiceController("WinRM");
            return new(Tr("WinRM service (local)"), CheckStatus.Info, $"Status: {sc.Status}");
        }
        catch (Exception ex)
        {
            return new(Tr("WinRM service (local)"), CheckStatus.Info, Tr($"cannot be determined: {ex.Message}"));
        }
    }
}
