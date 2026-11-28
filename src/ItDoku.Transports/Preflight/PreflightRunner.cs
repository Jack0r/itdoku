using System.Management.Automation;
using System.Management.Automation.Runspaces;
using System.ServiceProcess;
using ItDoku.Core;
using Microsoft.Win32;

namespace ItDoku.Transports.Preflight;

/// <summary>
/// Prüft beim Start, was auf diesem Rechner möglich ist, damit ein Lauf nicht
/// mittendrin an Sperren (AppLocker, Sprachmodus, Schreibrechte) scheitert.
/// Liest nur; ändert nichts am System.
/// </summary>
public static class PreflightRunner
{
    public static IReadOnlyList<PreflightResult> Run(string outputDirectory)
    {
        var results = new List<PreflightResult>
        {
            new("Betriebssystem", CheckStatus.Info, Environment.OSVersion.VersionString),
            CheckDomain(),
            CheckOutput(outputDirectory),
            CheckAppLocker(),
            CheckLanguageMode(),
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
            return new("Domäne", CheckStatus.Ok, $"Rechner in Domäne {domain.Name}, angemeldet als {user}");
        }
        catch (Exception)
        {
            return new("Domäne", CheckStatus.Warning,
                $"Rechner ist nicht in einer Domäne (angemeldet als {user}). Kerberos-Anmeldung an Windows-Systemen nur mit 'runas /netonly'.");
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
                return new("Ausgabeordner", CheckStatus.Ok, $"{dir} (Wechseldatenträger)");
            return new("Ausgabeordner", CheckStatus.Warning,
                $"{dir} liegt nicht auf einem Wechseldatenträger. Ergebnisse enthalten Kundendaten: nach dem Lauf vom Rechner entfernen.");
        }
        catch (Exception ex)
        {
            return new("Ausgabeordner", CheckStatus.Error, $"{dir} ist nicht beschreibbar: {ex.Message}");
        }
    }

    private static PreflightResult CheckAppLocker()
    {
        // AppLocker-Richtlinien liegen unter SrpV2; vorhandene Unterschlüssel = konfigurierte Regelsammlungen.
        using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Windows\SrpV2");
        var collections = key?.GetSubKeyNames().Where(n => key.OpenSubKey(n)?.ValueCount > 0 || key.OpenSubKey(n)?.SubKeyCount > 0).ToArray() ?? [];
        return collections.Length == 0
            ? new("AppLocker", CheckStatus.Ok, "Keine AppLocker-Regeln konfiguriert")
            : new("AppLocker", CheckStatus.Warning, $"AppLocker-Regeln aktiv ({string.Join(", ", collections)}). Ohne Freigabe der Herausgeber-Signatur können Teile blockiert werden.");
    }

    private static PreflightResult CheckLanguageMode()
    {
        try
        {
            using var rs = RunspaceFactory.CreateRunspace(InitialSessionState.CreateDefault2());
            rs.Open();
            var mode = rs.SessionStateProxy.LanguageMode;
            return mode == PSLanguageMode.FullLanguage
                ? new("PowerShell", CheckStatus.Ok, $"Eingebettetes PowerShell {PSVersionInfo()} im Modus {mode}")
                : new("PowerShell", CheckStatus.Warning, $"Eingebettetes PowerShell läuft im Modus {mode}. Lokale Skripte eingeschränkt; Remote-Abfragen laufen im Modus des Zielservers.");
        }
        catch (Exception ex)
        {
            return new("PowerShell", CheckStatus.Error, $"Eingebettetes PowerShell startet nicht: {ex.Message}");
        }
    }

    private static string PSVersionInfo() =>
        typeof(PSObject).Assembly.GetName().Version?.ToString() ?? "?";

    private static PreflightResult CheckWinRmClient()
    {
        // Der WinRM-Client braucht den lokalen Dienst nicht zwingend; der Status hilft aber bei Fehlersuche.
        try
        {
            using var sc = new ServiceController("WinRM");
            return new("WinRM-Dienst (lokal)", CheckStatus.Info, $"Status: {sc.Status}");
        }
        catch (Exception ex)
        {
            return new("WinRM-Dienst (lokal)", CheckStatus.Info, $"nicht ermittelbar: {ex.Message}");
        }
    }
}
