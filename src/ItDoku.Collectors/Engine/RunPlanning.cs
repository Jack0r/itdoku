using System.Text.RegularExpressions;
using ItDoku.Core.Model;
using ItDoku.Core.Scope;
using ItDoku.Transports;

namespace ItDoku.Collectors.Engine;

/// <summary>
/// Regeln für einen Lauf, die Oberfläche und Kommandozeile gleich anwenden müssen
/// (eine Stelle, damit beide nicht auseinanderlaufen).
/// </summary>
public static class RunPlanning
{
    /// <summary>Standard-Ausgabeordner: neben dem Programm (portabel, z. B. auf dem USB-Stick).</summary>
    public static string DefaultOutputDirectory => Path.Combine(AppContext.BaseDirectory, "Ausgabe");

    /// <summary>
    /// Prüft die Projektangaben und ergänzt den Zielbereich für reine localhost-Läufe.
    /// Liefert die Fehlermeldungen (leer = in Ordnung); wirft nicht, damit die Oberfläche sie anzeigen kann.
    /// </summary>
    public static IReadOnlyList<string> Validate(ProjectDefinition project, IReadOnlyCollection<string> manualTargets)
    {
        var errors = new List<string>();
        if (string.IsNullOrWhiteSpace(project.Customer))
            errors.Add("Kundenname fehlt.");
        if (string.IsNullOrWhiteSpace(project.OutputDirectory))
            errors.Add("Ausgabeordner fehlt.");

        foreach (var text in project.Ranges.Concat(project.Exclusions))
        {
            try
            {
                IpRange.Parse(text);
            }
            catch (FormatException ex)
            {
                errors.Add(ex.Message);
            }
        }

        foreach (var file in project.RvToolsFiles)
        {
            if (!string.Equals(Path.GetExtension(file), ".xlsx", StringComparison.OrdinalIgnoreCase))
                errors.Add($"RVTools-Export muss eine .xlsx-Datei sein: {Path.GetFileName(file)}");
            else if (IsNetworkPath(file))
                errors.Add($"RVTools-Export liegt im Netzwerk (Freigabe oder Netzlaufwerk): {Path.GetFileName(file)}. Bitte zuerst lokal oder auf den Stick kopieren.");
            else if (!File.Exists(file))
                errors.Add($"RVTools-Export nicht gefunden: {Path.GetFileName(file)}");
        }

        // Nur Import: kein Zielbereich und kein System nötig, es gibt dann keine Verbindung.
        var importOnly = project.RvToolsFiles.Count > 0 && manualTargets.Count == 0;
        if (project.Ranges.Count == 0 && !importOnly)
        {
            // Ohne Zielbereich ist nur der eigene Rechner erlaubt; alles andere wäre ungeprüft.
            if (manualTargets.Count == 0 || manualTargets.Any(t => !IsAllowedWithoutRange(t)))
                errors.Add("Mindestens einen Zielbereich angeben (z. B. 10.0.0.0/24). Ohne Bereich ist nur der eigene Rechner (localhost) möglich.");
            else
                project.Ranges.Add("127.0.0.1");
        }

        if (project.Parallelism is < 1 or > 64)
            errors.Add("Gleichzeitige Abfragen: 1 bis 64.");
        if (project.ConnectionTimeoutSeconds is < 1 or > 600)
            errors.Add("Zeitlimit je Verbindung: 1 bis 600 Sekunden.");
        if (project.CollectorTimeoutMinutes is < 1 or > 240)
            errors.Add("Zeitlimit je System: 1 bis 240 Minuten.");
        errors.AddRange(project.Ups.Problems());
        errors.AddRange(project.Map.Problems());
        foreach (var entry in project.NetworkDevices)
            if (NetCli.NetPlatforms.EntryProblem(entry.Address, entry.Platform) is { } deviceProblem)
                errors.Add(deviceProblem);
        if (project.NetworkDevices.GroupBy(e => e.Address.Trim(), StringComparer.OrdinalIgnoreCase).FirstOrDefault(g => g.Count() > 1) is { } twice)
            errors.Add($"Netzwerkgerät {twice.Key} ist doppelt eingetragen.");
        return errors;
    }

    /// <summary>
    /// Liste „Adresse=Plattform“ (Zeilen, Kommas, Semikolons, Leerzeichen) in Einträge. Einträge ohne „=“ ergeben eine leere
    /// Plattform, die <see cref="Validate"/> als Fehler meldet.
    /// </summary>
    public static List<NetworkDeviceEntry> ParseNetworkDevices(string? text) =>
        SplitList(Regex.Replace(text ?? "", @"[ \t]*=[ \t]*", "=")).Select(e =>
        {
            var at = e.IndexOf('=', StringComparison.Ordinal);
            return at < 0 ? new NetworkDeviceEntry(e, "") : new NetworkDeviceEntry(e[..at].Trim(), e[(at + 1)..].Trim().ToLowerInvariant());
        }).ToList();

    /// <summary>
    /// Von Hand eingegebene Ziele (Name oder IP). Ohne Discovery wissen wir nur, dass es Windows
    /// sein soll (bisher einziger Collector); der Zielbereich wird beim Verbinden geprüft.
    /// </summary>
    public static IReadOnlyList<Target> ManualTargets(IEnumerable<string> entries) =>
        entries.Select(e => e.Trim())
            .Where(e => e.Length > 0)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Select(e => new Target { Address = e, Kind = TargetKind.Windows })
            .ToArray();

    /// <summary>
    /// Freigabe, Gerätepfad oder verbundenes Netzlaufwerk: Schon das Prüfen der Datei wäre eine Verbindung
    /// (mit Anmeldung des Bedieners) ohne Zielbereich-Prüfung.
    /// </summary>
    public static bool IsNetworkPath(string path)
    {
        var p = path.Trim().Replace('/', '\\');
        if (p.StartsWith(@"\\", StringComparison.Ordinal)) return true;
        try
        {
            return Path.GetPathRoot(Path.GetFullPath(p)) is { Length: > 0 } root && new DriveInfo(root).DriveType == DriveType.Network;
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or NotSupportedException or System.Security.SecurityException)
        {
            return true;
        }
    }

    /// <summary>Ziel, das auch ohne Zielbereich erlaubt ist: nur der eigene Rechner.</summary>
    public static bool IsAllowedWithoutRange(string target) => ScopedResolver.IsLocalName(target.Trim());

    /// <summary>
    /// Mehrzeilige Eingabe (Zeilen, Kommas, Semikolons, Leerzeichen) in einzelne Einträge.
    /// "10.0.0.5 - 10.0.0.40" bleibt ein Bereich (Leerzeichen um den Bindestrich werden entfernt).
    /// </summary>
    public static List<string> SplitList(string? text) =>
        Regex.Replace(text ?? "", @"[ \t]*-[ \t]*", "-")
            .Split(['\r', '\n', ',', ';', ' ', '\t'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
}
