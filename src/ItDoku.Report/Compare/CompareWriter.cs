using System.Text.Json;
using ItDoku.Core.Model;

namespace ItDoku.Report.Compare;

/// <summary>Ein erstellter Änderungsbericht, wie er in vergleiche.json des neueren Laufs steht (nur Dateinamen).</summary>
public sealed record ComparisonEntry(string OldFolder, DateTimeOffset OldStarted, string Word, string Html);

/// <param name="MainNote">
/// Warum das Hauptdokument den Hinweis nicht bekommen hat, oder ein Hinweis aus seinem Neuschreiben (z. B. Excel-Datei geöffnet);
/// null, wenn es ohne Hinweis neu geschrieben wurde. Auch ein Problem mit der Excel-Datei des Berichts steht hier.
/// </param>
/// <param name="Excel">Änderungen als Excel-Datei; null, wenn keine gewünscht war und keine vorlag oder sie sich nicht schreiben ließ.</param>
public sealed record CompareFiles(string Word, string Html, RunComparison Comparison, string? MainNote, string? Excel = null);

/// <summary>Ein früherer Lauf desselben Kunden zur Auswahl.</summary>
public sealed record EarlierRun(string Directory, DateTimeOffset Started)
{
    public string Folder => Path.GetFileName(Directory);

    /// <summary>Anzeige in der Auswahl: Startzeit und Ordner.</summary>
    public string Label => $"{Started.ToLocalTime():dd.MM.yyyy HH:mm} ({Folder})";
}

/// <summary>Liest zwei Laufordner, vergleicht sie und legt den Änderungsbericht im neueren Laufordner ab.</summary>
public static class CompareWriter
{
    internal const string IndexFile = "vergleiche.json";

    /// <summary>
    /// Frühere Läufe desselben Kunden (Nachbarordner mit run.json und Rohdaten oder Dokument), der jüngste zuerst; sortiert nach
    /// Startzeit, nicht nach Ordnernamen. Verknüpfungen (Junctions, symbolische Links) werden übergangen.
    /// </summary>
    /// <param name="moreDirectories">
    /// Weitere Laufordner aus dem Kundenprofil (z. B. archiviert); gelten wie Nachbarordner nur mit passender run.json. Derselbe
    /// Lauf an zwei Orten (Kopie) erscheint einmal, der Nachbarordner zuerst.
    /// </param>
    public static IReadOnlyList<EarlierRun> EarlierRuns(string runDirectory, IEnumerable<string>? moreDirectories = null)
    {
        var dir = FullDir(runDirectory);
        var info = RunInfo.Read(dir);
        var parent = Path.GetDirectoryName(dir);
        if (info?.Customer is null) return [];
        var neighbours = parent is not null && Directory.Exists(parent)
            ? new DirectoryInfo(parent).EnumerateDirectories().Where(d => (d.Attributes & FileAttributes.ReparsePoint) == 0).Select(d => d.FullName).ToList()
            : [];
        return neighbours.Concat((moreDirectories ?? []).Where(IsPlainDirectory))
            .Select(FullDir)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Where(d => !string.Equals(d, dir, StringComparison.OrdinalIgnoreCase))
            .Select(d => (Dir: d, Info: RunInfo.Read(d)))
            .Where(x => x.Info?.Customer is not null && string.Equals(x.Info.Customer.Trim(), info.Customer.Trim(), StringComparison.OrdinalIgnoreCase)
                        && x.Info.Started < info.Started && (x.Info.RunId is null || x.Info.RunId != info.RunId) && HasContent(x.Dir, x.Info))
            // Ältere Läufe ohne ID: Kopien an der Startzeit erkennen (wie das Kundenprofil).
            .GroupBy(x => x.Info!.RunId?.ToString() ?? x.Info.Started.UtcTicks.ToString(System.Globalization.CultureInfo.InvariantCulture), StringComparer.OrdinalIgnoreCase)
            .Select(g => g.First())
            .OrderByDescending(x => x.Info!.Started)
            .Select(x => new EarlierRun(x.Dir, x.Info!.Started))
            .ToList();
    }

    private static bool IsPlainDirectory(string path)
    {
        try
        {
            // Ordner aus dem Kundenprofil: nie ins Netz (Anmeldung ohne Zielbereich-Prüfung).
            if (!LocalPaths.IsLocal(path)) return false;
            var d = new DirectoryInfo(path);
            return d.Exists && (d.Attributes & FileAttributes.ReparsePoint) == 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return false;
        }
    }

    /// <summary>Ein abgebrochener Lauf ohne Rohdaten und Dokument taugt nicht als Vergleichsgrundlage (alles wäre „nicht vergleichbar“).</summary>
    private static bool HasContent(string dir, RunInfo info)
    {
        try
        {
            var raw = Path.Combine(dir, "raw");
            // Verknüpfungen weder als raw selbst noch darin folgen (könnten auf eine Freigabe zeigen).
            return (Directory.Exists(raw) && !LocalPaths.IsLink(raw)
                    && Directory.EnumerateFiles(raw, "*.json", new EnumerationOptions
                    {
                        RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint,
                    }).Any())
                   || File.Exists(ReportWriter.MainFiles(dir, info.Customer, info.Started).Html);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private static string FullDir(string path) => Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));

    public static RunData Load(string runDirectory)
    {
        var info = RunInfo.Read(runDirectory) ?? throw new ArgumentException($"Keine lesbare run.json in {runDirectory}: kein Laufordner von ITDoku?");
        if (string.IsNullOrWhiteSpace(info.Customer)) throw new ArgumentException($"In der run.json von {runDirectory} fehlt der Kunde.");
        // Gesucht wurde nur, was eine vollständige Suche vermerkt hat (nicht der Bereich aus project.json: Suche kann abgebrochen
        // oder ausgeschaltet gewesen sein).
        var search = SearchRecord.Read(runDirectory);
        var side = new RunSide(Path.GetFileName(FullDir(runDirectory)), info.Customer, info.Started, search?.Ranges, search?.Exclusions);
        var (targets, known) = ReadTargets(runDirectory);
        // Ältere Läufe kennen Abgewählte nur aus abgewaehlt.json, neuere zusätzlich als Excluded in targets.json: einmal zählen.
        var deselected = DeselectedTargets.Read(runDirectory)
            .Select(a => a.Trim()).Where(a => a.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase)
            .Where(a => !targets.Any(t => string.Equals(t.Address.Trim(), a, StringComparison.OrdinalIgnoreCase)))
            .Select(a => new Target { Address = a, Excluded = true });
        return new RunData(side, RunStore.ReadRaw(runDirectory), [.. targets, .. deselected], known);
    }

    /// <summary>Geräteliste; known false, wenn sie fehlt oder unlesbar ist (dann zählt nichts als „nicht mehr gefunden“, was nur dort fehlte).</summary>
    private static (IReadOnlyList<Target> Targets, bool Known) ReadTargets(string runDirectory)
    {
        var path = Path.Combine(runDirectory, "targets.json");
        if (LocalPaths.IsLink(path) || !File.Exists(path)) return ([], false);
        try
        {
            return JsonSerializer.Deserialize<List<Target?>>(File.ReadAllText(path), RunStore.Json) is { } list
                ? (list.OfType<Target>().ToList(), true)
                : ([], false);
        }
        catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return ([], false);
        }
    }

    /// <summary>
    /// Vergleicht und schreibt den Bericht (Word und HTML) in den neueren Laufordner. Danach wird das Hauptdokument mit dem Hinweis
    /// neu geschrieben, außer es wurde seit dem Erzeugen bearbeitet oder ist geöffnet (dann nennt <see cref="CompareFiles.MainNote"/> den Grund).
    /// </summary>
    /// <param name="excel">
    /// Auch die Excel-Datei. Liegt zu diesem Vergleich schon eine, wird sie ohnehin neu geschrieben (wie beim Hauptdokument).
    /// </param>
    public static CompareFiles Write(string oldDirectory, string newDirectory, CancellationToken ct = default, bool excel = false)
    {
        if (string.Equals(FullDir(oldDirectory), FullDir(newDirectory), StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("Ein Lauf lässt sich nicht mit sich selbst vergleichen.");
        var old = Load(oldDirectory);
        var @new = Load(newDirectory);
        if (!string.Equals(old.Side.Customer, @new.Side.Customer, StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException($"Die Läufe gehören zu verschiedenen Kunden ({old.Side.Customer} / {@new.Side.Customer}).");
        if (old.Side.Started >= @new.Side.Started)
            throw new ArgumentException($"Der frühere Lauf ({old.Side.Folder}) ist nicht älter als der neue ({@new.Side.Folder}).");
        // Erst nach den Prüfungen: Ein abgelehnter Vergleich fasst den Laufordner nicht an.
        AtomicFile.RemoveStaleTemps(newDirectory);

        // Ausgeblendete Geräte fehlen auch im Änderungsbericht, auf beiden Seiten nach der Redaktion des neueren Laufs (die Kopie
        // im Laufordner: dieselbe, mit der sein Dokument entstand). Ist sie unlesbar, lieber kein Bericht als einer mit Ausgeblendetem.
        CustomerRedaction? redaction;
        try
        {
            redaction = CustomerRedactions.LoadFrom(newDirectory, @new.Side.Customer);
        }
        catch (IOException ex)
        {
            throw new IOException($"Die Redaktion im Laufordner {@new.Side.Folder} ließ sich nicht lesen ({ex.Message}); ohne sie würde der Änderungsbericht ausgeblendete Geräte zeigen.", ex);
        }
        if (redaction is not null)
        {
            old = Hide(old, redaction);
            @new = Hide(@new, redaction);
        }
        var comparison = RunComparer.Compare(old, @new, ct);
        ct.ThrowIfCancellationRequested();
        // Wie im Hauptdokument: Ein ausgeblendetes Kapitel (z. B. AD mit Kontonamen) fehlt auch hier, samt seinen Zählern.
        foreach (var chapter in redaction?.Chapters.Where(c => c.Hidden) ?? [])
            if (ComparisonReport.ChapterAreas.TryGetValue(chapter.Id, out var area)) comparison.Omit(area);
        var doc = ComparisonReport.Build(comparison);
        // Gleiches Erscheinungsbild wie das Hauptdokument dieses Laufs: dessen Firmenvorlage (Kopie im Laufordner).
        doc.Style = ReportWriter.RunStyleOrDefault(newDirectory);
        doc.Compact = true;
        // Mit Sekunden: zwei Läufe in derselben Minute (Test, Wiederholung) dürfen sich nicht gegenseitig überschreiben.
        var baseName = $"Aenderungen_{RunStore.SafeName(@new.Side.Customer)}_{old.Side.Started.ToLocalTime():yyyy-MM-dd_HHmmss}_bis_{@new.Side.Started.ToLocalTime():yyyy-MM-dd_HHmmss}";
        var word = Path.Combine(newDirectory, baseName + ".docx");
        var html = Path.Combine(newDirectory, baseName + ".html");
        // Wie beim Hauptdokument vor Word: Ist Word geöffnet, zeigt die Excel-Datei trotzdem schon den neuen Stand.
        var (excelFile, excelNote) = WriteExcel(comparison, doc.Style, Path.Combine(newDirectory, baseName + ".xlsx"), excel);
        WordRenderer.Render(doc, word);
        AtomicFile.WriteText(html, HtmlRenderer.Render(doc));

        var entries = ReadIndex(newDirectory).Where(e => !string.Equals(e.OldFolder, old.Side.Folder, StringComparison.OrdinalIgnoreCase)).ToList();
        entries.Add(new ComparisonEntry(old.Side.Folder, old.Side.Started, Path.GetFileName(word), Path.GetFileName(html)));
        AtomicFile.WriteText(Path.Combine(newDirectory, IndexFile), JsonSerializer.Serialize(entries.OrderBy(e => e.OldStarted).ToList(), RunStore.Json));

        var mainNote = UpdateMain(newDirectory, @new.Side);
        return new CompareFiles(word, html, comparison, excelNote is null ? mainNote : mainNote is null ? excelNote : mainNote + " " + excelNote, excelFile);
    }

    /// <summary>Excel-Datei des Berichts; ein Fehler ist nur ein Hinweis (Word und HTML entstehen trotzdem).</summary>
    private static (string? File, string? Note) WriteExcel(RunComparison comparison, DocumentStyle style, string path, bool wanted)
    {
        var exists = File.Exists(path);
        if (!wanted && !exists) return (null, null);
        try
        {
            ExcelRenderer.Render(ComparisonExcel.Build(comparison), style.Colors, path);
            return (path, null);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            var reason = ex is IOException or UnauthorizedAccessException ? $"(geöffnet?): {ex.Message}" : $"({ex.GetType().Name}): {ex.Message}";
            return exists
                ? (path, $"Die Excel-Datei des Änderungsberichts ist nicht neu geschrieben {reason}; sie kann Ausgeblendetes weiter zeigen.")
                : (null, $"Die Excel-Datei des Änderungsberichts ließ sich nicht schreiben {reason}");
        }
    }

    private static RunData Hide(RunData data, CustomerRedaction redaction)
    {
        var (outputs, targets, _) = DocumentRedaction.HideDevices(redaction, data.Targets, data.Outputs);
        return data with { Outputs = outputs, Targets = targets };
    }

    /// <summary>Änderungsberichte, die zu diesem Lauf erstellt wurden (für den Hinweis im Hauptdokument); leer, wenn keine oder unlesbar.</summary>
    public static IReadOnlyList<ComparisonEntry> ReadIndex(string runDirectory)
    {
        var path = Path.Combine(runDirectory, IndexFile);
        if (LocalPaths.IsLink(path) || !File.Exists(path)) return [];
        try
        {
            // Nur Einträge, deren Bericht noch da ist; Dateinamen ohne Pfad (die Datei könnte sonst auf fremde Orte zeigen).
            return JsonSerializer.Deserialize<List<ComparisonEntry>>(File.ReadAllText(path), RunStore.Json)?
                .Where(e => e?.Word is not null && e.Html is not null && e.OldFolder is not null
                            && e.Word == Path.GetFileName(e.Word) && e.Html == Path.GetFileName(e.Html)
                            && File.Exists(Path.Combine(runDirectory, e.Word)) && File.Exists(Path.Combine(runDirectory, e.Html)))
                .ToList() ?? [];
        }
        catch (Exception ex) when (ex is JsonException or IOException or NotSupportedException or UnauthorizedAccessException)
        {
            return [];
        }
    }

    private static string? UpdateMain(string runDirectory, RunSide side)
    {
        var files = ReportWriter.MainFiles(runDirectory, side.Customer, side.Started);
        const string Missing = " und deshalb nicht neu geschrieben; der Hinweis auf den Änderungsbericht fehlt dort.";
        if (ReportWriter.MainDocumentEdited(runDirectory, side.Customer, side.Started))
            return (File.Exists(files.Html) ? "Das Hauptdokument wurde nach dem Erzeugen bearbeitet"
                : "Zum Hauptdokument fehlt die HTML-Fassung; es wurde nicht geprüft") + Missing;
        // Ohne lesbare Redaktion entstünde das Dokument ohne sie: ausgeblendete Kapitel und Geräte wären wieder darin.
        if (ReportWriter.RunRedactionProblem(runDirectory, side.Customer) is { } problem)
            return $"Die Redaktion im Laufordner ließ sich nicht lesen ({problem}); das Hauptdokument wurde deshalb nicht neu geschrieben; der Hinweis auf den Änderungsbericht fehlt dort.";
        try
        {
            // Die Netzwerkkarte bleibt, wie sie ist: Sie ändert sich durch den Hinweis nicht und ist oft von Hand nachbearbeitet.
            // Ein Hinweis zur Nebendatei (z. B. Excel-Datei geöffnet) darf nicht verloren gehen.
            return ReportWriter.WriteAll(runDirectory, side.Customer, side.Started, writeDrawIo: false).RedactionNote;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return "Das Hauptdokument ist geöffnet oder schreibgeschützt" + Missing;
        }
        catch (Exception ex)
        {
            // Der Änderungsbericht ist schon geschrieben; ein Fehler beim Neuschreiben des Hauptdokuments darf ihn nicht verdecken.
            return $"Das Hauptdokument ließ sich nicht neu schreiben ({ex.GetType().Name}: {ex.Message})" + Missing;
        }
    }
}
