using System.Text.Json;
using ItDoku.Core.Model;

namespace ItDoku.Report.Compare;

/// <summary>A created change report as recorded in comparisons.json of the newer run (file names only).</summary>
public sealed record ComparisonEntry(string OldFolder, DateTimeOffset OldStarted, string Word, string Html);

/// <param name="MainNote">
/// Why the main document did not get the note, or a note from rewriting it (e.g. Excel file open);
/// null if it was rewritten without a note. A problem with the report's Excel file is also stated here.
/// </param>
/// <param name="Excel">Changes as an Excel file; null if none was wanted and none existed, or it could not be written.</param>
public sealed record CompareFiles(string Word, string Html, RunComparison Comparison, string? MainNote, string? Excel = null);

/// <summary>An earlier run of the same customer to choose from.</summary>
public sealed record EarlierRun(string Directory, DateTimeOffset Started)
{
    public string Folder => Path.GetFileName(Directory);

    /// <summary>Display in the selection: start time and folder.</summary>
    public string Label => $"{Started.ToLocalTime().ToString(Texts.DateTimeFormat, Texts.Culture)} ({Folder})";
}

/// <summary>Reads two run folders, compares them and stores the change report in the newer run folder.</summary>
public static class CompareWriter
{
    internal const string IndexFile = "comparisons.json";

    /// <summary>
    /// Earlier runs of the same customer (neighbouring folders with run.json and raw data or document), newest first; sorted by
    /// start time, not by folder name. Links (junctions, symbolic links) are skipped.
    /// </summary>
    /// <param name="moreDirectories">
    /// Further run folders from the customer profile (e.g. archived); like neighbouring folders they only count with a matching
    /// run.json. The same run in two places (copy) appears once, the neighbouring folder first.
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
                        && x.Info.Started < info.Started && (x.Info.RunId is null || x.Info.RunId != info.RunId) && x.Info.ComparableWith(info) && HasContent(x.Dir, x.Info))
            // Older runs without ID: recognize copies by the start time (like the customer profile).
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
            // Folder from the customer profile: never go to the network (logon without target range check).
            if (!LocalPaths.IsLocal(path)) return false;
            var d = new DirectoryInfo(path);
            return d.Exists && (d.Attributes & FileAttributes.ReparsePoint) == 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return false;
        }
    }

    /// <summary>A canceled run without raw data and document is no good as a comparison baseline (everything would be "not
    /// comparable").</summary>
    private static bool HasContent(string dir, RunInfo info)
    {
        try
        {
            var raw = Path.Combine(dir, "raw");
            // Do not follow links, neither raw itself nor inside it (they could point to a share).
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
        var info = RunInfo.Read(runDirectory) ?? throw new ArgumentException(Tr($"No readable run.json in {runDirectory}: not an ITDoku run "
                                                                         + $"folder?"));
        if (string.IsNullOrWhiteSpace(info.Customer)) throw new ArgumentException(Tr($"The customer is missing from the run.json of {runDirectory}."));
        // Only what a complete discovery recorded counts as searched (not the range from project.json: discovery may have been
        // canceled or switched off).
        var search = SearchRecord.Read(runDirectory);
        var side = new RunSide(Path.GetFileName(FullDir(runDirectory)), info.Customer, info.Started, search?.Ranges, search?.Exclusions);
        var (targets, known) = ReadTargets(runDirectory);
        // Older runs know deselected ones only from deselected.json, newer ones additionally as Excluded in targets.json:
        // count once.
        var deselected = DeselectedTargets.Read(runDirectory)
            .Select(a => a.Trim()).Where(a => a.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase)
            .Where(a => !targets.Any(t => string.Equals(t.Address.Trim(), a, StringComparison.OrdinalIgnoreCase)))
            .Select(a => new Target { Address = a, Excluded = true });
        return new RunData(side, RunStore.ReadRaw(runDirectory), [.. targets, .. deselected], known);
    }

    /// <summary>Device list; known is false if it is missing or unreadable (then nothing that was only missing there counts as
    /// "no longer found").</summary>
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
    /// Compares and writes the report (Word and HTML) into the newer run folder. Afterwards the main document is rewritten with
    /// the note, unless it has been edited since creation or is open (then <see cref="CompareFiles.MainNote"/> gives the
    /// reason).
    /// </summary>
    /// <param name="excel">
    /// The Excel file as well. If one already exists for this comparison, it is rewritten anyway (as with the main document).
    /// </param>
    public static CompareFiles Write(string oldDirectory, string newDirectory, CancellationToken ct = default, bool excel = false)
    {
        if (string.Equals(FullDir(oldDirectory), FullDir(newDirectory), StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException(Tr("A run cannot be compared with itself."));
        // The report is in the language of the newer run, as is its main document.
        using var language = RunInfo.UseLanguage(newDirectory);
        var old = Load(oldDirectory);
        var @new = Load(newDirectory);
        if (!string.Equals(old.Side.Customer, @new.Side.Customer, StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException(Tr($"The runs belong to different customers ({old.Side.Customer} / {@new.Side.Customer})."));
        if (old.Side.Started >= @new.Side.Started)
            throw new ArgumentException(Tr($"The earlier run ({old.Side.Folder}) is not older than the new one ({@new.Side.Folder})."));
        if (RunInfo.Read(oldDirectory) is { } a && RunInfo.Read(newDirectory) is { } b && !a.ComparableWith(b))
            throw new ArgumentException(Tr("The runs were made in different languages and cannot be compared."));
        // Only after the checks: a rejected comparison does not touch the run folder.
        AtomicFile.RemoveStaleTemps(newDirectory);

        // Hidden devices are missing from the change report too, on both sides according to the document edits of the newer
        // run (the copy in the run folder: the same one its document was created with). If it is unreadable, rather no report
        // than one containing hidden items.
        CustomerRedaction? redaction;
        try
        {
            redaction = CustomerRedactions.LoadFrom(newDirectory, @new.Side.Customer);
        }
        catch (IOException ex)
        {
            throw new IOException(Tr($"The document edits in the run folder {@new.Side.Folder} could not be read ({ex.Message}); "
                                     + $"without them the change report would show hidden devices."), ex);
        }
        if (redaction is not null)
        {
            old = Hide(old, redaction);
            @new = Hide(@new, redaction);
        }
        var comparison = RunComparer.Compare(old, @new, ct);
        ct.ThrowIfCancellationRequested();
        // As in the main document: a hidden chapter (e.g. AD with account names) is missing here too, including its counters.
        foreach (var chapter in redaction?.Chapters.Where(c => c.Hidden) ?? [])
            if (ComparisonReport.ChapterAreas.TryGetValue(chapter.Id, out var area)) comparison.Omit(area);
        var doc = ComparisonReport.Build(comparison);
        // Same appearance as this run's main document: its company template (copy in the run folder).
        doc.Style = ReportWriter.RunStyleOrDefault(newDirectory);
        doc.Compact = true;
        // With seconds: two runs in the same minute (test, repeat) must not overwrite each other.
        var baseName = Tr($"Changes_{RunStore.SafeName(@new.Side.Customer)}_{old.Side.Started.ToLocalTime():yyyy-MM-dd_HHmmss}_to_{@new.Side.Started.ToLocalTime():yyyy-MM-dd_HHmmss}");
        var word = Path.Combine(newDirectory, baseName + ".docx");
        var html = Path.Combine(newDirectory, baseName + ".html");
        // Before Word, as with the main document: if Word is open, the Excel file still shows the new state.
        var (excelFile, excelNote) = WriteExcel(comparison, doc.Style, Path.Combine(newDirectory, baseName + ".xlsx"), excel);
        WordRenderer.Render(doc, word);
        AtomicFile.WriteText(html, HtmlRenderer.Render(doc));

        var entries = ReadIndex(newDirectory).Where(e => !string.Equals(e.OldFolder, old.Side.Folder, StringComparison.OrdinalIgnoreCase)).ToList();
        entries.Add(new ComparisonEntry(old.Side.Folder, old.Side.Started, Path.GetFileName(word), Path.GetFileName(html)));
        AtomicFile.WriteText(Path.Combine(newDirectory, IndexFile), JsonSerializer.Serialize(entries.OrderBy(e => e.OldStarted).ToList(), RunStore.Json));

        var mainNote = UpdateMain(newDirectory, @new.Side);
        return new CompareFiles(word, html, comparison, excelNote is null ? mainNote : mainNote is null ? excelNote : mainNote + " " + excelNote, excelFile);
    }

    /// <summary>Excel file of the report; an error is only a note (Word and HTML are still produced).</summary>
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
            var reason = ex is IOException or UnauthorizedAccessException ? Tr($"(open?): {ex.Message}") : $"({ex.GetType().Name}): {ex.Message}";
            return exists
                ? (path, Tr($"The Excel file of the change report has not been rewritten {reason}; it may still show hidden content."))
                : (null, Tr($"The Excel file of the change report could not be written {reason}"));
        }
    }

    private static RunData Hide(RunData data, CustomerRedaction redaction)
    {
        var (outputs, targets, _) = DocumentRedaction.HideDevices(redaction, data.Targets, data.Outputs);
        return data with { Outputs = outputs, Targets = targets };
    }

    /// <summary>Change reports created for this run (for the note in the main document); empty if there are none or
    /// unreadable.</summary>
    public static IReadOnlyList<ComparisonEntry> ReadIndex(string runDirectory)
    {
        var path = Path.Combine(runDirectory, IndexFile);
        if (LocalPaths.IsLink(path) || !File.Exists(path)) return [];
        try
        {
            // Only entries whose report is still there; file names without path (otherwise the file could point to foreign
            // places).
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
        string Missing = Tr(" and was therefore not rewritten; the reference to the change report is missing there.");
        if (ReportWriter.MainDocumentEdited(runDirectory, side.Customer, side.Started))
            return (File.Exists(files.Html) ? Tr("The main document was edited after it was generated")
                : Tr("The HTML version of the main document is missing; it was not checked")) + Missing;
        // Without readable document edits the document would be produced without them: hidden chapters and devices would be in
        // it again.
        if (ReportWriter.RunRedactionProblem(runDirectory, side.Customer) is { } problem)
            return Tr($"The document edits in the run folder could not be read ({problem}); the main document was therefore not "
                      + $"rewritten; the reference to the change report is missing there.");
        try
        {
            // The network map stays as it is: the note does not change it and it is often reworked by hand.
            // A note on the side file (e.g. Excel file open) must not get lost.
            return ReportWriter.WriteAll(runDirectory, side.Customer, side.Started, writeDrawIo: false).RedactionNote;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return Tr($"The main document is open or write-protected{Missing}");
        }
        catch (Exception ex)
        {
            // The change report has already been written; an error while rewriting the main document must not hide it.
            return Tr($"The main document could not be rewritten ({ex.GetType().Name}: {ex.Message}){Missing}");
        }
    }
}
