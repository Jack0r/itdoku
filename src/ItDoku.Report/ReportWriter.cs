using ItDoku.Core.Model;

namespace ItDoku.Report;

/// <summary>
/// DrawIo: network map for editing in draw.io; null if the document has no map.
/// RedactionNote: the document edits could not be read, the document is written without them; null: all fine.
/// Excel: tables as an Excel file; null if none was wanted and none was in the run folder, or it could not be written. An
/// existing one that could not be rewritten is listed here with a note in RedactionNote.
/// </summary>
public sealed record ReportFiles(string Word, string Html, string? DrawIo = null, string? RedactionNote = null, string? Excel = null);

/// <summary>
/// Generates all documents of a run from its raw data. Writing happens only via <see cref="AtomicFile"/>: the run folder
/// already exists (rewriting, run comparison), a link created there beforehand must not redirect outside.
/// </summary>
public static class ReportWriter
{
    /// <param name="writeDrawIo">false: an existing network map stays untouched (it is often reworked by hand in
    /// draw.io).</param>
    /// <param name="redaction">
    /// Document edits to apply; they are stored as a copy in the run folder. null: the copy from the run folder (rewriting
    /// during run comparison or via <c>report</c> shows the same as last time).
    /// </param>
    /// <param name="style">
    /// Effective company template (see <see cref="LoadStyle"/>), also stored as a copy; an empty one removes the copy. null:
    /// the copy from the run folder.
    /// </param>
    /// <param name="excel">
    /// Also write the Excel file. If one is already in the run folder, it is rewritten anyway: otherwise, after a later hiding,
    /// it would still show what is missing in the document.
    /// </param>
    public static ReportFiles WriteAll(string runDirectory, string customer, DateTimeOffset date, bool writeDrawIo = true, RedactionInput? redaction = null,
        DocumentStyle? style = null, bool excel = false)
    {
        using var language = RunInfo.UseLanguage(runDirectory);
        AtomicFile.RemoveStaleTemps(runDirectory);
        string? note = null;
        var redactionUnreadable = false;
        if (style is null)
        {
            try
            {
                style = RunStyle(runDirectory);
            }
            catch (IOException ex)
            {
                note = Tr($"The company template in the run folder could not be read; the document is written without it: {ex.Message}");
            }
        }
        else
        {
            WriteStyleCopy(runDirectory, style);
        }
        if (redaction is null)
        {
            try
            {
                redaction = RunRedaction(runDirectory, customer);
            }
            catch (IOException ex)
            {
                note = Join(note, Tr($"The document edits in the run folder could not be read; the document is written without them: "
                                     + $"{ex.Message}"));
                redactionUnreadable = true;
            }
        }
        else
        {
            CustomerRedactions.WriteCopy(runDirectory, redaction.Redaction, redaction.Logo);
        }
        var outputs = RunStore.ReadRaw(runDirectory);
        var targets = RunStore.ReadTargets(runDirectory);
        var doc = BuildDocument(runDirectory, customer, date, outputs, targets, redaction, style);
        var (word, html) = MainFiles(runDirectory, customer, date);
        // Side files only for devices that are in the document; those of a meanwhile hidden device are removed.
        var shown = redaction is null ? outputs : DocumentRedaction.HideDevices(redaction.Redaction, targets, outputs).Outputs;
        WriteConfigs(runDirectory, shown);
        WriteStorageOutputs(runDirectory, shown);
        // Excel before HTML and Word: if Word is open and rewriting fails, the Excel file still already shows the new state
        // (e.g. a just hidden device no longer).
        var excelFile = WriteExcelPart(doc, ExcelFile(runDirectory, customer, date), excel, redactionUnreadable, ref note);
        // HTML first, then Word: if Word fails (file open), the HTML file is not older than the Word file, and the run
        // comparison does not consider the document "edited by hand".
        AtomicFile.WriteText(html, HtmlRenderer.Render(doc));
        WordRenderer.Render(doc, word);
        // Same write time: the Word generation (large documents, slow USB stick) must not count as "edited by hand".
        File.SetLastWriteTimeUtc(html, File.GetLastWriteTimeUtc(word));
        // Only after the document: a locked side file must not prevent rewriting.
        if (RemoveSideFiles(runDirectory, outputs.Except(shown).ToList()) is { } sideProblem)
            note = Join(note, sideProblem);
        string? drawIo = null;
        if (doc.Figures() is { Count: > 0 } figures)
        {
            drawIo = Path.Combine(runDirectory, Tr($"Network-map_{RunStore.SafeName(customer)}_{date.ToLocalTime():yyyy-MM-dd}.drawio"));
            if (writeDrawIo || !File.Exists(drawIo))
                AtomicFile.WriteText(drawIo, DrawIoWriter.Write(figures));
        }
        return new ReportFiles(word, html, drawIo, note, excelFile);
    }

    private static DocumentModel BuildDocument(string runDirectory, string customer, DateTimeOffset date, IReadOnlyList<CollectorOutput> outputs,
        IReadOnlyList<Target> targets, RedactionInput? redaction, DocumentStyle? style)
    {
        var doc = DocumentBuilder.Build(customer, outputs, date, targets, Compare.CompareWriter.ReadIndex(runDirectory), redaction);
        doc.Style = style ?? DocumentStyle.Default;
        return doc;
    }

    /// <summary>
    /// Excel file for the document, if wanted or already present. If it fails, that is only a note: the document itself must
    /// never fail because of the side file.
    /// </summary>
    private static string? WriteExcelPart(DocumentModel doc, string path, bool wanted, bool redactionUnreadable, ref string? note)
    {
        var exists = File.Exists(path);
        if (!wanted && !exists) return null;
        if (redactionUnreadable)
        {
            // Without readable document edits the spreadsheet would be created without them; an existing one (written with the
            // edits) then stays as it is, instead of writing hidden content into it afterwards.
            note = Join(note, exists
                ? Tr("The Excel file has therefore not been rewritten and shows the previous state.")
                : Tr("The Excel file has therefore not been written."));
            return exists ? path : null;
        }
        try
        {
            ExcelRenderer.Render(ExcelLayout.Build(doc), doc.Style.Colors, path);
            return path;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            var reason = ex is IOException or UnauthorizedAccessException ? Tr($"(open?): {ex.Message}") : $"({ex.GetType().Name}): {ex.Message}";
            note = Join(note, File.Exists(path)
                ? Tr($"The Excel file has not been rewritten {reason}; it may still show hidden content.")
                : Tr($"The Excel file could not be written {reason}"));
            return File.Exists(path) ? path : null;
        }
    }

    /// <summary>
    /// Only the Excel file of a run, with the document edits and company template with which its document was last written
    /// (copies in the run folder), so that both match; Word and HTML stay untouched (they are often edited by hand).
    /// </summary>
    /// <exception cref="IOException">Copy of the document edits unreadable (then no Excel file: it might show hidden content),
    /// or the file is open. An unreadable template copy only affects the appearance: the default design applies
    /// then.</exception>
    public static string WriteExcel(string runDirectory, string customer, DateTimeOffset date)
    {
        using var language = RunInfo.UseLanguage(runDirectory);
        AtomicFile.RemoveStaleTemps(runDirectory);
        var style = RunStyleOrDefault(runDirectory);
        var doc = BuildDocument(runDirectory, customer, date, RunStore.ReadRaw(runDirectory), RunStore.ReadTargets(runDirectory),
            RunRedaction(runDirectory, customer), style);
        var path = ExcelFile(runDirectory, customer, date);
        ExcelRenderer.Render(ExcelLayout.Build(doc), style.Colors, path);
        return path;
    }

    /// <summary>Path of the Excel file of a run (next to Word and HTML).</summary>
    public static string ExcelFile(string runDirectory, string customer, DateTimeOffset date) =>
        Path.ChangeExtension(MainFiles(runDirectory, customer, date).Word, ".xlsx");

    /// <summary>
    /// Document with the customer's current document edits and company template. If none exists, the copy in the run folder
    /// applies (moved run). If one cannot be read, the document is still created, with the copy or without, and with a note: a
    /// run must not fail because of this. One place for run, <c>report</c> and the "Edit document" step.
    /// </summary>
    /// <param name="customerDirectory">Customer folder; null: the folder above the run folder.</param>
    /// <param name="excel">Also the Excel file (an existing one is always rewritten).</param>
    public static ReportFiles WriteWithCustomerRedaction(string runDirectory, string customer, DateTimeOffset date, bool writeDrawIo = true,
        string? customerDirectory = null, bool excel = false)
    {
        using var language = RunInfo.UseLanguage(runDirectory);
        RedactionInput? input;
        customerDirectory ??= Path.GetDirectoryName(Path.TrimEndingDirectorySeparator(Path.GetFullPath(runDirectory)))!;
        try
        {
            input = LoadCustomerRedaction(customerDirectory, customer);
        }
        catch (IOException ex)
        {
            // The copy in the run folder stays as it is and continues to apply: a typo in the customer file must not bring
            // hidden chapters and devices back into the document.
            var files = WriteAll(runDirectory, customer, date, writeDrawIo, excel: excel);
            // Do not read this from RedactionNote: it also contains notes on side files (e.g. Excel file open).
            var copy = File.Exists(CustomerRedactions.PathIn(runDirectory)) && RunRedactionProblem(runDirectory, customer) is null
                ? Tr("; the document is written with the last applied document edits of this run")
                : Tr("; the document is written without document edits");
            var note = Tr($"The customer's document edits could not be read{copy}: {ex.Message}");
            return files with { RedactionNote = files.RedactionNote is { } more ? note + " " + more : note };
        }
        DocumentStyle? style = null;
        string? styleNote = null;
        try
        {
            style = LoadStyle(customerDirectory, input?.Redaction);
        }
        catch (IOException ex)
        {
            // As with the document edits: the copy in the run folder continues to apply, a typo in company.json does not make
            // the document fail.
            styleNote = File.Exists(Path.Combine(runDirectory, CompanyTemplates.CopyFileName))
                ? Tr($"The company template could not be read; the one last applied to this run is used: {ex.Message}")
                : Tr($"The company template could not be read; the document is written without a company template: {ex.Message}");
        }
        var written = WriteAll(runDirectory, customer, date, writeDrawIo, input, style, excel);
        return styleNote is null ? written : written with { RedactionNote = Join(styleNote, written.RedactionNote) };
    }

    private static string? Join(string? first, string? second) => first is null ? second : second is null ? first : first + " " + second;

    /// <summary>
    /// Effective company template for a customer: each field from the company details of the document edits, otherwise from
    /// company.json in the output folder (the folder above the customer folder); the customer's company logo before the global
    /// one. null: neither one nor the other (e.g. moved run), then the copy in the run folder applies. Unreadable: IOException.
    /// </summary>
    public static DocumentStyle? LoadStyle(string customerDirectory, CustomerRedaction? redaction)
    {
        var outputRoot = Path.GetDirectoryName(Path.TrimEndingDirectorySeparator(Path.GetFullPath(customerDirectory)));
        var global = outputRoot is null ? null : CompanyTemplates.LoadFrom(outputRoot);
        var own = redaction?.Company;
        if (global is null && own is null) return null;
        var logo = own?.NoLogo == true ? null
            : CompanyTemplates.ReadLogo(customerDirectory, own) ?? (outputRoot is null ? null : CompanyTemplates.ReadLogo(outputRoot, global));
        return new DocumentStyle(CompanyTemplate.Merge(global, own), logo);
    }

    /// <summary>
    /// Company template from the copy in the run folder; missing or unreadable: without template. For the change report this is
    /// enough without a note: it is only about appearance, and rewriting the main document reports the same unreadable copy.
    /// </summary>
    internal static DocumentStyle RunStyleOrDefault(string runDirectory)
    {
        try
        {
            return RunStyle(runDirectory) ?? DocumentStyle.Default;
        }
        catch (IOException)
        {
            return DocumentStyle.Default;
        }
    }

    /// <summary>Copy in the run folder; null if the run was generated without a company template.</summary>
    private static DocumentStyle? RunStyle(string runDirectory) =>
        CompanyTemplates.LoadCopy(runDirectory) is { } t ? new DocumentStyle(t, CompanyTemplates.ReadCopyLogo(runDirectory)) : null;

    /// <summary>Without a template no copy: an older one is removed, so that a later rewrite does not show the old
    /// template.</summary>
    private static void WriteStyleCopy(string runDirectory, DocumentStyle style)
    {
        if (!style.Company.IsEmpty || style.CompanyLogo is not null)
            CompanyTemplates.WriteCopy(runDirectory, style.Company, style.CompanyLogo);
        else
            CompanyTemplates.RemoveCopy(runDirectory);
    }

    /// <summary>The customer's document edits with logo; null if there is no edits.json in the folder.</summary>
    public static RedactionInput? LoadCustomerRedaction(string customerDirectory, string customer) =>
        CustomerRedactions.LoadFrom(customerDirectory, customer) is { } r ? new RedactionInput(r, CustomerRedactions.ReadLogo(customerDirectory, r)) : null;

    /// <summary>Can the copy of the document edits in the run folder not be read? null: readable or not present.</summary>
    public static string? RunRedactionProblem(string runDirectory, string customer)
    {
        try
        {
            RunRedaction(runDirectory, customer);
            return null;
        }
        catch (IOException ex)
        {
            return ex.Message;
        }
    }

    /// <summary>Copy in the run folder; null if the run was generated without document edits.</summary>
    private static RedactionInput? RunRedaction(string runDirectory, string customer) =>
        CustomerRedactions.LoadFrom(runDirectory, customer) is { } r ? new RedactionInput(r, CustomerRedactions.ReadLogo(runDirectory, r)) : null;

    /// <summary>
    /// Was the Word document edited by hand after generation (noticeably newer than the HTML file)? Without HTML this cannot be
    /// detected: then in doubt yes. One place for run comparison and document editing.
    /// </summary>
    public static bool MainDocumentEdited(string runDirectory, string customer, DateTimeOffset date)
    {
        var (word, html) = MainFiles(runDirectory, customer, date);
        return File.Exists(word)
               && (!File.Exists(html) || File.GetLastWriteTimeUtc(word) - File.GetLastWriteTimeUtc(html) > EditedTolerance);
    }

    /// <summary>A Word file that was changed noticeably after the HTML file has been edited by someone: do not
    /// overwrite.</summary>
    internal static readonly TimeSpan EditedTolerance = TimeSpan.FromSeconds(5);

    /// <summary>
    /// Remove side files of hidden devices; only ordinary files under the names that ITDoku assigns itself. Returns a note if a
    /// file had to stay (locked, read-only); null: all removed.
    /// </summary>
    private static string? RemoveSideFiles(string runDirectory, IReadOnlyList<CollectorOutput> hidden)
    {
        var kept = new List<string>();
        var names = hidden.Where(o => o.Collector == "netcli").Select(o => Path.Combine(DocumentBuilder.ConfigFolder, DocumentBuilder.ConfigFileName(o)))
            .Concat(hidden.Where(o => o.Collector == "storagecli").Select(o => Path.Combine(DocumentBuilder.StorageOutputFolder, DocumentBuilder.StorageOutputFileName(o))));
        foreach (var name in names)
        {
            var path = Path.Combine(runDirectory, name);
            var folder = Path.GetDirectoryName(path)!;
            if (!File.Exists(path) || LocalPaths.IsLink(path) || LocalPaths.IsLink(folder)) continue;
            try
            {
                File.Delete(path);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                kept.Add(name);
            }
        }
        return kept.Count == 0 ? null
            : Tr($"Side files of hidden devices could not be removed (open or write-protected): {string.Join(", ", kept)}.");
    }

    /// <summary>Paths of the Word and HTML document of a run (one place for writing and the run comparison).</summary>
    public static (string Word, string Html) MainFiles(string runDirectory, string customer, DateTimeOffset date)
    {
        using var language = RunInfo.UseLanguage(runDirectory);
        var baseName = Tr($"IT-Documentation_{RunStore.SafeName(customer)}_{date.ToLocalTime():yyyy-MM-dd}");
        return (Path.Combine(runDirectory, baseName + ".docx"), Path.Combine(runDirectory, baseName + ".html"));
    }

    /// <summary>
    /// Redacted device configurations (SSH CLI) as text files next to the document. They are already redacted in the raw data;
    /// here they are only stored in readable form. File names from <see cref="DocumentBuilder.ConfigFileName"/>.
    /// </summary>
    private static void WriteConfigs(string runDirectory, IReadOnlyList<CollectorOutput> outputs)
    {
        var configs = outputs.Where(o => o.Collector == "netcli")
            .Select(o => (DocumentBuilder.ConfigFileName(o), Text: DocumentBuilder.ConfigText(o)))
            .Where(x => x.Text is not null).Select(x => (x.Item1, x.Text!));
        WriteTextFiles(Path.Combine(runDirectory, DocumentBuilder.ConfigFolder), configs);
    }

    /// <summary>Redacted outputs of the storage CLIs as text files next to the document (already redacted in the raw
    /// data).</summary>
    private static void WriteStorageOutputs(string runDirectory, IReadOnlyList<CollectorOutput> outputs)
    {
        var systems = outputs.Where(o => o.Collector == "storagecli" && o.Status != CollectStatus.Covered)
            .Select(o => (DocumentBuilder.StorageOutputFileName(o), DocumentBuilder.StorageOutputText(o)))
            .Where(x => x.Item2 is not null).Select(x => (x.Item1, x.Item2!));
        WriteTextFiles(Path.Combine(runDirectory, DocumentBuilder.StorageOutputFolder), systems);
    }

    /// <summary>Text files into a folder; the folder is created only if there is something to write.</summary>
    private static void WriteTextFiles(string folder, IEnumerable<(string Name, string Text)> files)
    {
        var list = files.ToList();
        if (list.Count == 0) return;
        AtomicFile.CreateDirectory(folder);
        foreach (var (name, text) in list)
            AtomicFile.WriteText(Path.Combine(folder, name), text);
    }
}
