using ItDoku.Core.Model;

namespace ItDoku.Report;

/// <summary>
/// DrawIo: Netzwerkkarte zum Bearbeiten in draw.io; null, wenn das Dokument keine Karte hat.
/// RedactionNote: Die Redaktion ließ sich nicht lesen, das Dokument ist ohne sie geschrieben; null: alles in Ordnung.
/// </summary>
public sealed record ReportFiles(string Word, string Html, string? DrawIo = null, string? RedactionNote = null);

/// <summary>
/// Erzeugt alle Dokumente eines Laufs aus dessen Rohdaten. Geschrieben wird nur über <see cref="AtomicFile"/>: Der Laufordner
/// besteht schon (Neuschreiben, Laufvergleich), ein dort vorab angelegter Link darf nicht nach außen umleiten.
/// </summary>
public static class ReportWriter
{
    /// <param name="writeDrawIo">false: eine vorhandene Netzwerkkarte bleibt unangetastet (sie wird oft von Hand in draw.io nachbearbeitet).</param>
    /// <param name="redaction">
    /// Anzuwendende Redaktion; sie wird als Kopie im Laufordner abgelegt. null: die Kopie aus dem Laufordner (Neuschreiben beim
    /// Laufvergleich oder per <c>report</c> zeigt dasselbe wie zuletzt).
    /// </param>
    /// <param name="style">
    /// Wirksame Firmenvorlage (siehe <see cref="LoadStyle"/>), ebenfalls als Kopie abgelegt; eine leere entfernt die Kopie.
    /// null: die Kopie aus dem Laufordner.
    /// </param>
    public static ReportFiles WriteAll(string runDirectory, string customer, DateTimeOffset date, bool writeDrawIo = true, RedactionInput? redaction = null,
        DocumentStyle? style = null)
    {
        AtomicFile.RemoveStaleTemps(runDirectory);
        string? note = null;
        if (style is null)
        {
            try
            {
                style = RunStyle(runDirectory);
            }
            catch (IOException ex)
            {
                note = "Die Firmenvorlage im Laufordner ließ sich nicht lesen; das Dokument ist ohne sie geschrieben: " + ex.Message;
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
                note = Join(note, "Die Redaktion im Laufordner ließ sich nicht lesen; das Dokument ist ohne sie geschrieben: " + ex.Message);
            }
        }
        else
        {
            CustomerRedactions.WriteCopy(runDirectory, redaction.Redaction, redaction.Logo);
        }
        var outputs = RunStore.ReadRaw(runDirectory);
        var targets = RunStore.ReadTargets(runDirectory);
        var doc = DocumentBuilder.Build(customer, outputs, date, targets, Compare.CompareWriter.ReadIndex(runDirectory), redaction);
        doc.Style = style ?? DocumentStyle.Default;
        var (word, html) = MainFiles(runDirectory, customer, date);
        // Nebendateien nur für Geräte, die im Dokument stehen; die eines inzwischen ausgeblendeten Geräts werden entfernt.
        var shown = redaction is null ? outputs : DocumentRedaction.HideDevices(redaction.Redaction, targets, outputs).Outputs;
        WriteConfigs(runDirectory, shown);
        WriteStorageOutputs(runDirectory, shown);
        // Erst HTML, dann Word: Scheitert Word (Datei geöffnet), ist die HTML-Datei nicht älter als die Word-Datei, und der
        // Laufvergleich hält das Dokument nicht für „von Hand bearbeitet“.
        AtomicFile.WriteText(html, HtmlRenderer.Render(doc));
        WordRenderer.Render(doc, word);
        // Gleiche Schreibzeit: Die Word-Erzeugung (große Dokumente, langsamer Stick) darf nicht als „von Hand bearbeitet“ gelten.
        File.SetLastWriteTimeUtc(html, File.GetLastWriteTimeUtc(word));
        // Erst nach dem Dokument: Eine gesperrte Nebendatei darf das Neuschreiben nicht verhindern.
        if (RemoveSideFiles(runDirectory, outputs.Except(shown).ToList()) is { } sideProblem)
            note = Join(note, sideProblem);
        string? drawIo = null;
        if (doc.Figures() is { Count: > 0 } figures)
        {
            drawIo = Path.Combine(runDirectory, $"Netzwerkkarte_{RunStore.SafeName(customer)}_{date.ToLocalTime():yyyy-MM-dd}.drawio");
            if (writeDrawIo || !File.Exists(drawIo))
                AtomicFile.WriteText(drawIo, DrawIoWriter.Write(figures));
        }
        return new ReportFiles(word, html, drawIo, note);
    }

    /// <summary>
    /// Dokument mit der aktuellen Redaktion und Firmenvorlage des Kunden. Liegt keine vor, gilt die Kopie im Laufordner
    /// (verschobener Lauf). Lässt sich eine nicht lesen, entsteht das Dokument trotzdem, mit der Kopie oder ohne, und mit
    /// Hinweis: Ein Lauf darf daran nicht scheitern. Eine Stelle für Lauf, <c>report</c> und den Schritt „Redaktion“.
    /// </summary>
    /// <param name="customerDirectory">Kundenordner; null: der Ordner über dem Laufordner.</param>
    public static ReportFiles WriteWithCustomerRedaction(string runDirectory, string customer, DateTimeOffset date, bool writeDrawIo = true,
        string? customerDirectory = null)
    {
        RedactionInput? input;
        customerDirectory ??= Path.GetDirectoryName(Path.TrimEndingDirectorySeparator(Path.GetFullPath(runDirectory)))!;
        try
        {
            input = LoadCustomerRedaction(customerDirectory, customer);
        }
        catch (IOException ex)
        {
            // Die Kopie im Laufordner bleibt, wie sie ist, und gilt weiter: Ein Tippfehler in der Kundendatei darf ausgeblendete
            // Kapitel und Geräte nicht wieder ins Dokument bringen.
            var files = WriteAll(runDirectory, customer, date, writeDrawIo);
            var copy = File.Exists(CustomerRedactions.PathIn(runDirectory)) && files.RedactionNote is null
                ? "; das Dokument ist mit der zuletzt angewandten Redaktion dieses Laufs geschrieben"
                : "; das Dokument ist ohne Redaktion geschrieben";
            var note = "Die Redaktion des Kunden ließ sich nicht lesen" + copy + ": " + ex.Message;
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
            // Wie bei der Redaktion: Die Kopie im Laufordner gilt weiter, ein Tippfehler in firma.json lässt das Dokument nicht scheitern.
            styleNote = File.Exists(Path.Combine(runDirectory, CompanyTemplates.CopyFileName))
                ? "Die Firmenvorlage ließ sich nicht lesen; es gilt die zuletzt angewandte dieses Laufs: " + ex.Message
                : "Die Firmenvorlage ließ sich nicht lesen; das Dokument ist ohne Firmenvorlage geschrieben: " + ex.Message;
        }
        var written = WriteAll(runDirectory, customer, date, writeDrawIo, input, style);
        return styleNote is null ? written : written with { RedactionNote = Join(styleNote, written.RedactionNote) };
    }

    private static string? Join(string? first, string? second) => first is null ? second : second is null ? first : first + " " + second;

    /// <summary>
    /// Wirksame Firmenvorlage für einen Kunden: jedes Feld aus den Firmenangaben der Redaktion, sonst aus firma.json im
    /// Ausgabeordner (dem Ordner über dem Kundenordner); Firmenlogo des Kunden vor dem globalen. null: weder das eine noch das
    /// andere (z. B. verschobener Lauf), dann gilt die Kopie im Laufordner. Unlesbar: IOException.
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
    /// Firmenvorlage aus der Kopie im Laufordner; fehlt oder unlesbar: ohne Vorlage. Für den Änderungsbericht genügt das ohne
    /// Hinweis: Es geht nur ums Aussehen, und das Neuschreiben des Hauptdokuments meldet dieselbe unlesbare Kopie.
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

    /// <summary>Kopie im Laufordner; null, wenn der Lauf ohne Firmenvorlage erzeugt wurde.</summary>
    private static DocumentStyle? RunStyle(string runDirectory) =>
        CompanyTemplates.LoadCopy(runDirectory) is { } t ? new DocumentStyle(t, CompanyTemplates.ReadCopyLogo(runDirectory)) : null;

    /// <summary>Ohne Vorlage keine Kopie: eine ältere wird entfernt, damit ein späteres Neuschreiben nicht die alte Vorlage zeigt.</summary>
    private static void WriteStyleCopy(string runDirectory, DocumentStyle style)
    {
        if (!style.Company.IsEmpty || style.CompanyLogo is not null)
            CompanyTemplates.WriteCopy(runDirectory, style.Company, style.CompanyLogo);
        else
            CompanyTemplates.RemoveCopy(runDirectory);
    }

    /// <summary>Redaktion des Kunden mit Logo; null, wenn es im Ordner keine redaktion.json gibt.</summary>
    public static RedactionInput? LoadCustomerRedaction(string customerDirectory, string customer) =>
        CustomerRedactions.LoadFrom(customerDirectory, customer) is { } r ? new RedactionInput(r, CustomerRedactions.ReadLogo(customerDirectory, r)) : null;

    /// <summary>Lässt sich die Kopie der Redaktion im Laufordner nicht lesen? null: lesbar oder nicht vorhanden.</summary>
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

    /// <summary>Kopie im Laufordner; null, wenn der Lauf ohne Redaktion erzeugt wurde.</summary>
    private static RedactionInput? RunRedaction(string runDirectory, string customer) =>
        CustomerRedactions.LoadFrom(runDirectory, customer) is { } r ? new RedactionInput(r, CustomerRedactions.ReadLogo(runDirectory, r)) : null;

    /// <summary>
    /// Wurde das Word-Dokument nach dem Erzeugen von Hand bearbeitet (deutlich jünger als die HTML-Datei)? Ohne HTML lässt
    /// sich das nicht erkennen: dann im Zweifel ja. Eine Stelle für Laufvergleich und Redaktion.
    /// </summary>
    public static bool MainDocumentEdited(string runDirectory, string customer, DateTimeOffset date)
    {
        var (word, html) = MainFiles(runDirectory, customer, date);
        return File.Exists(word)
               && (!File.Exists(html) || File.GetLastWriteTimeUtc(word) - File.GetLastWriteTimeUtc(html) > EditedTolerance);
    }

    /// <summary>Eine Word-Datei, die deutlich nach der HTML-Datei geändert wurde, hat jemand bearbeitet: nicht überschreiben.</summary>
    internal static readonly TimeSpan EditedTolerance = TimeSpan.FromSeconds(5);

    /// <summary>
    /// Nebendateien ausgeblendeter Geräte entfernen; nur gewöhnliche Dateien unter den Namen, die ITDoku selbst vergibt.
    /// Liefert einen Hinweis, wenn eine Datei bleiben musste (gesperrt, schreibgeschützt); null: alles entfernt.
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
            : $"Nebendateien ausgeblendeter Geräte ließen sich nicht entfernen (geöffnet oder schreibgeschützt): {string.Join(", ", kept)}.";
    }

    /// <summary>Pfade von Word- und HTML-Dokument eines Laufs (eine Stelle für das Schreiben und den Laufvergleich).</summary>
    public static (string Word, string Html) MainFiles(string runDirectory, string customer, DateTimeOffset date)
    {
        var baseName = $"IT-Dokumentation_{RunStore.SafeName(customer)}_{date.ToLocalTime():yyyy-MM-dd}";
        return (Path.Combine(runDirectory, baseName + ".docx"), Path.Combine(runDirectory, baseName + ".html"));
    }

    /// <summary>
    /// Geschwärzte Gerätekonfigurationen (SSH-CLI) als Textdateien neben das Dokument. Sie stehen schon geschwärzt in den
    /// Rohdaten; hier werden sie nur lesbar abgelegt. Dateinamen aus <see cref="DocumentBuilder.ConfigFileName"/>.
    /// </summary>
    private static void WriteConfigs(string runDirectory, IReadOnlyList<CollectorOutput> outputs)
    {
        var configs = outputs.Where(o => o.Collector == "netcli")
            .Select(o => (DocumentBuilder.ConfigFileName(o), Text: DocumentBuilder.ConfigText(o)))
            .Where(x => x.Text is not null).Select(x => (x.Item1, x.Text!));
        WriteTextFiles(Path.Combine(runDirectory, DocumentBuilder.ConfigFolder), configs);
    }

    /// <summary>Geschwärzte Ausgaben der Speicher-CLIs als Textdateien neben das Dokument (stehen schon geschwärzt in den Rohdaten).</summary>
    private static void WriteStorageOutputs(string runDirectory, IReadOnlyList<CollectorOutput> outputs)
    {
        var systems = outputs.Where(o => o.Collector == "storagecli" && o.Status != CollectStatus.Covered)
            .Select(o => (DocumentBuilder.StorageOutputFileName(o), DocumentBuilder.StorageOutputText(o)))
            .Where(x => x.Item2 is not null).Select(x => (x.Item1, x.Item2!));
        WriteTextFiles(Path.Combine(runDirectory, DocumentBuilder.StorageOutputFolder), systems);
    }

    /// <summary>Textdateien in einen Ordner; der Ordner entsteht nur, wenn es etwas zu schreiben gibt.</summary>
    private static void WriteTextFiles(string folder, IEnumerable<(string Name, string Text)> files)
    {
        var list = files.ToList();
        if (list.Count == 0) return;
        AtomicFile.CreateDirectory(folder);
        foreach (var (name, text) in list)
            AtomicFile.WriteText(Path.Combine(folder, name), text);
    }
}
