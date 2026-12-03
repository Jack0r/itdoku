using ItDoku.Core.Model;

namespace ItDoku.Report;

/// <summary>DrawIo: Netzwerkkarte zum Bearbeiten in draw.io; null, wenn das Dokument keine Karte hat.</summary>
public sealed record ReportFiles(string Word, string Html, string? DrawIo = null);

/// <summary>
/// Erzeugt alle Dokumente eines Laufs aus dessen Rohdaten. Geschrieben wird nur über <see cref="AtomicFile"/>: Der Laufordner
/// besteht schon (Neuschreiben, Laufvergleich), ein dort vorab angelegter Link darf nicht nach außen umleiten.
/// </summary>
public static class ReportWriter
{
    /// <param name="writeDrawIo">false: eine vorhandene Netzwerkkarte bleibt unangetastet (sie wird oft von Hand in draw.io nachbearbeitet).</param>
    public static ReportFiles WriteAll(string runDirectory, string customer, DateTimeOffset date, bool writeDrawIo = true)
    {
        var outputs = RunStore.ReadRaw(runDirectory);
        var doc = DocumentBuilder.Build(customer, outputs, date, RunStore.ReadTargets(runDirectory), Compare.CompareWriter.ReadIndex(runDirectory));
        var (word, html) = MainFiles(runDirectory, customer, date);
        WriteConfigs(runDirectory, outputs);
        WriteStorageOutputs(runDirectory, outputs);
        // Erst HTML, dann Word: Scheitert Word (Datei geöffnet), ist die HTML-Datei nicht älter als die Word-Datei, und der
        // Laufvergleich hält das Dokument nicht für „von Hand bearbeitet“.
        AtomicFile.WriteText(html, HtmlRenderer.Render(doc));
        WordRenderer.Render(doc, word);
        // Gleiche Schreibzeit: Die Word-Erzeugung (große Dokumente, langsamer Stick) darf nicht als „von Hand bearbeitet“ gelten.
        File.SetLastWriteTimeUtc(html, File.GetLastWriteTimeUtc(word));
        string? drawIo = null;
        if (doc.Figures() is { Count: > 0 } figures)
        {
            drawIo = Path.Combine(runDirectory, $"Netzwerkkarte_{RunStore.SafeName(customer)}_{date.ToLocalTime():yyyy-MM-dd}.drawio");
            if (writeDrawIo || !File.Exists(drawIo))
                AtomicFile.WriteText(drawIo, DrawIoWriter.Write(figures));
        }
        return new ReportFiles(word, html, drawIo);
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
        var configs = outputs.Where(o => o.Collector == "netcli" && o.Data["netcli"]?["config"]?["text"] is not null)
            .Select(o => (DocumentBuilder.ConfigFileName(o), o.Data["netcli"]!["config"]!["text"]!.GetValue<string>()));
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
