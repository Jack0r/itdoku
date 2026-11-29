using System.Text;
using ItDoku.Core.Model;

namespace ItDoku.Report;

/// <summary>DrawIo: Netzwerkkarte zum Bearbeiten in draw.io; null, wenn das Dokument keine Karte hat.</summary>
public sealed record ReportFiles(string Word, string Html, string? DrawIo = null);

/// <summary>Erzeugt alle Dokumente eines Laufs aus dessen Rohdaten.</summary>
public static class ReportWriter
{
    public static ReportFiles WriteAll(string runDirectory, string customer, DateTimeOffset date)
    {
        var outputs = RunStore.ReadRaw(runDirectory);
        var doc = DocumentBuilder.Build(customer, outputs, date);
        var baseName = $"IT-Dokumentation_{RunStore.SafeName(customer)}_{date.ToLocalTime():yyyy-MM-dd}";
        var word = Path.Combine(runDirectory, baseName + ".docx");
        var html = Path.Combine(runDirectory, baseName + ".html");
        WriteConfigs(runDirectory, outputs);
        WordRenderer.Render(doc, word);
        File.WriteAllText(html, HtmlRenderer.Render(doc), new UTF8Encoding(false));
        string? drawIo = null;
        if (doc.Figures() is { Count: > 0 } figures)
        {
            drawIo = Path.Combine(runDirectory, $"Netzwerkkarte_{RunStore.SafeName(customer)}_{date.ToLocalTime():yyyy-MM-dd}.drawio");
            File.WriteAllText(drawIo, DrawIoWriter.Write(figures), new UTF8Encoding(false));
        }
        return new ReportFiles(word, html, drawIo);
    }

    /// <summary>
    /// Geschwärzte Gerätekonfigurationen (SSH-CLI) als Textdateien neben das Dokument. Sie stehen schon geschwärzt in den
    /// Rohdaten; hier werden sie nur lesbar abgelegt. Dateinamen aus <see cref="DocumentBuilder.ConfigFileName"/>.
    /// </summary>
    private static void WriteConfigs(string runDirectory, IReadOnlyList<CollectorOutput> outputs)
    {
        var configs = outputs.Where(o => o.Collector == "netcli" && o.Data["netcli"]?["config"]?["text"] is not null).ToList();
        if (configs.Count == 0) return;
        var folder = Path.Combine(runDirectory, DocumentBuilder.ConfigFolder);
        Directory.CreateDirectory(folder);
        foreach (var o in configs)
            File.WriteAllText(Path.Combine(folder, DocumentBuilder.ConfigFileName(o)), o.Data["netcli"]!["config"]!["text"]!.GetValue<string>(), new UTF8Encoding(false));
    }
}
