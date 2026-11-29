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
}
