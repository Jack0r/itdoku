using System.Text;
using ItDoku.Core.Model;

namespace ItDoku.Report;

public sealed record ReportFiles(string Word, string Html);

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
        return new ReportFiles(word, html);
    }
}
