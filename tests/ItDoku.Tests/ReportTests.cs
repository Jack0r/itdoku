using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using DocumentFormat.OpenXml.Packaging;
using DocumentFormat.OpenXml.Validation;
using ItDoku.Core.Model;
using ItDoku.Report;

namespace ItDoku.Tests;

/// <summary>
/// Dokumente: Word muss gültiges OpenXML sein, und keines der Dokumente darf beim Öffnen
/// etwas nachladen (externe Bilder, Skripte, verknüpfte Vorlagen) oder Gerätedaten als HTML ausführen.
/// </summary>
public sealed partial class ReportTests : IDisposable
{
    // Gerätedaten stammen vom Kunden und sind nicht vertrauenswürdig: Namen mit Markup und URLs.
    private const string Hostile = "<script>alert(1)</script><img src=\"http://198.51.100.7/x.png\">";
    // Steuerzeichen und ein einzelnes Surrogat sind in XML ungültig und dürfen das Word-Dokument nicht beschädigen.
    private const string ControlChars = "\u0001\u0008\uD800\uFFFE";

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "itdoku-test-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_dir)) Directory.Delete(_dir, recursive: true);
    }

    private static DocumentModel SampleDocument()
    {
        var output = new CollectorOutput
        {
            Collector = "windows",
            Target = "192.0.2.10",
            HostName = "SRV-QA-01",
            Data = new JsonObject
            {
                ["os"] = new JsonObject { ["Caption"] = "Microsoft Windows Server 2022 Standard", ["BuildNumber"] = "20348", ["Version"] = "10.0.20348", ["ProductType"] = 3 },
                ["computerSystem"] = new JsonObject { ["DNSHostName"] = "SRV-QA-01", ["Domain"] = "example.test", ["DomainRole"] = 3, ["Manufacturer"] = "Contoso", ["Model"] = "QA Server", ["NumberOfLogicalProcessors"] = 8, ["TotalPhysicalMemory"] = 34359738368 },
                // Schlüssel wie im WindowsCollector (name/version/publisher)
                ["software"] = new JsonArray(new JsonObject { ["name"] = Hostile + ControlChars, ["version"] = "1.0", ["publisher"] = "https://198.51.100.7/" }),
                ["services"] = new JsonArray(new JsonObject { ["Name"] = "svc", ["DisplayName"] = Hostile, ["State"] = "Stopped", ["StartMode"] = "Auto" }),
            },
        };
        output.Warnings.Add(Hostile);
        return DocumentBuilder.Build("ZZZ QA <Kunde>", [output], new DateTimeOffset(2026, 3, 15, 10, 0, 0, TimeSpan.FromHours(1)));
    }

    [Fact]
    public void Html_contains_no_active_or_external_content()
    {
        var html = HtmlRenderer.Render(SampleDocument());

        Assert.Contains("Content-Security-Policy", html, StringComparison.Ordinal);
        Assert.Contains("default-src 'none'", html, StringComparison.Ordinal);
        Assert.DoesNotContain("<script", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("<img", html, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(ExternalReference().Matches(html));
        // Gegenprobe: die Daten sind da, nur maskiert
        Assert.Contains("&lt;script&gt;", html, StringComparison.Ordinal);
        Assert.Contains("SRV-QA-01", html, StringComparison.Ordinal);
        Assert.Contains("Installierte Software", html, StringComparison.Ordinal);
    }

    [Fact]
    public void Word_document_is_valid_and_has_no_external_relationships()
    {
        Directory.CreateDirectory(_dir);
        var path = Path.Combine(_dir, "test.docx");
        WordRenderer.Render(SampleDocument(), path);

        using var doc = WordprocessingDocument.Open(path, isEditable: false);
        var errors = new OpenXmlValidator().Validate(doc, TestContext.Current.CancellationToken).Select(e => $"{e.Path?.XPath}: {e.Description}").ToList();
        Assert.True(errors.Count == 0, string.Join(Environment.NewLine, errors.Take(6)));

        var parts = doc.GetAllParts().ToList();
        Assert.Empty(parts.SelectMany(p => p.ExternalRelationships));
        Assert.DoesNotContain(parts.SelectMany(p => p.HyperlinkRelationships), h => h.IsExternal);
        Assert.Empty(doc.ExternalRelationships);

        // Gegenprobe: der Inhalt ist wirklich im Dokument
        var text = doc.MainDocumentPart!.Document!.InnerText;
        Assert.Contains("SRV-QA-01", text, StringComparison.Ordinal);
        Assert.Contains("Installierte Software", text, StringComparison.Ordinal);
        Assert.Contains("<script>", text, StringComparison.Ordinal); // in Word nur Text, nicht ausführbar
    }

    /// <summary>SNMP-Gerät mit feindlichen Namen (sysName, Portbeschreibung, LLDP-Nachbar kommen ungeprüft vom Gerät).</summary>
    private static DocumentModel SnmpDocument()
    {
        var output = new CollectorOutput { Collector = "snmp", Target = "192.0.2.30", Category = CollectorCategory.Network };
        output.Data["snmp"] = new JsonObject
        {
            ["version"] = "v2c",
            ["system"] = new JsonObject { ["name"] = "zzzqa-sw" + Hostile, ["description"] = Hostile + ControlChars, ["location"] = "https://198.51.100.7/" },
            ["ports"] = new JsonArray(new JsonObject
            {
                ["ifIndex"] = 1, ["name"] = "Gi1/0/1", ["alias"] = Hostile + ControlChars, ["type"] = 6, ["oper"] = "up", ["speedMbps"] = 1000,
                ["untaggedVlans"] = new JsonArray(10), ["neighbors"] = new JsonArray(Hostile),
            }),
            ["neighbors"] = new JsonArray(new JsonObject { ["protocol"] = "LLDP", ["localPort"] = "Gi1/0/1", ["name"] = Hostile, ["description"] = ControlChars }),
        };
        return DocumentBuilder.Build("ZZZ QA Kunde", [output], new DateTimeOffset(2026, 3, 15, 10, 0, 0, TimeSpan.FromHours(1)));
    }

    [Fact]
    public void Snmp_chapter_with_hostile_device_names_stays_inert_in_html_and_valid_in_word()
    {
        var html = HtmlRenderer.Render(SnmpDocument());
        // Der LLDP-Nachbar ergibt eine Netzwerkkarte mit dem eigenen Skript; außer diesem darf kein Skript entstehen.
        Assert.Contains("<script>" + HtmlRenderer.MapScript + "</script>", html, StringComparison.Ordinal);
        Assert.DoesNotContain("<script", html.Replace("<script>" + HtmlRenderer.MapScript + "</script>", "", StringComparison.Ordinal), StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("<img", html, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(ExternalReference().Matches(html));
        // Gegenprobe: Kapitel und Daten sind da, nur maskiert.
        Assert.Contains("Netzwerkgeräte (SNMP)", System.Net.WebUtility.HtmlDecode(html), StringComparison.Ordinal); // Umlaute als Entitäten
        Assert.Contains("zzzqa-sw&lt;script&gt;", html, StringComparison.Ordinal);

        Directory.CreateDirectory(_dir);
        var path = Path.Combine(_dir, "snmp.docx");
        WordRenderer.Render(SnmpDocument(), path);
        using var doc = WordprocessingDocument.Open(path, isEditable: false);
        var errors = new OpenXmlValidator().Validate(doc, TestContext.Current.CancellationToken).Select(e => $"{e.Path?.XPath}: {e.Description}").ToList();
        Assert.True(errors.Count == 0, string.Join(Environment.NewLine, errors.Take(6)));
        Assert.Empty(doc.GetAllParts().SelectMany(p => p.ExternalRelationships));
        Assert.Contains("Gi1/0/1", doc.MainDocumentPart!.Document!.InnerText, StringComparison.Ordinal);
    }

    [GeneratedRegex("""(?i)\b(src|href|action|poster|data)\s*=\s*["']?\s*(https?:|//|file:|ftp:)|url\(\s*["']?\s*(https?:|//)|@import""")]
    private static partial Regex ExternalReference();

    [Fact]
    public void External_reference_check_detects_links()
    {
        // Gegenprobe für das Suchmuster selbst
        Assert.Single(ExternalReference().Matches("<img src=\"http://x/y.png\">"));
        Assert.Single(ExternalReference().Matches("<a href='//x/'>"));
        Assert.Single(ExternalReference().Matches("background:url(https://x/)"));
        Assert.Empty(ExternalReference().Matches("<p>http://x/ als Text</p>"));
    }
}
