using System.IO.Compression;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using DocumentFormat.OpenXml.Packaging;
using ItDoku.Core.Model;
using ItDoku.Report;

namespace ItDoku.Tests;

/// <summary>
/// Logos with metadata in the finished document. HTML embeds images as Base64, Word compresses its parts: a text search in the
/// files would never find the marker. So the images are unpacked and decoded, and a counter-check shows that the same search
/// finds the marker if the logo goes into the document without cleaning.
/// </summary>
public sealed partial class ImageMetadataTests
{
    private static readonly Regex DataImage = new("src=\"data:image/(?:png|jpeg);base64,([A-Za-z0-9+/=]+)\"", RegexOptions.CultureInvariant);

    /// <summary>All embedded images of an HTML file, decoded.</summary>
    private static List<byte[]> HtmlImages(string html) =>
        DataImage.Matches(File.ReadAllText(html)).Select(m => Convert.FromBase64String(m.Groups[1].Value)).ToList();

    /// <summary>All parts of a DOCX file, unzipped.</summary>
    private static List<byte[]> DocxParts(string docx)
    {
        using var zip = ZipFile.OpenRead(docx);
        return zip.Entries.Select(e =>
        {
            using var s = e.Open();
            using var m = new MemoryStream();
            s.CopyTo(m);
            return m.ToArray();
        }).ToList();
    }

    private static List<uint> DrawingIds(string docx)
    {
        using var word = WordprocessingDocument.Open(docx, false);
        return word.MainDocumentPart!.Document!.Body!.Descendants<DocumentFormat.OpenXml.Drawing.Wordprocessing.DocProperties>()
            .Select(p => p.Id!.Value).ToList();
    }

    private static CollectorOutput Win() => new()
    {
        Collector = "windows", Target = "192.0.2.10", HostName = "zzzqa-srv01.zzzqa.example.invalid",
        Data = new JsonObject
        {
            ["os"] = new JsonObject { ["Caption"] = "Microsoft Windows Server 2022 Standard", ["BuildNumber"] = "20348" },
            ["computerSystem"] = new JsonObject { ["DNSHostName"] = "zzzqa-srv01", ["Manufacturer"] = "Contoso", ["Model"] = "QA Server" },
            ["bios"] = new JsonObject { ["SMBIOSBIOSVersion"] = "2.1.0", ["SerialNumber"] = "ZZZQA-SN-1" },
        },
    };

    private string NewRun()
    {
        using var store = RunStore.Create(_root, Customer, Date);
        store.WriteJson("run.json", new RunInfo(Customer, Date));
        store.WriteJson("targets.json", new[] { new Target { Address = "192.0.2.10" } });
        store.WriteRaw(Win());
        return store.Directory;
    }

    [Fact]
    public void Detection_finds_the_metadata_when_logos_go_into_the_document_unstripped()
    {
        // Counter-check of the test method: without going through ReadLogo the markers are in the images of both formats.
        var doc = DocumentBuilder.Build(Customer, [Win()], Date, [new Target { Address = "192.0.2.10" }]);
        doc.Logo = [.. JpegWithMetadata(), .. Trailing];
        doc.Style = new DocumentStyle(new CompanyTemplate { Name = "ZZZ QA Company" }, [.. PngWithMetadata(), .. Trailing]);
        var html = Path.Combine(_root, "raw.html");
        var docx = Path.Combine(_root, "raw.docx");
        File.WriteAllText(html, HtmlRenderer.Render(doc));
        WordRenderer.Render(doc, docx);

        Assert.Contains(HtmlImages(html), i => Contains(i, Secret + "-EXIF"));
        Assert.Contains(HtmlImages(html), i => Contains(i, Secret + "-PNG-Author"));
        Assert.Contains(DocxParts(docx), p => Contains(p, Secret + "-EXIF"));
        Assert.Contains(DocxParts(docx), p => Contains(p, Secret + "-PNG-Author"));
        // And a plain text search in the files would not find them (hence the unpacking).
        Assert.DoesNotContain(Secret, File.ReadAllText(html), StringComparison.Ordinal);
    }

    [Fact]
    public void Document_with_logos_carrying_exif_and_text_chunks_contains_none_of_it()
    {
        // Previously adopted logos (from before cleaning on import): unchanged on disk, with metadata.
        var customerDir = RunStore.CustomerDirectory(_root, Customer);
        Directory.CreateDirectory(customerDir);
        byte[] rawJpeg = [.. JpegWithMetadata(), .. Trailing];
        byte[] rawPng = [.. PngWithMetadata(), .. Trailing];
        File.WriteAllBytes(Path.Combine(customerDir, "logo.jpg"), rawJpeg);
        File.WriteAllBytes(Path.Combine(_root, "company-logo.png"), rawPng);
        CompanyTemplates.Update(_root, t => { t.Name = "ZZZ QA Company"; t.Logo = "company-logo.png"; });
        CustomerRedactions.Update(_root, Customer, r => r.Logo = "logo.jpg");
        Assert.True(Contains(File.ReadAllBytes(Path.Combine(customerDir, "logo.jpg")), Secret + "-EXIF"));
        Assert.True(Contains(File.ReadAllBytes(Path.Combine(_root, "company-logo.png")), Secret + "-PNG-Author"));

        var run = NewRun();
        var files = ReportWriter.WriteWithCustomerRedaction(run, Customer, Date);
        AssertClean(files.Html, files.Word);

        // Rewriting from the copies in the run folder (ReadCopyLogo, ReadLogo of the run): an old copy with metadata also goes
        // into the document cleaned.
        File.WriteAllBytes(Path.Combine(run, "logo.jpg"), rawJpeg);
        File.WriteAllBytes(Path.Combine(run, "template-logo.png"), rawPng);
        Assert.True(Contains(File.ReadAllBytes(Path.Combine(run, "logo.jpg")), Secret + "-EXIF"));
        var rewrite = ReportWriter.WriteAll(run, Customer, Date);
        AssertClean(rewrite.Html, rewrite.Word);
    }

    private static void AssertClean(string html, string docx)
    {
        // Both logos really are in the document (otherwise "no marker" would be worthless), and cleaned.
        var raw = File.ReadAllText(html);
        Assert.Contains("class=\"logo company\"", raw, StringComparison.Ordinal);
        Assert.Contains("class=\"logo\"", raw, StringComparison.Ordinal);
        var images = HtmlImages(html);
        Assert.Equal(2, images.Count);
        Assert.Contains(images, i => i.SequenceEqual(PngExpected()));
        Assert.Contains(images, i => i.SequenceEqual(JpegExpected()));
        Assert.DoesNotContain(images, i => Contains(i, Secret));

        var ids = DrawingIds(docx);
        Assert.Contains(9000U, ids);
        Assert.Contains(9001U, ids);
        var parts = DocxParts(docx);
        Assert.Contains(parts, p => p.SequenceEqual(PngExpected()));
        Assert.Contains(parts, p => p.SequenceEqual(JpegExpected()));
        Assert.DoesNotContain(parts, p => Contains(p, Secret));
    }
}
