using System.Net;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using DocumentFormat.OpenXml.Packaging;
using DocumentFormat.OpenXml.Validation;
using DocumentFormat.OpenXml.Wordprocessing;
using ItDoku.Core.Model;
using ItDoku.Report;
using ItDoku.Report.Compare;

namespace ItDoku.Tests;

/// <summary>Company template in the document: Word (valid, cover page, header/footer, colors), HTML (colors, escaping) and the
/// path via the ReportWriter.</summary>
public sealed partial class CompanyDocumentTests : IDisposable
{
    private const string Customer = "ZZZ QA Customer template";
    private static readonly DateTimeOffset Date = new(2026, 5, 18, 9, 0, 0, TimeSpan.FromHours(2));
    private readonly string _root = Path.Combine(Path.GetTempPath(), "itdoku-template-doc-" + Guid.NewGuid().ToString("N"));

    public CompanyDocumentTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        if (Directory.Exists(_root)) Directory.Delete(_root, recursive: true);
    }

    // ---------- Test data ----------

    private static readonly byte[] FirmLogo = TestImages.Png(60, 24, 227, 0, 122);
    private static readonly byte[] CustomerLogo = TestImages.Png(40, 40, 30, 120, 200);

    private static CompanyTemplate Full(string color = "#E3007A") => new()
    {
        Name = "ZZZ QA IT Services Ltd",
        Address = "Sample Road 1\n12345 ZZZ QA Town",
        Phone = "0000 000000",
        Email = "contact@example.invalid",
        Web = "https://itservices.example.invalid",
        AccentColor = color,
        Confidentiality = "Confidential – ZZZ QA only",
    };

    private static CollectorOutput Win(string target, string name, string serial) => new()
    {
        Collector = "windows", Target = target, HostName = name + ".zzzqa.example.invalid",
        Data = new JsonObject
        {
            ["os"] = new JsonObject { ["Caption"] = "Microsoft Windows Server 2022 Standard", ["BuildNumber"] = "20348" },
            ["computerSystem"] = new JsonObject { ["DNSHostName"] = name, ["Manufacturer"] = "Contoso", ["Model"] = "QA Server" },
            ["bios"] = new JsonObject { ["SMBIOSBIOSVersion"] = "2.1.0", ["SerialNumber"] = serial },
        },
    };

    private static DocumentModel Doc(DocumentStyle? style = null, byte[]? customerLogo = null)
    {
        var doc = DocumentBuilder.Build(Customer, [Win("192.0.2.10", "zzzqa-srv01", "ZZZQA-SN-1")], Date, [new Target { Address = "192.0.2.10" }]);
        doc.Logo = customerLogo;
        if (style is not null) doc.Style = style;
        return doc;
    }

    private byte[] Word(DocumentModel doc)
    {
        var path = Path.Combine(_root, Guid.NewGuid().ToString("N") + ".docx");
        WordRenderer.Render(doc, path);
        return File.ReadAllBytes(path);
    }

    private static List<string> ValidationErrors(WordprocessingDocument doc) =>
        new OpenXmlValidator().Validate(doc, TestContext.Current.CancellationToken).Select(e => $"{e.Path?.XPath}: {e.Description}").ToList();

    private static WordprocessingDocument Open(byte[] bytes) => WordprocessingDocument.Open(new MemoryStream(bytes), false);

    private static string StyleColor(WordprocessingDocument doc, string styleId) =>
        doc.MainDocumentPart!.StyleDefinitionsPart!.Styles!.Elements<Style>().Single(s => s.StyleId == styleId)
            .StyleRunProperties!.GetFirstChild<Color>()!.Val!.Value!;

    // ---------- Word ----------

    [Fact]
    public void Word_without_template_is_valid_and_keeps_the_previous_colors()
    {
        using var word = Open(Word(Doc()));
        var errors = ValidationErrors(word);
        Assert.True(errors.Count == 0, string.Join(Environment.NewLine, errors.Take(6)));

        Assert.Equal("1F3864", StyleColor(word, "Title"));
        Assert.Equal("1F3864", StyleColor(word, "Heading1"));
        Assert.Equal("2F5496", StyleColor(word, "Heading2"));
        Assert.Equal("2F5496", StyleColor(word, "Heading3"));
        var fills = word.MainDocumentPart!.Document!.Body!.Descendants<Shading>().Select(s => s.Fill?.Value).Distinct().ToList();
        Assert.Equal(["F2F2F2"], fills);

        // Header with customer only, footer without notice but with page numbers; no company details on the cover page.
        var header = Assert.Single(word.MainDocumentPart.HeaderParts).Header!.InnerText;
        Assert.Equal(Customer, header);
        var footer = Assert.Single(word.MainDocumentPart.FooterParts).Footer!;
        Assert.StartsWith("Page ", footer.InnerText.Replace(" PAGE ", "").Replace(" NUMPAGES ", ""), StringComparison.Ordinal);
        Assert.DoesNotContain(word.MainDocumentPart.Document.Body.Descendants<ParagraphStyleId>(), s => s.Val == "CoverCompany" || s.Val == "CoverDetail");
        Assert.DoesNotContain(word.MainDocumentPart.Document.Body.Descendants<DocumentFormat.OpenXml.Drawing.Wordprocessing.DocProperties>(), p => p.Id! == 9001U);
    }

    [Fact]
    public void Word_with_full_template_and_both_logos_is_valid_and_complete()
    {
        var style = new DocumentStyle(Full(), FirmLogo);
        var colors = style.Colors;
        Assert.True(colors.Custom);
        using var word = Open(Word(Doc(style, CustomerLogo)));
        var errors = ValidationErrors(word);
        Assert.True(errors.Count == 0, string.Join(Environment.NewLine, errors.Take(6)));
        var main = word.MainDocumentPart!;
        var body = main.Document!.Body!;

        // Colors in styles.xml and in the table headers; the old default colors are gone.
        Assert.Equal(colors.Title, StyleColor(word, "Title"));
        Assert.Equal(colors.Title, StyleColor(word, "Heading1"));
        Assert.Equal(colors.Heading, StyleColor(word, "Heading2"));
        var stylesXml = main.StyleDefinitionsPart!.Styles!.OuterXml;
        Assert.DoesNotContain("1F3864", stylesXml, StringComparison.Ordinal);
        Assert.DoesNotContain("2F5496", stylesXml, StringComparison.Ordinal);
        var h1Border = main.StyleDefinitionsPart.Styles.Elements<Style>().Single(s => s.StyleId == "Heading1").Descendants<BottomBorder>().Single();
        Assert.Equal(colors.Title, h1Border.Color!.Value);
        Assert.Equal([colors.TableHead], body.Descendants<Shading>().Select(s => s.Fill?.Value).Distinct().ToList());

        // Cover page: two logos in a borderless table, company left (9001), customer right (9000).
        var first = body.ChildElements.First();
        var table = Assert.IsType<Table>(first);
        var cells = table.Descendants<TableCell>().ToList();
        Assert.Equal(2, cells.Count);
        var left = cells[0].Descendants<DocumentFormat.OpenXml.Drawing.Wordprocessing.DocProperties>().Single();
        var right = cells[1].Descendants<DocumentFormat.OpenXml.Drawing.Wordprocessing.DocProperties>().Single();
        Assert.Equal((9001U, "Company logo"), (left.Id!.Value, left.Name!.Value));
        Assert.Equal((9000U, "Logo"), (right.Id!.Value, right.Name!.Value));
        Assert.All(table.GetFirstChild<TableProperties>()!.GetFirstChild<TableBorders>()!.ChildElements,
            b => Assert.Equal(BorderValues.None, ((BorderType)b).Val!.Value));
        Assert.Equal(2, main.ImageParts.Count(p => p.ContentType == "image/png"));

        // Company details on the cover page, address line by line.
        var texts = body.Descendants<Paragraph>().Select(p => p.InnerText).ToList();
        Assert.Contains("ZZZ QA IT Services Ltd", texts);
        Assert.Contains("Sample Road 1", texts);
        Assert.Contains("12345 ZZZ QA Town", texts);
        Assert.Contains("Phone: 0000 000000", texts);
        Assert.Contains("Email: contact@example.invalid", texts);
        Assert.Contains("https://itservices.example.invalid", texts);

        // Table of contents starts on page 2 via PageBreakBefore of its heading; no additional break paragraph (otherwise an empty
        // page). Never at the field itself: Word replaces that paragraph when it updates the field, and the break is lost.
        var toc = body.Descendants<Paragraph>().First(p => p.Descendants<FieldCode>().Any(c => c.Text.Contains("TOC", StringComparison.Ordinal)));
        Assert.Null(toc.ParagraphProperties?.GetFirstChild<PageBreakBefore>());
        var tocHeading = Assert.IsType<Paragraph>(toc.PreviousSibling());
        Assert.Equal("Table of contents", tocHeading.InnerText);
        Assert.NotNull(tocHeading.ParagraphProperties?.GetFirstChild<PageBreakBefore>());
        // Not a heading with an outline level, otherwise the table of contents would list itself.
        Assert.Null(main.StyleDefinitionsPart!.Styles!.Elements<Style>().Single(s => s.StyleId == tocHeading.ParagraphProperties!.ParagraphStyleId!.Val!.Value)
            .StyleParagraphProperties?.OutlineLevel);
        Assert.DoesNotContain(body.Descendants<Break>(), b => b.Type?.Value == BreakValues.Page);

        // Header and footer, cover page without both.
        var section = body.Elements<SectionProperties>().Single();
        Assert.NotNull(section.GetFirstChild<TitlePage>());
        var header = Assert.Single(main.HeaderParts);
        var footer = Assert.Single(main.FooterParts);
        Assert.Equal(main.GetIdOfPart(header), section.Elements<HeaderReference>().Single().Id!.Value);
        Assert.Equal(main.GetIdOfPart(footer), section.Elements<FooterReference>().Single().Id!.Value);
        Assert.Equal("ZZZ QA IT Services Ltd · " + Customer, header.Header!.InnerText);
        Assert.StartsWith("Confidential – ZZZ QA only", footer.Footer!.InnerText, StringComparison.Ordinal);
        var codes = footer.Footer.Descendants<FieldCode>().Select(c => c.Text.Trim()).ToList();
        Assert.Equal(["PAGE", "NUMPAGES"], codes);
        Assert.Equal(2, footer.Footer.Descendants<FieldChar>().Count(c => c.FieldCharType!.Value == FieldCharValues.Begin));
    }

    [Fact]
    public void Word_with_only_one_logo_has_no_logo_table()
    {
        using (var word = Open(Word(Doc(customerLogo: CustomerLogo))))
        {
            var errors = ValidationErrors(word);
            Assert.True(errors.Count == 0, string.Join(Environment.NewLine, errors.Take(6)));
            var first = Assert.IsType<Paragraph>(word.MainDocumentPart!.Document!.Body!.ChildElements.First());
            Assert.Equal(9000U, first.Descendants<DocumentFormat.OpenXml.Drawing.Wordprocessing.DocProperties>().Single().Id!.Value);
        }
        using (var word = Open(Word(Doc(new DocumentStyle(new CompanyTemplate { Name = "ZZZ QA Company" }, FirmLogo)))))
        {
            var errors = ValidationErrors(word);
            Assert.True(errors.Count == 0, string.Join(Environment.NewLine, errors.Take(6)));
            var first = Assert.IsType<Paragraph>(word.MainDocumentPart!.Document!.Body!.ChildElements.First());
            Assert.Equal(9001U, first.Descendants<DocumentFormat.OpenXml.Drawing.Wordprocessing.DocProperties>().Single().Id!.Value);
            // Name only, no color: colors as before.
            Assert.Equal("1F3864", StyleColor(word, "Title"));
        }
    }

    [Fact]
    public void Word_cleans_control_characters_from_template_texts()
    {
        var company = Full();
        company.Name = "ZZZ QA\u0001 Company";
        company.Confidentiality = "Confidential\u0007";
        using var word = Open(Word(Doc(new DocumentStyle(company))));
        var errors = ValidationErrors(word);
        Assert.True(errors.Count == 0, string.Join(Environment.NewLine, errors.Take(6)));
        Assert.DoesNotContain('\u0001', word.MainDocumentPart!.HeaderParts.Single().Header!.InnerText);
        Assert.DoesNotContain('\u0007', word.MainDocumentPart.FooterParts.Single().Footer!.InnerText);
    }

    // ---------- Compact (change report) ----------

    private static bool HasToc(Body body) =>
        body.Descendants<FieldCode>().Any(c => c.Text.Contains("TOC", StringComparison.Ordinal));

    private static bool HasCoverSpacing(Body body) =>
        body.Elements<Paragraph>().Any(p => p.ParagraphProperties?.SpacingBetweenLines?.Before?.Value is "2400" or "3600");

    private static bool Heading1BreaksPage(WordprocessingDocument word) =>
        word.MainDocumentPart!.StyleDefinitionsPart!.Styles!.Elements<Style>().Single(s => s.StyleId == "Heading1")
            .StyleParagraphProperties!.GetFirstChild<PageBreakBefore>()?.Val?.Value ?? false;

    [Fact]
    public void Compact_word_has_no_cover_no_toc_and_no_page_break_before_chapters()
    {
        var style = new DocumentStyle(Full(), FirmLogo);
        var doc = Doc(style, CustomerLogo);
        doc.Compact = true;
        using var word = Open(Word(doc));
        var errors = ValidationErrors(word);
        Assert.True(errors.Count == 0, string.Join(Environment.NewLine, errors.Take(6)));
        var main = word.MainDocumentPart!;
        var body = main.Document!.Body!;

        var section = body.Elements<SectionProperties>().Single();
        Assert.Null(section.GetFirstChild<TitlePage>());
        Assert.False(HasToc(body));
        Assert.False(HasCoverSpacing(body));
        Assert.False(Heading1BreaksPage(word));
        Assert.DoesNotContain(body.Descendants<ParagraphStyleId>(), s => s.Val == "CoverCompany" || s.Val == "CoverDetail");
        // Without a table of contents no "update fields" prompt on opening.
        Assert.Null(main.DocumentSettingsPart!.Settings!.GetFirstChild<UpdateFieldsOnOpen>());

        // Title, customer and date are at the top; header and footer (with notice) and colors as in the main document.
        var first = Assert.IsType<Paragraph>(body.ChildElements.First());
        Assert.Equal("Title", first.ParagraphProperties?.ParagraphStyleId?.Val?.Value);
        Assert.Equal(doc.Title, first.InnerText);
        Assert.Contains($"Customer: {Customer} · As of: {Date.ToLocalTime():yyyy-MM-dd}", body.Elements<Paragraph>().Select(p => p.InnerText));
        var header = Assert.Single(main.HeaderParts);
        var footer = Assert.Single(main.FooterParts);
        Assert.Equal(main.GetIdOfPart(header), section.Elements<HeaderReference>().Single().Id!.Value);
        Assert.Equal(main.GetIdOfPart(footer), section.Elements<FooterReference>().Single().Id!.Value);
        Assert.Equal("ZZZ QA IT Services Ltd · " + Customer, header.Header!.InnerText);
        Assert.StartsWith("Confidential – ZZZ QA only", footer.Footer!.InnerText, StringComparison.Ordinal);
        Assert.Equal(style.Colors.Title, StyleColor(word, "Title"));
        Assert.Equal(style.Colors.Title, StyleColor(word, "Heading1"));
        // Chapters still exist (only without page breaks).
        Assert.Contains(body.Descendants<ParagraphStyleId>(), s => s.Val == "Heading1");
    }

    [Fact]
    public void Not_compact_word_keeps_cover_toc_and_page_breaks()
    {
        // Counter-check to the compact document: the same model without Compact (default) as before.
        var doc = Doc(new DocumentStyle(Full(), FirmLogo), CustomerLogo);
        Assert.False(doc.Compact);
        using var word = Open(Word(doc));
        var errors = ValidationErrors(word);
        Assert.True(errors.Count == 0, string.Join(Environment.NewLine, errors.Take(6)));
        var body = word.MainDocumentPart!.Document!.Body!;
        Assert.NotNull(body.Elements<SectionProperties>().Single().GetFirstChild<TitlePage>());
        Assert.True(HasToc(body));
        Assert.True(HasCoverSpacing(body));
        Assert.True(Heading1BreaksPage(word));
        Assert.Contains(body.Descendants<ParagraphStyleId>(), s => s.Val == "CoverCompany");
        Assert.True(word.MainDocumentPart!.DocumentSettingsPart!.Settings!.GetFirstChild<UpdateFieldsOnOpen>()!.Val!.Value);

        // Even without a template: compact is valid and without cover page, not compact has one.
        var plain = Doc();
        plain.Compact = true;
        using (var compact = Open(Word(plain)))
        {
            var e = ValidationErrors(compact);
            Assert.True(e.Count == 0, string.Join(Environment.NewLine, e.Take(6)));
            Assert.Null(compact.MainDocumentPart!.Document!.Body!.Elements<SectionProperties>().Single().GetFirstChild<TitlePage>());
            Assert.False(HasToc(compact.MainDocumentPart.Document.Body));
        }
        using (var full = Open(Word(Doc())))
            Assert.NotNull(full.MainDocumentPart!.Document!.Body!.Elements<SectionProperties>().Single().GetFirstChild<TitlePage>());
    }

    // ---------- HTML ----------

    [Fact]
    public void Html_sets_the_template_colors_as_css_variables_only_with_an_own_color()
    {
        var style = new DocumentStyle(Full());
        var c = style.Colors;
        var html = HtmlRenderer.Render(Doc(style));
        Assert.Contains($"--title:#{c.Title}", html, StringComparison.Ordinal);
        Assert.Contains($"--heading:#{c.Heading}", html, StringComparison.Ordinal);
        Assert.Contains($"--accent:#{c.HtmlAccent}", html, StringComparison.Ordinal);
        Assert.Contains($"--head:#{c.TableHead}", html, StringComparison.Ordinal);

        // Counter-check without color: no override, none of the accent colors.
        var plain = HtmlRenderer.Render(Doc());
        Assert.DoesNotContain(c.Title, plain, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(":root { --title:", plain, StringComparison.Ordinal);
        Assert.DoesNotContain("--title:#", plain, StringComparison.Ordinal);
        Assert.Equal(1, Regex.Count(plain, ":root"));
        // Without a template, headings and rule follow the text color as before the company template.
        Assert.Contains("--title:var(--fg); --heading:var(--fg); --rule:var(--fg)", plain, StringComparison.Ordinal);
    }

    private const string Hostile = "</style><script>alert(\"x\")</script>'\"\\ & <b>";

    [Fact]
    public void Html_masks_the_confidentiality_note_in_css_and_escapes_company_texts()
    {
        var company = Full();
        company.Confidentiality = Hostile;
        company.Name = "<b>ZZZ QA & Co</b>";
        company.Address = "Line <1>\nLine \"2\"";
        var doc = Doc(new DocumentStyle(company, FirmLogo), CustomerLogo);
        Assert.Empty(doc.Figures()); // otherwise the map script would legitimately be in the document
        var raw = HtmlRenderer.Render(doc);

        // In the raw text: exactly one </style>, no script, no unescaped markup from the details.
        Assert.Equal(1, Regex.Count(raw, "</style>", RegexOptions.IgnoreCase));
        Assert.DoesNotContain("<script", raw, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("<b>", raw, StringComparison.Ordinal);
        Assert.DoesNotContain("<1>", raw, StringComparison.Ordinal);
        // In the style block as a CSS escape (\3C for "<", \22 for '"').
        var css = raw[..raw.IndexOf("</style>", StringComparison.Ordinal)];
        Assert.Contains("@bottom-left", css, StringComparison.Ordinal);
        Assert.Contains("\\3C ", css, StringComparison.Ordinal);
        Assert.Contains("\\22 ", css, StringComparison.Ordinal);
        Assert.DoesNotContain("alert(", css, StringComparison.Ordinal);

        // Positive control: decoded, the texts are visibly in the document.
        var decoded = WebUtility.HtmlDecode(raw);
        Assert.Contains("<b>ZZZ QA & Co</b>", decoded, StringComparison.Ordinal);
        Assert.Contains("Line <1>", decoded, StringComparison.Ordinal);
        var footer = Regex.Match(raw, "<footer class=\"doc\">(.*?)</footer>").Groups[1].Value;
        Assert.Equal(Hostile + " · <b>ZZZ QA & Co</b>", WebUtility.HtmlDecode(footer));
        // Logos: company with its own class, customer as before.
        Assert.Contains("class=\"logo company\" alt=\"Company logo\"", raw, StringComparison.Ordinal);
        Assert.Contains("class=\"logo\" alt=\"Logo\"", raw, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("Confidential", "\"Confidential\"")]
    [InlineData("a\"b", "\"a\\22 b\"")]
    [InlineData("x\ny", "\"x\\A y\"")]
    [InlineData("</style>", "\"\\3C \\2F style\\3E \"")]
    [InlineData("Größe 1", "\"Größe 1\"")] // non-ASCII letters must pass unescaped
    [InlineData("\\", "\"\\5C \"")]
    public void CssString_escapes_everything_but_letters_digits_and_spaces(string input, string expected) =>
        Assert.Equal(expected, HtmlRenderer.CssString(input));

    [Fact]
    public void Html_without_template_has_no_company_block_and_no_footer()
    {
        var raw = HtmlRenderer.Render(Doc());
        Assert.DoesNotContain("<footer class=\"doc\">", raw, StringComparison.Ordinal);
        Assert.DoesNotContain("<div class=\"company\">", raw, StringComparison.Ordinal);
        Assert.DoesNotContain("@bottom-left", raw, StringComparison.Ordinal);
        // Counter-check: a page number when printing always exists.
        Assert.Contains("counter(pages)", raw, StringComparison.Ordinal);
    }
}
