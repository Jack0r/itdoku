using System.Net;
using DocumentFormat.OpenXml.Packaging;
using ItDoku.Core.Model;
using ItDoku.Report;
using ItDoku.Report.Compare;

namespace ItDoku.Tests;

/// <summary>Company template via the ReportWriter: global and per customer, copy in the run folder, rewriting, error cases,
/// change report.</summary>
public sealed partial class CompanyDocumentTests
{
    private static readonly byte[] CustomerFirmLogo = TestImages.Png(30, 30, 0, 160, 80);

    private string CustomerDir => RunStore.CustomerDirectory(_root, Customer);

    private string NewRun(DateTimeOffset start)
    {
        using var store = RunStore.Create(_root, Customer, start);
        store.WriteJson("run.json", new RunInfo(Customer, start));
        store.WriteJson("targets.json", new[] { new Target { Address = "192.0.2.10" } });
        store.WriteRaw(Win("192.0.2.10", "zzzqa-srv01", "ZZZQA-SN-1"));
        return store.Directory;
    }

    /// <summary>Global template in the output folder (with company logo) and an override of the customer (name,
    /// color).</summary>
    private void GlobalAndOverride()
    {
        var logo = CompanyTemplates.ImportLogo(_root, FirmLogo);
        CompanyTemplates.Update(_root, t =>
        {
            t.Name = "ZZZ QA Company global";
            t.Phone = "0000 111111";
            t.AccentColor = "#1F7A3D";
            t.Confidentiality = "ZZZ QA global confidential";
            t.Logo = logo;
        });
        CustomerRedactions.Update(_root, Customer, r => r.Company = new CompanyTemplate { Name = "ZZZ QA Company override", AccentColor = "#E3007A" });
    }

    private static string Text(string html) => WebUtility.HtmlDecode(File.ReadAllText(html));

    private static string HeaderText(string docx)
    {
        using var word = WordprocessingDocument.Open(docx, false);
        return word.MainDocumentPart!.HeaderParts.Single().Header!.InnerText;
    }

    private static string Title(string color) => AccentColors.From(color).Title;

    [Fact]
    public void Customer_values_win_field_by_field_and_the_run_keeps_a_copy()
    {
        GlobalAndOverride();
        var run = NewRun(Date);
        var files = ReportWriter.WriteWithCustomerRedaction(run, Customer, Date);
        Assert.Null(files.RedactionNote);

        var html = Text(files.Html);
        Assert.Contains("ZZZ QA Company override", html, StringComparison.Ordinal);
        Assert.DoesNotContain("ZZZ QA Company global", html, StringComparison.Ordinal);
        // Fields not overridden: global.
        Assert.Contains("Phone: 0000 111111", html, StringComparison.Ordinal);
        Assert.Contains("ZZZ QA global confidential", html, StringComparison.Ordinal);
        Assert.Contains($"--title:#{Title("#E3007A")}", html, StringComparison.Ordinal);
        Assert.DoesNotContain($"--title:#{Title("#1F7A3D")}", html, StringComparison.Ordinal);
        Assert.Contains(Convert.ToBase64String(FirmLogo), html, StringComparison.Ordinal);
        Assert.Equal("ZZZ QA Company override · " + Customer, HeaderText(files.Word));

        // Copy in the run folder under its own name; there is no company.json there.
        var copy = CompanyTemplates.LoadCopy(run)!;
        Assert.Equal("ZZZ QA Company override", copy.Name);
        Assert.Equal("0000 111111", copy.Phone);
        Assert.Equal("#E3007A", copy.AccentColor);
        Assert.Equal(FirmLogo, CompanyTemplates.ReadCopyLogo(run));
        Assert.False(File.Exists(CompanyTemplates.PathIn(run)));
    }

    [Fact]
    public void Without_customer_override_the_global_template_applies()
    {
        GlobalAndOverride();
        CustomerRedactions.Update(_root, Customer, r => r.Company = null);
        var files = ReportWriter.WriteWithCustomerRedaction(NewRun(Date), Customer, Date);
        var html = Text(files.Html);
        Assert.Contains("ZZZ QA Company global", html, StringComparison.Ordinal);
        Assert.Contains($"--title:#{Title("#1F7A3D")}", html, StringComparison.Ordinal);
        Assert.Equal("ZZZ QA Company global · " + Customer, HeaderText(files.Word));
    }

    [Fact]
    public void The_customer_firm_logo_wins_over_the_global_one_only_when_registered()
    {
        GlobalAndOverride();
        var run = NewRun(Date);
        // Lies only in the customer folder but is not entered: the global one applies.
        var name = CompanyTemplates.ImportLogo(CustomerDir, CustomerFirmLogo);
        ReportWriter.WriteWithCustomerRedaction(run, Customer, Date);
        Assert.Equal(FirmLogo, CompanyTemplates.ReadCopyLogo(run));

        CustomerRedactions.Update(_root, Customer, r => r.Company!.Logo = name);
        var files = ReportWriter.WriteWithCustomerRedaction(run, Customer, Date);
        Assert.Equal(CustomerFirmLogo, CompanyTemplates.ReadCopyLogo(run));
        var html = Text(files.Html);
        Assert.Contains(Convert.ToBase64String(CustomerFirmLogo), html, StringComparison.Ordinal);
        Assert.DoesNotContain(Convert.ToBase64String(FirmLogo), html, StringComparison.Ordinal);
    }

    [Fact]
    public void LoadStyle_is_null_without_any_template_and_merges_otherwise()
    {
        Directory.CreateDirectory(CustomerDir);
        Assert.Null(ReportWriter.LoadStyle(CustomerDir, null));
        Assert.Null(ReportWriter.LoadStyle(CustomerDir, new CustomerRedaction { Customer = Customer }));

        var own = new CustomerRedaction { Customer = Customer, Company = new CompanyTemplate { Phone = "0000 222" } };
        var style = ReportWriter.LoadStyle(CustomerDir, own)!;
        Assert.Equal("0000 222", style.Company.Phone);
        Assert.Null(style.CompanyLogo);

        GlobalAndOverride();
        style = ReportWriter.LoadStyle(CustomerDir, own)!;
        Assert.Equal("0000 222", style.Company.Phone);
        Assert.Equal("ZZZ QA Company global", style.Company.Name);
        Assert.Equal(FirmLogo, style.CompanyLogo);
    }

    [Fact]
    public void A_rewrite_shows_the_same_document_even_after_the_global_template_changed()
    {
        GlobalAndOverride();
        var run = NewRun(Date);
        var first = ReportWriter.WriteWithCustomerRedaction(run, Customer, Date);
        var before = Text(first.Html);

        CompanyTemplates.Update(_root, t => { t.Phone = "0000 999999"; t.Confidentiality = "ZZZ QA new confidential"; });
        var rewrite = ReportWriter.WriteAll(run, Customer, Date);
        Assert.Null(rewrite.RedactionNote);
        var after = Text(rewrite.Html);
        Assert.Equal(before, after);
        Assert.Contains("0000 111111", after, StringComparison.Ordinal);

        // Counter-check: rewritten with the customer's template, the new global values apply.
        var fresh = Text(ReportWriter.WriteWithCustomerRedaction(run, Customer, Date).Html);
        Assert.Contains("0000 999999", fresh, StringComparison.Ordinal);
        Assert.Contains("ZZZ QA new confidential", fresh, StringComparison.Ordinal);
        Assert.Contains("ZZZ QA Company override", fresh, StringComparison.Ordinal);
    }

    [Fact]
    public void An_unreadable_global_template_keeps_the_copy_of_the_run()
    {
        GlobalAndOverride();
        var run = NewRun(Date);
        ReportWriter.WriteWithCustomerRedaction(run, Customer, Date);
        var copy = File.ReadAllBytes(Path.Combine(run, CompanyTemplates.CopyFileName));

        File.WriteAllText(CompanyTemplates.PathIn(_root), "{ broken");
        var files = ReportWriter.WriteWithCustomerRedaction(run, Customer, Date);
        Assert.Contains("the one last applied to this run is used", files.RedactionNote, StringComparison.Ordinal);
        Assert.True(File.Exists(files.Word));
        Assert.Contains("ZZZ QA Company override", Text(files.Html), StringComparison.Ordinal);
        Assert.Equal(copy, File.ReadAllBytes(Path.Combine(run, CompanyTemplates.CopyFileName)));
        Assert.Equal("{ broken", File.ReadAllText(CompanyTemplates.PathIn(_root)));

        // Counter-check: a run without a copy is created without a template, and the note says so.
        var other = NewRun(Date.AddHours(1));
        files = ReportWriter.WriteWithCustomerRedaction(other, Customer, Date.AddHours(1));
        Assert.Contains("the document is written without a company template", files.RedactionNote, StringComparison.Ordinal);
        Assert.DoesNotContain("last applied", files.RedactionNote, StringComparison.Ordinal);
        Assert.True(File.Exists(files.Word));
        Assert.DoesNotContain("<div class=\"company\">", File.ReadAllText(files.Html), StringComparison.Ordinal);
    }

    [Fact]
    public void An_unreadable_copy_in_the_run_gives_a_note_and_a_document_without_template()
    {
        GlobalAndOverride();
        var run = NewRun(Date);
        ReportWriter.WriteWithCustomerRedaction(run, Customer, Date);
        File.WriteAllText(Path.Combine(run, CompanyTemplates.CopyFileName), "{ broken");

        var files = ReportWriter.WriteAll(run, Customer, Date);
        Assert.Contains("company template in the run folder", files.RedactionNote, StringComparison.Ordinal);
        Assert.True(File.Exists(files.Word));
        var html = Text(files.Html);
        Assert.DoesNotContain("ZZZ QA Company override", html, StringComparison.Ordinal);
        Assert.DoesNotContain($"--title:#{Title("#E3007A")}", html, StringComparison.Ordinal);
    }

    [Fact]
    public void Without_any_template_the_copy_stays_but_an_active_empty_template_removes_it()
    {
        GlobalAndOverride();
        var run = NewRun(Date);
        ReportWriter.WriteWithCustomerRedaction(run, Customer, Date);
        // Foreign company.json in the run folder: must never be touched.
        File.WriteAllText(CompanyTemplates.PathIn(run), """{ "Name": "ZZZ QA foreign" }""");

        // Global template and override gone (e.g. run moved to another output folder): the copy still applies.
        File.Delete(CompanyTemplates.PathIn(_root));
        CompanyTemplates.RemoveLogos(_root);
        CustomerRedactions.Update(_root, Customer, r => r.Company = null);
        var files = ReportWriter.WriteWithCustomerRedaction(run, Customer, Date);
        Assert.NotNull(CompanyTemplates.LoadCopy(run));
        Assert.Contains("ZZZ QA Company override", Text(files.Html), StringComparison.Ordinal);

        // Actively pass an empty template: copy and copy logo gone, document without template.
        files = ReportWriter.WriteAll(run, Customer, Date, style: DocumentStyle.Default);
        Assert.Null(CompanyTemplates.LoadCopy(run));
        Assert.Null(CompanyTemplates.ReadCopyLogo(run));
        Assert.DoesNotContain(CompanyTemplates.CopyLogoNames, n => File.Exists(Path.Combine(run, n)));
        Assert.DoesNotContain("ZZZ QA Company override", Text(files.Html), StringComparison.Ordinal);
        Assert.Equal("""{ "Name": "ZZZ QA foreign" }""", File.ReadAllText(CompanyTemplates.PathIn(run)));
        // And a later rewrite stays without a template.
        Assert.DoesNotContain("ZZZ QA Company override", Text(ReportWriter.WriteAll(run, Customer, Date).Html), StringComparison.Ordinal);
    }

    [Fact]
    public void A_moved_run_without_global_template_keeps_its_copy_byte_for_byte()
    {
        // The copy is created with a template; afterwards there is no company.json in the grandparent folder and no company details for the customer.
        GlobalAndOverride();
        var run = NewRun(Date);
        ReportWriter.WriteWithCustomerRedaction(run, Customer, Date);
        File.Delete(CompanyTemplates.PathIn(_root));
        CompanyTemplates.RemoveLogos(_root);
        CustomerRedactions.Update(_root, Customer, r => r.Company = null);
        var copyPath = Path.Combine(run, CompanyTemplates.CopyFileName);
        var copy = File.ReadAllBytes(copyPath);
        var logo = CompanyTemplates.ReadCopyLogo(run);
        Assert.NotNull(logo);

        var files = ReportWriter.WriteWithCustomerRedaction(run, Customer, Date);
        Assert.Null(files.RedactionNote);
        Assert.Equal(copy, File.ReadAllBytes(copyPath));
        Assert.Equal(logo, CompanyTemplates.ReadCopyLogo(run));
        Assert.Contains($"--title:#{Title("#E3007A")}", File.ReadAllText(files.Html), StringComparison.Ordinal);
        using (var word = WordprocessingDocument.Open(files.Word, false))
            Assert.Equal(Title("#E3007A"), StyleColor(word, "Title"));
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("""{ "Version": 1, "Name": "", "AccentColor": "  " }""")]
    public void An_existing_but_empty_global_template_removes_the_copy(string company)
    {
        GlobalAndOverride();
        var run = NewRun(Date);
        ReportWriter.WriteWithCustomerRedaction(run, Customer, Date);
        Assert.NotNull(CompanyTemplates.LoadCopy(run));
        CompanyTemplates.RemoveLogos(_root);
        CustomerRedactions.Update(_root, Customer, r => r.Company = null);
        File.WriteAllText(CompanyTemplates.PathIn(_root), company);

        var files = ReportWriter.WriteWithCustomerRedaction(run, Customer, Date);
        Assert.Null(files.RedactionNote);
        Assert.Null(CompanyTemplates.LoadCopy(run));
        Assert.DoesNotContain(CompanyTemplates.CopyLogoNames, n => File.Exists(Path.Combine(run, n)));
        var html = File.ReadAllText(files.Html);
        Assert.DoesNotContain(":root { --title:", html, StringComparison.Ordinal);
        Assert.DoesNotContain("ZZZ QA Company", html, StringComparison.Ordinal);
        Assert.Equal(company, File.ReadAllText(CompanyTemplates.PathIn(_root)));
    }

    [Fact]
    public void Writing_into_the_output_or_customer_folder_never_touches_company_json_or_company_logos()
    {
        GlobalAndOverride();
        CompanyTemplates.ImportLogo(CustomerDir, CustomerFirmLogo);
        File.WriteAllText(CompanyTemplates.PathIn(CustomerDir), """{ "Name": "ZZZ QA in customer folder" }""");
        var snapshot = new[] { _root, CustomerDir }
            .SelectMany(d => CompanyTemplates.LogoNames.Append(CompanyTemplate.FileName).Select(n => Path.Combine(d, n)))
            .Where(File.Exists).ToDictionary(p => p, File.ReadAllBytes);
        Assert.Equal(4, snapshot.Count);
        // The customer's document edits (file and customer logo) are also there: writing must not change them either.
        CustomerRedactions.Update(_root, Customer, r => r.Logo = CustomerRedactions.ImportLogo(_root, Customer, CustomerLogo));
        var redactionFiles = new[] { CustomerRedactions.PathIn(CustomerDir), Path.Combine(CustomerDir, "logo.png") }
            .ToDictionary(p => p, File.ReadAllBytes);
        var style = new DocumentStyle(Full(), FirmLogo);

        foreach (var dir in new[] { _root, CustomerDir })
        {
            // With a template, with an empty template (removes the copy) and without (reads the copy).
            ReportWriter.WriteAll(dir, Customer, Date, writeDrawIo: false, style: style);
            Assert.NotNull(CompanyTemplates.LoadCopy(dir)); // Positive control: it really was written there
            ReportWriter.WriteAll(dir, Customer, Date, writeDrawIo: false, style: DocumentStyle.Default);
            Assert.Null(CompanyTemplates.LoadCopy(dir));
            ReportWriter.WriteAll(dir, Customer, Date, writeDrawIo: false);
        }
        ReportWriter.WriteWithCustomerRedaction(CustomerDir, Customer, Date, writeDrawIo: false, customerDirectory: CustomerDir);

        foreach (var (path, bytes) in snapshot) Assert.Equal(bytes, File.ReadAllBytes(path));
        foreach (var (path, bytes) in redactionFiles)
            Assert.True(File.Exists(path) && bytes.SequenceEqual(File.ReadAllBytes(path)), $"Customer document edits changed: {path}");
    }

    [Fact]
    public void The_comparison_report_uses_the_template_of_the_newer_run()
    {
        GlobalAndOverride();
        var old = NewRun(Date.AddDays(-7));
        var run = NewRun(Date);
        ReportWriter.WriteWithCustomerRedaction(run, Customer, Date);
        var ct = TestContext.Current.CancellationToken;

        var files = CompareWriter.Write(old, run, ct);
        var title = Title("#E3007A");
        Assert.Contains($"--title:#{title}", File.ReadAllText(files.Html), StringComparison.Ordinal);
        using (var word = WordprocessingDocument.Open(files.Word, false))
        {
            var errors = ValidationErrors(word);
            Assert.True(errors.Count == 0, string.Join(Environment.NewLine, errors.Take(6)));
            Assert.Equal(title, StyleColor(word, "Title"));
            Assert.Equal("ZZZ QA Company override · " + Customer, word.MainDocumentPart!.HeaderParts.Single().Header!.InnerText);
        }

        // Counter-check: a newer run without a copy yields the previous colors.
        var older = NewRun(Date.AddDays(-14));
        var plain = NewRun(Date.AddDays(-10));
        ReportWriter.WriteAll(plain, Customer, Date.AddDays(-10));
        files = CompareWriter.Write(older, plain, ct);
        Assert.DoesNotContain(title, File.ReadAllText(files.Html), StringComparison.OrdinalIgnoreCase);
        using (var word = WordprocessingDocument.Open(files.Word, false))
            Assert.Equal("1F3864", StyleColor(word, "Title"));
    }

    // ---------- Check boxes per customer ----------

    [Fact]
    public void LoadStyle_drops_every_firm_logo_when_the_customer_checks_no_logo()
    {
        GlobalAndOverride();
        var own = CompanyTemplates.ImportLogo(CustomerDir, CustomerFirmLogo);
        var redaction = new CustomerRedaction
        {
            Customer = Customer, Company = new CompanyTemplate { Name = "ZZZ QA Company override", Logo = own, NoLogo = true },
        };
        var style = ReportWriter.LoadStyle(CustomerDir, redaction)!;
        Assert.Null(style.CompanyLogo);
        // The other details still apply.
        Assert.Equal("ZZZ QA Company override", style.Company.Name);
        Assert.Equal("0000 111111", style.Company.Phone);

        // Even without its own logo: the global one is dropped.
        redaction.Company = new CompanyTemplate { NoLogo = true };
        Assert.Null(ReportWriter.LoadStyle(CustomerDir, redaction)!.CompanyLogo);

        // Counter-checks: without the check box its own, without its own the global one.
        redaction.Company = new CompanyTemplate { Name = "ZZZ QA Company override", Logo = own };
        Assert.Equal(CustomerFirmLogo, ReportWriter.LoadStyle(CustomerDir, redaction)!.CompanyLogo);
        redaction.Company = new CompanyTemplate { Name = "ZZZ QA Company override" };
        Assert.Equal(FirmLogo, ReportWriter.LoadStyle(CustomerDir, redaction)!.CompanyLogo);
    }

    [Fact]
    public void A_no_logo_flag_in_the_global_template_is_ignored()
    {
        // Per customer only: entered by hand in company.json, it suppresses nothing.
        GlobalAndOverride();
        var json = File.ReadAllText(CompanyTemplates.PathIn(_root));
        File.WriteAllText(CompanyTemplates.PathIn(_root), json.Replace("\"Name\":", "\"NoLogo\": true, \"Name\":", StringComparison.Ordinal));
        Assert.True(CompanyTemplates.LoadFrom(_root)!.NoLogo);
        var style = ReportWriter.LoadStyle(CustomerDir, new CustomerRedaction { Customer = Customer })!;
        Assert.Equal(FirmLogo, style.CompanyLogo);
    }

    [Fact]
    public void No_logo_removes_only_the_firm_logo_from_document_and_copy()
    {
        GlobalAndOverride();
        CustomerRedactions.Update(_root, Customer, r =>
        {
            r.Logo = CustomerRedactions.ImportLogo(_root, Customer, CustomerLogo);
            r.Company!.NoLogo = true;
        });
        var run = NewRun(Date);
        var files = ReportWriter.WriteWithCustomerRedaction(run, Customer, Date);
        Assert.Null(files.RedactionNote);
        var raw = File.ReadAllText(files.Html);
        Assert.DoesNotContain("class=\"logo company\"", raw, StringComparison.Ordinal);
        Assert.DoesNotContain(Convert.ToBase64String(FirmLogo), raw, StringComparison.Ordinal);
        Assert.Null(CompanyTemplates.ReadCopyLogo(run));
        Assert.Contains("ZZZ QA Company override", Text(files.Html), StringComparison.Ordinal);
        // The customer logo remains: the check box concerns only the company logo.
        Assert.Contains("class=\"logo\" alt=\"Logo\"", raw, StringComparison.Ordinal);
        using (var word = WordprocessingDocument.Open(files.Word, false))
        {
            var ids = word.MainDocumentPart!.Document!.Body!.Descendants<DocumentFormat.OpenXml.Drawing.Wordprocessing.DocProperties>()
                .Select(p => p.Id!.Value).ToList();
            Assert.DoesNotContain(9001U, ids);
            Assert.Contains(9000U, ids);
        }
        // A later rewrite from the copy stays without a company logo.
        Assert.DoesNotContain("class=\"logo company\"", File.ReadAllText(ReportWriter.WriteAll(run, Customer, Date).Html), StringComparison.Ordinal);

        // Counter-check: check box cleared, the global company logo is back.
        CustomerRedactions.Update(_root, Customer, r => r.Company!.NoLogo = null);
        files = ReportWriter.WriteWithCustomerRedaction(run, Customer, Date);
        Assert.Contains("class=\"logo company\"", File.ReadAllText(files.Html), StringComparison.Ordinal);
        Assert.Equal(FirmLogo, CompanyTemplates.ReadCopyLogo(run));
    }

    [Fact]
    public void No_confidentiality_removes_the_note_from_word_and_html()
    {
        GlobalAndOverride();
        CustomerRedactions.Update(_root, Customer, r => r.Company!.NoConfidentiality = true);
        var run = NewRun(Date);
        var files = ReportWriter.WriteWithCustomerRedaction(run, Customer, Date);
        Assert.DoesNotContain("ZZZ QA global confidential", Text(files.Html), StringComparison.Ordinal);
        using (var word = WordprocessingDocument.Open(files.Word, false))
            Assert.DoesNotContain("ZZZ QA global confidential", word.MainDocumentPart!.FooterParts.Single().Footer!.InnerText, StringComparison.Ordinal);
        Assert.Null(CompanyTemplates.LoadCopy(run)!.Confidentiality);
        // Other details remain.
        Assert.Contains("Phone: 0000 111111", Text(files.Html), StringComparison.Ordinal);

        // Counter-check: without the check box the notice is in Word and HTML.
        CustomerRedactions.Update(_root, Customer, r => r.Company!.NoConfidentiality = false);
        files = ReportWriter.WriteWithCustomerRedaction(run, Customer, Date);
        Assert.Contains("ZZZ QA global confidential", Text(files.Html), StringComparison.Ordinal);
        using (var word = WordprocessingDocument.Open(files.Word, false))
            Assert.StartsWith("ZZZ QA global confidential", word.MainDocumentPart!.FooterParts.Single().Footer!.InnerText, StringComparison.Ordinal);
    }

    [Fact]
    public void Only_the_comparison_report_is_compact()
    {
        GlobalAndOverride();
        var old = NewRun(Date.AddDays(-7));
        var run = NewRun(Date);
        var main = ReportWriter.WriteWithCustomerRedaction(run, Customer, Date);
        var compare = CompareWriter.Write(old, run, TestContext.Current.CancellationToken);

        using (var word = WordprocessingDocument.Open(compare.Word, false))
        {
            var errors = ValidationErrors(word);
            Assert.True(errors.Count == 0, string.Join(Environment.NewLine, errors.Take(6)));
            var body = word.MainDocumentPart!.Document!.Body!;
            Assert.Null(body.Elements<DocumentFormat.OpenXml.Wordprocessing.SectionProperties>().Single()
                .GetFirstChild<DocumentFormat.OpenXml.Wordprocessing.TitlePage>());
            Assert.False(HasToc(body));
            Assert.False(Heading1BreaksPage(word));
        }
        // Counter-check: the main document of the same run has a cover page and table of contents.
        using (var word = WordprocessingDocument.Open(main.Word, false))
        {
            var body = word.MainDocumentPart!.Document!.Body!;
            Assert.NotNull(body.Elements<DocumentFormat.OpenXml.Wordprocessing.SectionProperties>().Single()
                .GetFirstChild<DocumentFormat.OpenXml.Wordprocessing.TitlePage>());
            Assert.True(HasToc(body));
            Assert.True(Heading1BreaksPage(word));
        }
    }

    // ---------- Sample files to look at (only on request) ----------

    /// <summary>
    /// Writes a sample document with a full template (color #E3007A, notice, both logos) as DOCX and HTML. Target:
    /// environment variable ITDOKU_SAMPLE_DIR, otherwise a folder in Temp. Deliberately not cleaned up.
    /// Call: dotnet test --solution ItDoku.slnx -- --filter-method *Write_sample_files* --explicit only
    /// </summary>
    [Fact(Explicit = true)]
    public void Write_sample_files()
    {
        var target = Environment.GetEnvironmentVariable("ITDOKU_SAMPLE_DIR") is { Length: > 0 } dir
            ? dir : Path.Combine(Path.GetTempPath(), "itdoku-template-sample");
        Directory.CreateDirectory(target);
        var doc = Doc(new DocumentStyle(Full(), TestImages.Png(240, 80, 227, 0, 122)), TestImages.Png(160, 80, 30, 120, 200));
        var word = Path.Combine(target, "Sample_CompanyTemplate.docx");
        var html = Path.Combine(target, "Sample_CompanyTemplate.html");
        WordRenderer.Render(doc, word);
        File.WriteAllText(html, HtmlRenderer.Render(doc));
        using (var w = WordprocessingDocument.Open(word, false))
        {
            var errors = ValidationErrors(w);
            Assert.True(errors.Count == 0, string.Join(Environment.NewLine, errors.Take(6)));
        }
        TestContext.Current.SendDiagnosticMessage($"Sample: {word} | {html}");
    }
}
