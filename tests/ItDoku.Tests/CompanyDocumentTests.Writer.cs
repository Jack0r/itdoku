using System.Net;
using DocumentFormat.OpenXml.Packaging;
using ItDoku.Core.Model;
using ItDoku.Report;
using ItDoku.Report.Compare;

namespace ItDoku.Tests;

/// <summary>Firmenvorlage über den ReportWriter: global und je Kunde, Kopie im Laufordner, Neuschreiben, Fehlerfälle, Änderungsbericht.</summary>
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

    /// <summary>Globale Vorlage im Ausgabeordner (mit Firmenlogo) und eine Überschreibung des Kunden (Name, Farbe).</summary>
    private void GlobalAndOverride()
    {
        var logo = CompanyTemplates.ImportLogo(_root, FirmLogo);
        CompanyTemplates.Update(_root, t =>
        {
            t.Name = "ZZZ QA Firma global";
            t.Phone = "0000 111111";
            t.AccentColor = "#1F7A3D";
            t.Confidentiality = "ZZZ QA global vertraulich";
            t.Logo = logo;
        });
        CustomerRedactions.Update(_root, Customer, r => r.Company = new CompanyTemplate { Name = "ZZZ QA Firma Kunde", AccentColor = "#E3007A" });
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
        Assert.Contains("ZZZ QA Firma Kunde", html, StringComparison.Ordinal);
        Assert.DoesNotContain("ZZZ QA Firma global", html, StringComparison.Ordinal);
        // Nicht überschriebene Felder: global.
        Assert.Contains("Telefon: 0000 111111", html, StringComparison.Ordinal);
        Assert.Contains("ZZZ QA global vertraulich", html, StringComparison.Ordinal);
        Assert.Contains($"--title:#{Title("#E3007A")}", html, StringComparison.Ordinal);
        Assert.DoesNotContain($"--title:#{Title("#1F7A3D")}", html, StringComparison.Ordinal);
        Assert.Contains(Convert.ToBase64String(FirmLogo), html, StringComparison.Ordinal);
        Assert.Equal("ZZZ QA Firma Kunde · " + Customer, HeaderText(files.Word));

        // Kopie im Laufordner, unter eigenem Namen; firma.json gibt es dort nicht.
        var copy = CompanyTemplates.LoadCopy(run)!;
        Assert.Equal("ZZZ QA Firma Kunde", copy.Name);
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
        Assert.Contains("ZZZ QA Firma global", html, StringComparison.Ordinal);
        Assert.Contains($"--title:#{Title("#1F7A3D")}", html, StringComparison.Ordinal);
        Assert.Equal("ZZZ QA Firma global · " + Customer, HeaderText(files.Word));
    }

    [Fact]
    public void The_customer_firm_logo_wins_over_the_global_one_only_when_registered()
    {
        GlobalAndOverride();
        var run = NewRun(Date);
        // Liegt nur im Kundenordner, ist aber nicht eingetragen: das globale gilt.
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
        Assert.Equal("ZZZ QA Firma global", style.Company.Name);
        Assert.Equal(FirmLogo, style.CompanyLogo);
    }

    [Fact]
    public void A_rewrite_shows_the_same_document_even_after_the_global_template_changed()
    {
        GlobalAndOverride();
        var run = NewRun(Date);
        var first = ReportWriter.WriteWithCustomerRedaction(run, Customer, Date);
        var before = Text(first.Html);

        CompanyTemplates.Update(_root, t => { t.Phone = "0000 999999"; t.Confidentiality = "ZZZ QA neu vertraulich"; });
        var rewrite = ReportWriter.WriteAll(run, Customer, Date);
        Assert.Null(rewrite.RedactionNote);
        var after = Text(rewrite.Html);
        Assert.Equal(before, after);
        Assert.Contains("0000 111111", after, StringComparison.Ordinal);

        // Gegenprobe: mit der Vorlage des Kunden neu geschrieben, gelten die neuen globalen Werte.
        var fresh = Text(ReportWriter.WriteWithCustomerRedaction(run, Customer, Date).Html);
        Assert.Contains("0000 999999", fresh, StringComparison.Ordinal);
        Assert.Contains("ZZZ QA neu vertraulich", fresh, StringComparison.Ordinal);
        Assert.Contains("ZZZ QA Firma Kunde", fresh, StringComparison.Ordinal);
    }

    [Fact]
    public void An_unreadable_global_template_keeps_the_copy_of_the_run()
    {
        GlobalAndOverride();
        var run = NewRun(Date);
        ReportWriter.WriteWithCustomerRedaction(run, Customer, Date);
        var copy = File.ReadAllBytes(Path.Combine(run, CompanyTemplates.CopyFileName));

        File.WriteAllText(CompanyTemplates.PathIn(_root), "{ kaputt");
        var files = ReportWriter.WriteWithCustomerRedaction(run, Customer, Date);
        Assert.Contains("es gilt die zuletzt angewandte dieses Laufs", files.RedactionNote, StringComparison.Ordinal);
        Assert.True(File.Exists(files.Word));
        Assert.Contains("ZZZ QA Firma Kunde", Text(files.Html), StringComparison.Ordinal);
        Assert.Equal(copy, File.ReadAllBytes(Path.Combine(run, CompanyTemplates.CopyFileName)));
        Assert.Equal("{ kaputt", File.ReadAllText(CompanyTemplates.PathIn(_root)));

        // Gegenprobe: ein Lauf ohne Kopie entsteht ohne Vorlage, und der Hinweis sagt das.
        var other = NewRun(Date.AddHours(1));
        files = ReportWriter.WriteWithCustomerRedaction(other, Customer, Date.AddHours(1));
        Assert.Contains("das Dokument ist ohne Firmenvorlage geschrieben", files.RedactionNote, StringComparison.Ordinal);
        Assert.DoesNotContain("zuletzt angewandte", files.RedactionNote, StringComparison.Ordinal);
        Assert.True(File.Exists(files.Word));
        Assert.DoesNotContain("<div class=\"company\">", File.ReadAllText(files.Html), StringComparison.Ordinal);
    }

    [Fact]
    public void An_unreadable_copy_in_the_run_gives_a_note_and_a_document_without_template()
    {
        GlobalAndOverride();
        var run = NewRun(Date);
        ReportWriter.WriteWithCustomerRedaction(run, Customer, Date);
        File.WriteAllText(Path.Combine(run, CompanyTemplates.CopyFileName), "{ kaputt");

        var files = ReportWriter.WriteAll(run, Customer, Date);
        Assert.Contains("Firmenvorlage", files.RedactionNote, StringComparison.Ordinal);
        Assert.True(File.Exists(files.Word));
        var html = Text(files.Html);
        Assert.DoesNotContain("ZZZ QA Firma Kunde", html, StringComparison.Ordinal);
        Assert.DoesNotContain($"--title:#{Title("#E3007A")}", html, StringComparison.Ordinal);
    }

    [Fact]
    public void Without_any_template_the_copy_stays_but_an_active_empty_template_removes_it()
    {
        GlobalAndOverride();
        var run = NewRun(Date);
        ReportWriter.WriteWithCustomerRedaction(run, Customer, Date);
        // Fremde firma.json im Laufordner: darf nie angefasst werden.
        File.WriteAllText(CompanyTemplates.PathIn(run), """{ "Name": "ZZZ QA fremd" }""");

        // Globale Vorlage und Überschreibung weg (z. B. Lauf in anderen Ausgabeordner verschoben): Die Kopie gilt weiter.
        File.Delete(CompanyTemplates.PathIn(_root));
        CompanyTemplates.RemoveLogos(_root);
        CustomerRedactions.Update(_root, Customer, r => r.Company = null);
        var files = ReportWriter.WriteWithCustomerRedaction(run, Customer, Date);
        Assert.NotNull(CompanyTemplates.LoadCopy(run));
        Assert.Contains("ZZZ QA Firma Kunde", Text(files.Html), StringComparison.Ordinal);

        // Aktiv eine leere Vorlage übergeben: Kopie und Kopie-Logo weg, Dokument ohne Vorlage.
        files = ReportWriter.WriteAll(run, Customer, Date, style: DocumentStyle.Default);
        Assert.Null(CompanyTemplates.LoadCopy(run));
        Assert.Null(CompanyTemplates.ReadCopyLogo(run));
        Assert.DoesNotContain(CompanyTemplates.CopyLogoNames, n => File.Exists(Path.Combine(run, n)));
        Assert.DoesNotContain("ZZZ QA Firma Kunde", Text(files.Html), StringComparison.Ordinal);
        Assert.Equal("""{ "Name": "ZZZ QA fremd" }""", File.ReadAllText(CompanyTemplates.PathIn(run)));
        // Und ein späteres Neuschreiben bleibt ohne Vorlage.
        Assert.DoesNotContain("ZZZ QA Firma Kunde", Text(ReportWriter.WriteAll(run, Customer, Date).Html), StringComparison.Ordinal);
    }

    [Fact]
    public void A_moved_run_without_global_template_keeps_its_copy_byte_for_byte()
    {
        // Kopie entsteht mit Vorlage; danach gibt es im Großelternordner keine firma.json und beim Kunden keine Firmenangaben.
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
    public void An_existing_but_empty_global_template_removes_the_copy(string firma)
    {
        GlobalAndOverride();
        var run = NewRun(Date);
        ReportWriter.WriteWithCustomerRedaction(run, Customer, Date);
        Assert.NotNull(CompanyTemplates.LoadCopy(run));
        CompanyTemplates.RemoveLogos(_root);
        CustomerRedactions.Update(_root, Customer, r => r.Company = null);
        File.WriteAllText(CompanyTemplates.PathIn(_root), firma);

        var files = ReportWriter.WriteWithCustomerRedaction(run, Customer, Date);
        Assert.Null(files.RedactionNote);
        Assert.Null(CompanyTemplates.LoadCopy(run));
        Assert.DoesNotContain(CompanyTemplates.CopyLogoNames, n => File.Exists(Path.Combine(run, n)));
        var html = File.ReadAllText(files.Html);
        Assert.DoesNotContain(":root { --title:", html, StringComparison.Ordinal);
        Assert.DoesNotContain("ZZZ QA Firma", html, StringComparison.Ordinal);
        Assert.Equal(firma, File.ReadAllText(CompanyTemplates.PathIn(_root)));
    }

    [Fact]
    public void Writing_into_the_output_or_customer_folder_never_touches_firma_json_or_firm_logos()
    {
        GlobalAndOverride();
        CompanyTemplates.ImportLogo(CustomerDir, CustomerFirmLogo);
        File.WriteAllText(CompanyTemplates.PathIn(CustomerDir), """{ "Name": "ZZZ QA im Kundenordner" }""");
        var snapshot = new[] { _root, CustomerDir }
            .SelectMany(d => CompanyTemplates.LogoNames.Append(CompanyTemplate.FileName).Select(n => Path.Combine(d, n)))
            .Where(File.Exists).ToDictionary(p => p, File.ReadAllBytes);
        Assert.Equal(4, snapshot.Count);
        // Die Redaktion des Kunden (Datei und Kundenlogo) liegt ebenfalls dort: Auch sie darf das Schreiben nicht verändern.
        CustomerRedactions.Update(_root, Customer, r => r.Logo = CustomerRedactions.ImportLogo(_root, Customer, CustomerLogo));
        var redactionFiles = new[] { CustomerRedactions.PathIn(CustomerDir), Path.Combine(CustomerDir, "logo.png") }
            .ToDictionary(p => p, File.ReadAllBytes);
        var style = new DocumentStyle(Full(), FirmLogo);

        foreach (var dir in new[] { _root, CustomerDir })
        {
            // Mit Vorlage, mit leerer Vorlage (entfernt die Kopie) und ohne (liest die Kopie).
            ReportWriter.WriteAll(dir, Customer, Date, writeDrawIo: false, style: style);
            Assert.NotNull(CompanyTemplates.LoadCopy(dir)); // Positivkontrolle: dort wurde wirklich geschrieben
            ReportWriter.WriteAll(dir, Customer, Date, writeDrawIo: false, style: DocumentStyle.Default);
            Assert.Null(CompanyTemplates.LoadCopy(dir));
            ReportWriter.WriteAll(dir, Customer, Date, writeDrawIo: false);
        }
        ReportWriter.WriteWithCustomerRedaction(CustomerDir, Customer, Date, writeDrawIo: false, customerDirectory: CustomerDir);

        foreach (var (path, bytes) in snapshot) Assert.Equal(bytes, File.ReadAllBytes(path));
        foreach (var (path, bytes) in redactionFiles)
            Assert.True(File.Exists(path) && bytes.SequenceEqual(File.ReadAllBytes(path)), $"Redaktion des Kunden verändert: {path}");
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
            Assert.Equal("ZZZ QA Firma Kunde · " + Customer, word.MainDocumentPart!.HeaderParts.Single().Header!.InnerText);
        }

        // Gegenprobe: ein neuerer Lauf ohne Kopie liefert die bisherigen Farben.
        var older = NewRun(Date.AddDays(-14));
        var plain = NewRun(Date.AddDays(-10));
        ReportWriter.WriteAll(plain, Customer, Date.AddDays(-10));
        files = CompareWriter.Write(older, plain, ct);
        Assert.DoesNotContain(title, File.ReadAllText(files.Html), StringComparison.OrdinalIgnoreCase);
        using (var word = WordprocessingDocument.Open(files.Word, false))
            Assert.Equal("1F3864", StyleColor(word, "Title"));
    }

    // ---------- Häkchen je Kunde ----------

    [Fact]
    public void LoadStyle_drops_every_firm_logo_when_the_customer_checks_no_logo()
    {
        GlobalAndOverride();
        var own = CompanyTemplates.ImportLogo(CustomerDir, CustomerFirmLogo);
        var redaction = new CustomerRedaction
        {
            Customer = Customer, Company = new CompanyTemplate { Name = "ZZZ QA Firma Kunde", Logo = own, NoLogo = true },
        };
        var style = ReportWriter.LoadStyle(CustomerDir, redaction)!;
        Assert.Null(style.CompanyLogo);
        // Die übrigen Angaben gelten weiter.
        Assert.Equal("ZZZ QA Firma Kunde", style.Company.Name);
        Assert.Equal("0000 111111", style.Company.Phone);

        // Auch ohne eigenes Logo: das globale fällt weg.
        redaction.Company = new CompanyTemplate { NoLogo = true };
        Assert.Null(ReportWriter.LoadStyle(CustomerDir, redaction)!.CompanyLogo);

        // Gegenproben: ohne Häkchen das eigene, ohne eigenes das globale.
        redaction.Company = new CompanyTemplate { Name = "ZZZ QA Firma Kunde", Logo = own };
        Assert.Equal(CustomerFirmLogo, ReportWriter.LoadStyle(CustomerDir, redaction)!.CompanyLogo);
        redaction.Company = new CompanyTemplate { Name = "ZZZ QA Firma Kunde" };
        Assert.Equal(FirmLogo, ReportWriter.LoadStyle(CustomerDir, redaction)!.CompanyLogo);
    }

    [Fact]
    public void A_no_logo_flag_in_the_global_template_is_ignored()
    {
        // Nur je Kunde: von Hand in firma.json eingetragen, unterdrückt es nichts.
        GlobalAndOverride();
        var firma = File.ReadAllText(CompanyTemplates.PathIn(_root));
        File.WriteAllText(CompanyTemplates.PathIn(_root), firma.Replace("\"Name\":", "\"NoLogo\": true, \"Name\":", StringComparison.Ordinal));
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
        Assert.Contains("ZZZ QA Firma Kunde", Text(files.Html), StringComparison.Ordinal);
        // Das Kundenlogo bleibt: Das Häkchen betrifft nur das Firmenlogo.
        Assert.Contains("class=\"logo\" alt=\"Logo\"", raw, StringComparison.Ordinal);
        using (var word = WordprocessingDocument.Open(files.Word, false))
        {
            var ids = word.MainDocumentPart!.Document!.Body!.Descendants<DocumentFormat.OpenXml.Drawing.Wordprocessing.DocProperties>()
                .Select(p => p.Id!.Value).ToList();
            Assert.DoesNotContain(9001U, ids);
            Assert.Contains(9000U, ids);
        }
        // Ein späteres Neuschreiben aus der Kopie bleibt ohne Firmenlogo.
        Assert.DoesNotContain("class=\"logo company\"", File.ReadAllText(ReportWriter.WriteAll(run, Customer, Date).Html), StringComparison.Ordinal);

        // Gegenprobe: Häkchen weg, das globale Firmenlogo ist wieder da.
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
        Assert.DoesNotContain("ZZZ QA global vertraulich", Text(files.Html), StringComparison.Ordinal);
        using (var word = WordprocessingDocument.Open(files.Word, false))
            Assert.DoesNotContain("ZZZ QA global vertraulich", word.MainDocumentPart!.FooterParts.Single().Footer!.InnerText, StringComparison.Ordinal);
        Assert.Null(CompanyTemplates.LoadCopy(run)!.Confidentiality);
        // Übrige Angaben bleiben.
        Assert.Contains("Telefon: 0000 111111", Text(files.Html), StringComparison.Ordinal);

        // Gegenprobe: ohne Häkchen steht der Vermerk in Word und HTML.
        CustomerRedactions.Update(_root, Customer, r => r.Company!.NoConfidentiality = false);
        files = ReportWriter.WriteWithCustomerRedaction(run, Customer, Date);
        Assert.Contains("ZZZ QA global vertraulich", Text(files.Html), StringComparison.Ordinal);
        using (var word = WordprocessingDocument.Open(files.Word, false))
            Assert.StartsWith("ZZZ QA global vertraulich", word.MainDocumentPart!.FooterParts.Single().Footer!.InnerText, StringComparison.Ordinal);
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
        // Gegenprobe: das Hauptdokument desselben Laufs hat Deckblatt und Inhaltsverzeichnis.
        using (var word = WordprocessingDocument.Open(main.Word, false))
        {
            var body = word.MainDocumentPart!.Document!.Body!;
            Assert.NotNull(body.Elements<DocumentFormat.OpenXml.Wordprocessing.SectionProperties>().Single()
                .GetFirstChild<DocumentFormat.OpenXml.Wordprocessing.TitlePage>());
            Assert.True(HasToc(body));
            Assert.True(Heading1BreaksPage(word));
        }
    }

    // ---------- Beispieldateien zum Ansehen (nur auf Wunsch) ----------

    /// <summary>
    /// Schreibt ein Beispieldokument mit voller Vorlage (Farbe #E3007A, Vermerk, beide Logos) als DOCX und HTML. Ziel:
    /// Umgebungsvariable ITDOKU_BEISPIEL_DIR, sonst ein Ordner im Temp. Bewusst nicht aufgeräumt.
    /// Aufruf: dotnet test --solution ItDoku.slnx -- --filter-method *Write_sample_files* --explicit only
    /// </summary>
    [Fact(Explicit = true)]
    public void Write_sample_files()
    {
        var target = Environment.GetEnvironmentVariable("ITDOKU_BEISPIEL_DIR") is { Length: > 0 } dir
            ? dir : Path.Combine(Path.GetTempPath(), "itdoku-vorlage-beispiel");
        Directory.CreateDirectory(target);
        var doc = Doc(new DocumentStyle(Full(), TestImages.Png(240, 80, 227, 0, 122)), TestImages.Png(160, 80, 30, 120, 200));
        var word = Path.Combine(target, "Beispiel_Firmenvorlage.docx");
        var html = Path.Combine(target, "Beispiel_Firmenvorlage.html");
        WordRenderer.Render(doc, word);
        File.WriteAllText(html, HtmlRenderer.Render(doc));
        using (var w = WordprocessingDocument.Open(word, false))
        {
            var errors = ValidationErrors(w);
            Assert.True(errors.Count == 0, string.Join(Environment.NewLine, errors.Take(6)));
        }
        TestContext.Current.SendDiagnosticMessage($"Beispiel: {word} | {html}");
    }
}
