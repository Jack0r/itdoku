using System.Text;
using ItDoku.Core.Model;

namespace ItDoku.Tests;

/// <summary>Firmenvorlage (firma.json): Zusammenführen, Farbe, Grenzen, Speicher, Logo, Kopie im Laufordner; Firmenangaben je Kunde in der Redaktion.</summary>
public sealed class CompanyTemplateTests : IDisposable
{
    private const string Customer = "ZZZ QA Vorlage";
    private readonly string _root = Path.Combine(Path.GetTempPath(), "itdoku-vorlage-" + Guid.NewGuid().ToString("N"));

    public CompanyTemplateTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        if (Directory.Exists(_root)) Directory.Delete(_root, recursive: true);
    }

    private string FirmaPath => CompanyTemplates.PathIn(_root);
    private static readonly byte[] Png = TestImages.Png(8, 4, 200, 30, 120);

    // ---------- Zusammenführen ----------

    [Fact]
    public void Merge_takes_each_field_from_the_customer_and_otherwise_from_the_global_template()
    {
        var global = new CompanyTemplate
        {
            Name = "ZZZ QA Firma global", Address = "Musterweg 1\nZZZ QA Stadt", Phone = "0000 111", Email = "global@example.invalid",
            Web = "https://global.example.invalid", AccentColor = "#1F3864", Confidentiality = "ZZZ QA intern", Logo = "firmenlogo.png",
        };
        var customer = new CompanyTemplate { Name = "ZZZ QA Firma Kunde", Phone = "   ", Email = "", AccentColor = "#E3007A" };

        var merged = CompanyTemplate.Merge(global, customer);
        Assert.Equal("ZZZ QA Firma Kunde", merged.Name);
        Assert.Equal("#E3007A", merged.AccentColor);
        // Leer oder nur Leerzeichen beim Kunden: globaler Wert.
        Assert.Equal("0000 111", merged.Phone);
        Assert.Equal("global@example.invalid", merged.Email);
        Assert.Equal("Musterweg 1\nZZZ QA Stadt", merged.Address);
        Assert.Equal("ZZZ QA intern", merged.Confidentiality);
        // Das Logo führt Merge nicht zusammen (Dateien wählt CompanyTemplates).
        Assert.Null(merged.Logo);

        // Gegenproben: ohne Kunde alles global, ohne global nur Kunde, ohne beides leer.
        Assert.Equal("ZZZ QA Firma global", CompanyTemplate.Merge(global, null).Name);
        var onlyCustomer = CompanyTemplate.Merge(null, customer);
        Assert.Equal("ZZZ QA Firma Kunde", onlyCustomer.Name);
        Assert.Null(onlyCustomer.Phone);
        Assert.True(CompanyTemplate.Merge(null, null).IsEmpty);
        Assert.False(merged.IsEmpty);
    }

    [Fact]
    public void Merge_does_not_change_the_inputs()
    {
        var global = new CompanyTemplate { Name = "ZZZ QA global" };
        var customer = new CompanyTemplate { Phone = "0000 222" };
        var merged = CompanyTemplate.Merge(global, customer);
        merged.Name = "geändert";
        Assert.Equal("ZZZ QA global", global.Name);
        Assert.Null(customer.Name);
        Assert.Null(global.Phone);
    }

    // ---------- Farbe ----------

    [Theory]
    [InlineData("#1F3864", "#1F3864")]
    [InlineData("#1f3864", "#1F3864")]
    [InlineData("1f3864", "#1F3864")]
    [InlineData("  #abcdef  ", "#ABCDEF")]
    [InlineData("000000", "#000000")]
    [InlineData("#FFFFFF", "#FFFFFF")]
    [InlineData(null, null)]
    [InlineData("", null)]
    [InlineData("   ", null)]
    [InlineData("#", null)]
    [InlineData("#12345", null)]
    [InlineData("#1234567", null)]
    [InlineData("#GGGGGG", null)]
    [InlineData("rot", null)]
    [InlineData("#12 456", null)]
    [InlineData("0x1F38", null)]
    [InlineData("-1F386", null)]
    // Leerraum nach dem „#“ ist keine Farbe (HexNumber erlaubt führenden Leerraum: darf nicht durchrutschen).
    [InlineData("# 1F386", null)]
    [InlineData("#\t1F386", null)]
    [InlineData("# 00000", null)]
    [InlineData("#  1234", null)]
    [InlineData("1F386  ", null)]
    // Nur ASCII-Hexziffern (keine Vollbreiten-Ziffern).
    [InlineData("#１２３４５６", null)]
    public void NormalizeColor_accepts_only_six_hex_digits(string? input, string? expected) =>
        Assert.Equal(expected, CompanyTemplate.NormalizeColor(input));

    // ---------- Grenzen ----------

    [Fact]
    public void Problems_reports_too_long_fields_and_invalid_colors()
    {
        // Gegenprobe zuerst: genau an der Grenze und gültige Farbe ist in Ordnung.
        var ok = new CompanyTemplate
        {
            Name = new string('n', RedactionLimits.MaxShortText), Address = new string('a', CompanyTemplate.MaxAddress), AccentColor = "1f3864",
        };
        Assert.Empty(ok.Problems());

        var bad = new CompanyTemplate
        {
            Name = new string('n', RedactionLimits.MaxShortText + 1), Address = new string('a', CompanyTemplate.MaxAddress + 1),
            Confidentiality = new string('v', RedactionLimits.MaxShortText + 1), AccentColor = "#XYZ",
        };
        var problems = bad.Problems();
        Assert.Equal(4, problems.Count);
        Assert.Contains(problems, p => p.StartsWith("Firmenname: länger als 500", StringComparison.Ordinal));
        Assert.Contains(problems, p => p.StartsWith("Anschrift: länger als 2000", StringComparison.Ordinal));
        Assert.Contains(problems, p => p.StartsWith("Vertraulichkeitsvermerk:", StringComparison.Ordinal));
        Assert.Contains(problems, p => p.StartsWith("Akzentfarbe: bitte als #RRGGBB", StringComparison.Ordinal));
    }

    // ---------- Laden ----------

    [Fact]
    public void LoadFrom_returns_null_without_file_and_normalizes_a_hand_edited_file()
    {
        Assert.Null(CompanyTemplates.LoadFrom(_root));

        File.WriteAllText(FirmaPath, """
            { "Version": 1, "Name": "  ZZZ QA Firma  ", "Phone": "   ", "AccentColor": "e3007a", "Logo": "firmenlogo.png" }
            """);
        var t = CompanyTemplates.LoadFrom(_root)!;
        Assert.Equal("ZZZ QA Firma", t.Name);
        Assert.Null(t.Phone);
        Assert.Equal("#E3007A", t.AccentColor);
        Assert.Equal("firmenlogo.png", t.Logo);

        // Fremder Logo-Pfad von Hand: fällt weg, die Datei bleibt lesbar.
        File.WriteAllText(FirmaPath, """
            { "Version": 1, "Name": "ZZZ QA Firma", "Logo": "..\\..\\fremd.png" }
            """);
        t = CompanyTemplates.LoadFrom(_root)!;
        Assert.Null(t.Logo);
        Assert.Equal("ZZZ QA Firma", t.Name);

        // Kundenlogo-Name ist kein Firmenlogo.
        File.WriteAllText(FirmaPath, """{ "Logo": "logo.png" }""");
        Assert.Null(CompanyTemplates.LoadFrom(_root)!.Logo);
    }

    [Fact]
    public void LoadFrom_reads_utf16_and_utf8_with_bom()
    {
        const string json = """{ "Name": "ZZZ QA Müller & Söhne", "Address": "Straße 1\nÖrtchen" }""";
        File.WriteAllText(FirmaPath, json, Encoding.Unicode);
        Assert.Equal("ZZZ QA Müller & Söhne", CompanyTemplates.LoadFrom(_root)!.Name);
        File.WriteAllText(FirmaPath, json, new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));
        Assert.Equal("Straße 1\nÖrtchen", CompanyTemplates.LoadFrom(_root)!.Address);
        // Gegenprobe: ohne BOM als UTF-8.
        File.WriteAllText(FirmaPath, json, new UTF8Encoding(false));
        Assert.Equal("ZZZ QA Müller & Söhne", CompanyTemplates.LoadFrom(_root)!.Name);
    }

    [Fact]
    public void LoadFrom_rejects_broken_too_large_and_too_long_files()
    {
        File.WriteAllText(FirmaPath, "{ kaputt");
        var ex = Assert.Throws<IOException>(() => CompanyTemplates.LoadFrom(_root));
        Assert.Contains("bleibt unverändert", ex.Message, StringComparison.Ordinal);

        // Über 1 MB: abgelehnt, auch wenn es gültiges JSON wäre.
        File.WriteAllText(FirmaPath, "{ \"Name\": \"ZZZ QA\" }" + new string(' ', CompanyTemplates.MaxFileBytes));
        ex = Assert.Throws<IOException>(() => CompanyTemplates.LoadFrom(_root));
        Assert.Contains("größer als 1 MB", ex.Message, StringComparison.Ordinal);

        // Zu langer Text: nicht still gekürzt.
        File.WriteAllText(FirmaPath, $"{{ \"Name\": \"{new string('n', RedactionLimits.MaxShortText + 1)}\" }}");
        ex = Assert.Throws<IOException>(() => CompanyTemplates.LoadFrom(_root));
        Assert.Contains("Firmenname: länger als", ex.Message, StringComparison.Ordinal);

        // Ungültige Farbe von Hand: nicht still verworfen (beim nächsten Speichern ginge sie verloren), sondern gemeldet.
        File.WriteAllText(FirmaPath, """{ "Name": "ZZZ QA Firma", "AccentColor": "lila" }""");
        var bytes = File.ReadAllBytes(FirmaPath);
        ex = Assert.Throws<IOException>(() => CompanyTemplates.LoadFrom(_root));
        Assert.Contains("enthält ungültige Angaben", ex.Message, StringComparison.Ordinal);
        Assert.Contains("Akzentfarbe", ex.Message, StringComparison.Ordinal);
        Assert.Throws<IOException>(() => CompanyTemplates.Update(_root, t => t.AccentColor = "#123456"));
        Assert.Equal(bytes, File.ReadAllBytes(FirmaPath));

        // Gegenprobe: knapp unter 1 MB ist lesbar.
        File.WriteAllText(FirmaPath, "{ \"Name\": \"ZZZ QA\" }" + new string(' ', CompanyTemplates.MaxFileBytes - 100));
        Assert.Equal("ZZZ QA", CompanyTemplates.LoadFrom(_root)!.Name);
    }

    [Fact]
    public void LoadFrom_does_not_read_through_a_linked_folder()
    {
        var real = Path.Combine(_root, "echt");
        Directory.CreateDirectory(real);
        File.WriteAllText(CompanyTemplates.PathIn(real), """{ "Name": "ZZZ QA Firma" }""");
        var linked = Path.Combine(_root, "verknuepft");
        TestJunction.Create(linked, real);
        try
        {
            Assert.Throws<IOException>(() => CompanyTemplates.LoadFrom(linked));
            Assert.Throws<IOException>(() => CompanyTemplates.ImportLogo(linked, Png));
            // Gegenprobe: derselbe Inhalt im echten Ordner.
            Assert.Equal("ZZZ QA Firma", CompanyTemplates.LoadFrom(real)!.Name);
        }
        finally
        {
            Directory.Delete(linked);
        }
    }

    [Fact]
    public void LoadFrom_does_not_read_a_linked_file()
    {
        var target = Path.Combine(_root, "anderswo.json");
        File.WriteAllText(target, """{ "Name": "ZZZ QA Firma" }""");
        var dir = Path.Combine(_root, "ordner");
        Directory.CreateDirectory(dir);
        TestJunction.SymbolicLinkOrSkip(CompanyTemplates.PathIn(dir), target);
        Assert.Throws<IOException>(() => CompanyTemplates.LoadFrom(dir));
        // Auch Update schreibt nicht durch den Link.
        Assert.Throws<IOException>(() => CompanyTemplates.Update(dir, t => t.Name = "ZZZ QA neu"));
        Assert.Contains("ZZZ QA Firma", File.ReadAllText(target), StringComparison.Ordinal);
        // Gegenprobe: das Ziel selbst ist lesbar.
        File.Copy(target, CompanyTemplates.PathIn(_root));
        Assert.Equal("ZZZ QA Firma", CompanyTemplates.LoadFrom(_root)!.Name);
    }

    // ---------- Speichern ----------

    [Fact]
    public void Update_round_trips_with_version_and_normalized_values()
    {
        var before = DateTimeOffset.Now.AddSeconds(-1);
        var saved = CompanyTemplates.Update(_root, t =>
        {
            t.Name = "  ZZZ QA Firma ";
            t.Address = "Musterweg 1\nZZZ QA Stadt";
            t.Phone = " ";
            t.AccentColor = "e3007a";
            t.Confidentiality = "Vertraulich";
        });
        Assert.Equal(CompanyTemplate.CurrentVersion, saved.Version);
        Assert.True(saved.Saved >= before);

        var read = CompanyTemplates.LoadFrom(_root)!;
        Assert.Equal("ZZZ QA Firma", read.Name);
        Assert.Equal("Musterweg 1\nZZZ QA Stadt", read.Address);
        Assert.Null(read.Phone);
        Assert.Equal("#E3007A", read.AccentColor);
        Assert.Equal("Vertraulich", read.Confidentiality);
        Assert.Equal(CompanyTemplate.CurrentVersion, read.Version);

        // Zweites Update ändert nur das Gewünschte.
        CompanyTemplates.Update(_root, t => t.Phone = "0000 333");
        read = CompanyTemplates.LoadFrom(_root)!;
        Assert.Equal("0000 333", read.Phone);
        Assert.Equal("ZZZ QA Firma", read.Name);
    }

    [Fact]
    public void Update_rejects_invalid_input_and_leaves_the_file_unchanged()
    {
        CompanyTemplates.Update(_root, t => t.Name = "ZZZ QA Firma");
        var bytes = File.ReadAllBytes(FirmaPath);

        var ex = Assert.Throws<InvalidDataException>(() => CompanyTemplates.Update(_root, t => t.AccentColor = "#12"));
        Assert.Contains("Akzentfarbe", ex.Message, StringComparison.Ordinal);
        Assert.Equal(bytes, File.ReadAllBytes(FirmaPath));

        Assert.Throws<InvalidDataException>(() => CompanyTemplates.Update(_root, t => t.Web = new string('w', RedactionLimits.MaxShortText + 1)));
        Assert.Equal(bytes, File.ReadAllBytes(FirmaPath));

        // Gegenprobe: gültige Änderung wird geschrieben.
        CompanyTemplates.Update(_root, t => t.AccentColor = "#123456");
        Assert.NotEqual(bytes, File.ReadAllBytes(FirmaPath));
    }

    [Fact]
    public void Update_accepts_a_value_at_the_limit_with_surrounding_spaces()
    {
        // Lesen kürzt Ränder vor der Längenprüfung; Speichern tut dasselbe, sonst lehnt es ab, was gelesen gültig wäre.
        var name = " " + new string('n', RedactionLimits.MaxShortText) + " ";
        CompanyTemplates.Update(_root, t => t.Name = name);
        Assert.Equal(new string('n', RedactionLimits.MaxShortText), CompanyTemplates.LoadFrom(_root)!.Name);
        // Gegenprobe: ein Zeichen mehr (ohne Ränder) bleibt abgelehnt.
        Assert.Throws<InvalidDataException>(() => CompanyTemplates.Update(_root, t => t.Name = " " + new string('n', RedactionLimits.MaxShortText + 1) + " "));
    }

    [Fact]
    public void Update_never_overwrites_a_broken_or_newer_file()
    {
        File.WriteAllText(FirmaPath, "{ kaputt");
        Assert.Throws<IOException>(() => CompanyTemplates.Update(_root, t => t.Name = "ZZZ QA neu"));
        Assert.Equal("{ kaputt", File.ReadAllText(FirmaPath));

        var newer = $"{{ \"Version\": {CompanyTemplate.CurrentVersion + 1}, \"Name\": \"ZZZ QA künftig\" }}";
        File.WriteAllText(FirmaPath, newer);
        var bytes = File.ReadAllBytes(FirmaPath);
        var ex = Assert.Throws<IOException>(() => CompanyTemplates.Update(_root, t => t.Name = "ZZZ QA neu"));
        Assert.Contains("neueren ITDoku-Version", ex.Message, StringComparison.Ordinal);
        Assert.Equal(bytes, File.ReadAllBytes(FirmaPath));
        // Lesen (für das Dokument) geht trotzdem.
        Assert.Equal("ZZZ QA künftig", CompanyTemplates.LoadFrom(_root)!.Name);

        // Positivkontrolle: dieselbe Datei in der aktuellen Version wird geändert.
        File.WriteAllText(FirmaPath, $"{{ \"Version\": {CompanyTemplate.CurrentVersion}, \"Name\": \"ZZZ QA alt\" }}");
        CompanyTemplates.Update(_root, t => t.Name = "ZZZ QA neu");
        Assert.Equal("ZZZ QA neu", CompanyTemplates.LoadFrom(_root)!.Name);
    }

    // ---------- Logo ----------

    [Fact]
    public void ImportLogo_checks_the_content_and_keeps_only_one_format()
    {
        Assert.Equal("firmenlogo.png", CompanyTemplates.ImportLogo(_root, Png));
        Assert.Equal("firmenlogo.jpg", CompanyTemplates.ImportLogo(_root, TestImages.Jpeg));
        Assert.False(File.Exists(Path.Combine(_root, "firmenlogo.png")));
        Assert.True(File.Exists(Path.Combine(_root, "firmenlogo.jpg")));

        Assert.Throws<InvalidDataException>(() => CompanyTemplates.ImportLogo(_root, "GIF89a"u8.ToArray()));
        Assert.Throws<InvalidDataException>(() => CompanyTemplates.ImportLogo(_root, []));
        var huge = new byte[CustomerRedactions.MaxLogoBytes + 1];
        Png.CopyTo(huge, 0);
        Assert.Throws<InvalidDataException>(() => CompanyTemplates.ImportLogo(_root, huge));
        // Abgelehnte Bilder ändern nichts am vorhandenen Logo.
        Assert.Equal(TestImages.Jpeg, File.ReadAllBytes(Path.Combine(_root, "firmenlogo.jpg")));

        // Gegenprobe: genau 2 MB sind erlaubt.
        var max = new byte[CustomerRedactions.MaxLogoBytes];
        Png.CopyTo(max, 0);
        Assert.Equal("firmenlogo.png", CompanyTemplates.ImportLogo(_root, max));
        Assert.False(File.Exists(Path.Combine(_root, "firmenlogo.jpg")));
    }

    [Fact]
    public void ReadLogo_returns_the_logo_only_when_registered_present_and_matching_its_name()
    {
        var name = CompanyTemplates.ImportLogo(_root, Png);
        Assert.Equal(Png, CompanyTemplates.ReadLogo(_root, new CompanyTemplate { Logo = name }));

        // Nicht eingetragen, keine Vorlage, fremder Name: kein Logo.
        Assert.Null(CompanyTemplates.ReadLogo(_root, new CompanyTemplate()));
        Assert.Null(CompanyTemplates.ReadLogo(_root, null));
        Assert.Null(CompanyTemplates.ReadLogo(_root, new CompanyTemplate { Logo = "logo.png" }));
        // Eingetragen, aber nicht da.
        Assert.Null(CompanyTemplates.ReadLogo(_root, new CompanyTemplate { Logo = "firmenlogo.jpg" }));
        // Ein PNG unter dem JPEG-Namen gilt nicht.
        File.WriteAllBytes(Path.Combine(_root, "firmenlogo.jpg"), Png);
        Assert.Null(CompanyTemplates.ReadLogo(_root, new CompanyTemplate { Logo = "firmenlogo.jpg" }));
        // Gegenprobe: ein JPEG unter dem JPEG-Namen gilt.
        File.WriteAllBytes(Path.Combine(_root, "firmenlogo.jpg"), TestImages.Jpeg);
        Assert.Equal(TestImages.Jpeg, CompanyTemplates.ReadLogo(_root, new CompanyTemplate { Logo = "firmenlogo.jpg" }));
        // Zu groß nach dem Import (von Hand ersetzt): kein Logo.
        var huge = new byte[CustomerRedactions.MaxLogoBytes + 1];
        Png.CopyTo(huge, 0);
        File.WriteAllBytes(Path.Combine(_root, "firmenlogo.png"), huge);
        Assert.Null(CompanyTemplates.ReadLogo(_root, new CompanyTemplate { Logo = "firmenlogo.png" }));
    }

    [Fact]
    public void LogoName_follows_the_content()
    {
        Assert.Equal("firmenlogo.png", CompanyTemplates.LogoName(Png));
        Assert.Equal("firmenlogo.jpg", CompanyTemplates.LogoName(TestImages.Jpeg));
        Assert.Null(CompanyTemplates.LogoName("GIF89a"u8));
        Assert.Null(CompanyTemplates.LogoName([]));
    }

    // ---------- Kopie im Laufordner ----------

    [Fact]
    public void WriteCopy_uses_own_names_and_never_touches_firma_json_in_the_run_folder()
    {
        Assert.Equal("vorlage.json", CompanyTemplates.CopyFileName);
        Assert.Equal(["vorlage-logo.png", "vorlage-logo.jpg"], CompanyTemplates.CopyLogoNames);

        var run = Path.Combine(_root, "lauf");
        Directory.CreateDirectory(run);
        // Fremde Dateien unter den Namen der globalen Vorlage (z. B. Ausgabeordner = Laufordner) bleiben unberührt.
        File.WriteAllText(CompanyTemplates.PathIn(run), """{ "Name": "ZZZ QA fremd" }""");
        File.WriteAllBytes(Path.Combine(run, "firmenlogo.jpg"), TestImages.Jpeg);
        // Ein altes Kopie-Logo im anderen Format liegt noch da.
        File.WriteAllBytes(Path.Combine(run, "vorlage-logo.jpg"), TestImages.Jpeg);
        var template = new CompanyTemplate { Name = "ZZZ QA Firma", AccentColor = "#E3007A", Logo = "firmenlogo.jpg" };

        Assert.Null(CompanyTemplates.LoadCopy(run));
        CompanyTemplates.WriteCopy(run, template, Png);
        var copy = CompanyTemplates.LoadCopy(run)!;
        Assert.Equal("ZZZ QA Firma", copy.Name);
        Assert.Equal("#E3007A", copy.AccentColor);
        Assert.Null(copy.Logo); // das Logo der Kopie wird über den Dateinamen gefunden
        Assert.Equal(Png, CompanyTemplates.ReadCopyLogo(run));
        Assert.True(File.Exists(Path.Combine(run, "vorlage-logo.png")));
        Assert.False(File.Exists(Path.Combine(run, "vorlage-logo.jpg")));
        Assert.Equal("""{ "Name": "ZZZ QA fremd" }""", File.ReadAllText(CompanyTemplates.PathIn(run)));
        Assert.Equal(TestImages.Jpeg, File.ReadAllBytes(Path.Combine(run, "firmenlogo.jpg")));
        // Die übergebene Vorlage bleibt unverändert.
        Assert.Equal("firmenlogo.jpg", template.Logo);
        Assert.Null(template.Version);

        // Ohne Logo: keine Kopie-Logodatei mehr.
        CompanyTemplates.WriteCopy(run, template, null);
        Assert.Null(CompanyTemplates.ReadCopyLogo(run));
        Assert.False(File.Exists(Path.Combine(run, "vorlage-logo.png")));
        Assert.Equal("ZZZ QA Firma", CompanyTemplates.LoadCopy(run)!.Name);

        // Entfernen: nur die Kopie.
        CompanyTemplates.WriteCopy(run, template, TestImages.Jpeg);
        CompanyTemplates.RemoveCopy(run);
        Assert.Null(CompanyTemplates.LoadCopy(run));
        Assert.Null(CompanyTemplates.ReadCopyLogo(run));
        Assert.False(File.Exists(Path.Combine(run, "vorlage-logo.jpg")));
        Assert.True(File.Exists(CompanyTemplates.PathIn(run)));
        Assert.True(File.Exists(Path.Combine(run, "firmenlogo.jpg")));
    }

    [Fact]
    public void ReadCopyLogo_ignores_a_logo_whose_content_does_not_match_its_name()
    {
        var run = Path.Combine(_root, "lauf");
        Directory.CreateDirectory(run);
        CompanyTemplates.WriteCopy(run, new CompanyTemplate { Name = "ZZZ QA Firma" }, null);
        File.WriteAllBytes(Path.Combine(run, "vorlage-logo.jpg"), Png);
        Assert.Null(CompanyTemplates.ReadCopyLogo(run));
        // Gegenprobe: richtiger Inhalt.
        File.WriteAllBytes(Path.Combine(run, "vorlage-logo.jpg"), TestImages.Jpeg);
        Assert.Equal(TestImages.Jpeg, CompanyTemplates.ReadCopyLogo(run));
    }

    // ---------- Firmenangaben je Kunde in der Redaktion ----------

    private string CustomerDir => RunStore.CustomerDirectory(_root, Customer);
    private string RedactionPath => CustomerRedactions.PathIn(CustomerDir);

    [Fact]
    public void Redaction_is_saved_as_version_1_without_and_version_2_with_company()
    {
        Assert.Equal(3, CustomerRedaction.CurrentVersion);
        // Ohne Firmenangaben bleibt die Datei für ältere ITDoku-Versionen lesbar und änderbar.
        CustomerRedactions.Update(_root, Customer, r => r.Introduction = "ZZZ QA Einleitung");
        Assert.Equal(1, CustomerRedactions.Load(_root, Customer)!.Version);
        CustomerRedactions.Update(_root, Customer, r => r.Company = new CompanyTemplate { Name = "ZZZ QA Firma Kunde" });
        Assert.Equal(2, CustomerRedactions.Load(_root, Customer)!.Version);
        // Gegenprobe: Firmenangaben wieder entfernt, wieder Version 1.
        CustomerRedactions.Update(_root, Customer, r => r.Company = null);
        Assert.Equal(1, CustomerRedactions.Load(_root, Customer)!.Version);
        CustomerRedactions.Update(_root, Customer, r => r.Company = new CompanyTemplate { Name = "  " });
        Assert.Equal(1, CustomerRedactions.Load(_root, Customer)!.Version);
    }

    [Fact]
    public void Redaction_keeps_company_overrides_normalized()
    {
        CustomerRedactions.Update(_root, Customer, r => r.Company = new CompanyTemplate
        {
            Name = " ZZZ QA Firma Kunde ", AccentColor = "e3007a", Phone = "  ",
            // Version und Zeitpunkt gehören nur in firma.json.
            Version = 7, Saved = DateTimeOffset.Now,
        });
        var read = CustomerRedactions.Load(_root, Customer)!;
        Assert.NotNull(read.Company);
        Assert.Equal("ZZZ QA Firma Kunde", read.Company!.Name);
        Assert.Equal("#E3007A", read.Company.AccentColor);
        Assert.Null(read.Company.Phone);
        Assert.Null(read.Company.Version);
        Assert.Null(read.Company.Saved);
        Assert.DoesNotContain("\"Version\": 7", File.ReadAllText(RedactionPath), StringComparison.Ordinal);
    }

    [Fact]
    public void An_empty_company_override_is_stored_as_null()
    {
        CustomerRedactions.Update(_root, Customer, r => r.Company = new CompanyTemplate { Name = "   ", Address = "", AccentColor = " " });
        Assert.Null(CustomerRedactions.Load(_root, Customer)!.Company);

        // Auch von Hand eingetragen: leer gilt als keine Überschreibung.
        File.WriteAllText(RedactionPath, $$"""{ "Version": 2, "Customer": "{{Customer}}", "Company": { "Name": " " } }""");
        Assert.Null(CustomerRedactions.Load(_root, Customer)!.Company);

        // Gegenprobe: mit einem Wert bleibt sie.
        CustomerRedactions.Update(_root, Customer, r => r.Company = new CompanyTemplate { Web = "https://kunde.example.invalid" });
        Assert.Equal("https://kunde.example.invalid", CustomerRedactions.Load(_root, Customer)!.Company!.Web);
    }

    [Fact]
    public void A_version_1_redaction_stays_readable_and_is_upgraded_on_save()
    {
        Directory.CreateDirectory(CustomerDir);
        File.WriteAllText(RedactionPath, $$"""{ "Version": 1, "Customer": "{{Customer}}", "Introduction": "ZZZ QA alt" }""");
        var read = CustomerRedactions.Load(_root, Customer)!;
        Assert.Equal(1, read.Version);
        Assert.Equal("ZZZ QA alt", read.Introduction);
        Assert.Null(read.Company);

        CustomerRedactions.Update(_root, Customer, r => r.Company = new CompanyTemplate { Name = "ZZZ QA Firma Kunde" });
        read = CustomerRedactions.Load(_root, Customer)!;
        Assert.Equal(2, read.Version);
        Assert.Equal("ZZZ QA alt", read.Introduction);
        Assert.Equal("ZZZ QA Firma Kunde", read.Company!.Name);
    }

    [Fact]
    public void An_invalid_company_override_is_rejected_and_the_file_stays()
    {
        CustomerRedactions.Update(_root, Customer, r => r.Introduction = "ZZZ QA Einleitung");
        var bytes = File.ReadAllBytes(RedactionPath);

        var ex = Assert.Throws<InvalidDataException>(() =>
            CustomerRedactions.Update(_root, Customer, r => r.Company = new CompanyTemplate { AccentColor = "#nicht" }));
        Assert.StartsWith("Ungültige Redaktion: ", ex.Message, StringComparison.Ordinal);
        Assert.Contains("Firmenangaben des Kunden – Akzentfarbe", ex.Message, StringComparison.Ordinal);
        Assert.Equal(bytes, File.ReadAllBytes(RedactionPath));

        ex = Assert.Throws<InvalidDataException>(() =>
            CustomerRedactions.Update(_root, Customer, r => r.Company = new CompanyTemplate { Name = new string('n', RedactionLimits.MaxShortText + 1) }));
        Assert.Contains("Firmenangaben des Kunden – Firmenname", ex.Message, StringComparison.Ordinal);
        Assert.Equal(bytes, File.ReadAllBytes(RedactionPath));

        // Gegenprobe: gültige Farbe wird gespeichert.
        CustomerRedactions.Update(_root, Customer, r => r.Company = new CompanyTemplate { AccentColor = "#00AA00" });
        Assert.Equal("#00AA00", CustomerRedactions.Load(_root, Customer)!.Company!.AccentColor);
    }

    [Fact]
    public void A_too_long_company_value_in_the_file_is_not_silently_cut()
    {
        Directory.CreateDirectory(CustomerDir);
        File.WriteAllText(RedactionPath,
            $$"""{ "Version": 2, "Customer": "{{Customer}}", "Company": { "Name": "{{new string('n', RedactionLimits.MaxShortText + 1)}}" } }""");
        var ex = Assert.Throws<IOException>(() => CustomerRedactions.Load(_root, Customer));
        Assert.Contains("Firmenangaben des Kunden", ex.Message, StringComparison.Ordinal);
        Assert.Throws<IOException>(() => CustomerRedactions.Update(_root, Customer, r => r.Company = null));
        Assert.Contains(new string('n', RedactionLimits.MaxShortText + 1), File.ReadAllText(RedactionPath), StringComparison.Ordinal);
    }

    [Fact]
    public void An_invalid_company_color_in_the_file_is_reported_not_dropped()
    {
        Directory.CreateDirectory(CustomerDir);
        File.WriteAllText(RedactionPath, $$"""{ "Version": 2, "Customer": "{{Customer}}", "Company": { "Name": "ZZZ QA", "AccentColor": "lila" } }""");
        var bytes = File.ReadAllBytes(RedactionPath);
        var ex = Assert.Throws<IOException>(() => CustomerRedactions.Load(_root, Customer));
        Assert.Contains("überschreitet Grenzen: Firmenangaben des Kunden – Akzentfarbe", ex.Message, StringComparison.Ordinal);
        Assert.Throws<IOException>(() => CustomerRedactions.Update(_root, Customer, r => r.Introduction = "x"));
        Assert.Equal(bytes, File.ReadAllBytes(RedactionPath));
        // Gegenprobe: gültige Farbe in derselben Datei.
        File.WriteAllText(RedactionPath, $$"""{ "Version": 2, "Customer": "{{Customer}}", "Company": { "Name": "ZZZ QA", "AccentColor": "#aa00aa" } }""");
        Assert.Equal("#AA00AA", CustomerRedactions.Load(_root, Customer)!.Company!.AccentColor);
    }

    [Fact]
    public void A_newer_redaction_is_never_overwritten()
    {
        Directory.CreateDirectory(CustomerDir);
        File.WriteAllText(RedactionPath, $$"""{ "Version": {{CustomerRedaction.CurrentVersion + 1}}, "Customer": "{{Customer}}" }""");
        var bytes = File.ReadAllBytes(RedactionPath);
        Assert.Throws<IOException>(() => CustomerRedactions.Update(_root, Customer, r => r.Company = new CompanyTemplate { Name = "ZZZ QA" }));
        Assert.Equal(bytes, File.ReadAllBytes(RedactionPath));

        // Positivkontrolle: die aktuelle Version wird geändert.
        File.WriteAllText(RedactionPath, $$"""{ "Version": {{CustomerRedaction.CurrentVersion}}, "Customer": "{{Customer}}" }""");
        CustomerRedactions.Update(_root, Customer, r => r.Company = new CompanyTemplate { Name = "ZZZ QA" });
        Assert.Equal("ZZZ QA", CustomerRedactions.Load(_root, Customer)!.Company!.Name);
    }

    // ---------- Häkchen je Kunde: kein Vermerk, kein Firmenlogo ----------

    [Fact]
    public void Merge_clears_the_confidentiality_note_only_with_the_customer_checkbox()
    {
        var global = new CompanyTemplate { Name = "ZZZ QA Firma global", Confidentiality = "ZZZ QA global vertraulich" };

        // Häkchen beim Kunden: kein Vermerk, weder der globale noch ein eigener; übrige Felder wie gewohnt.
        var merged = CompanyTemplate.Merge(global, new CompanyTemplate { NoConfidentiality = true });
        Assert.Null(merged.Confidentiality);
        Assert.Equal("ZZZ QA Firma global", merged.Name);
        merged = CompanyTemplate.Merge(global, new CompanyTemplate { NoConfidentiality = true, Confidentiality = "ZZZ QA eigener Vermerk" });
        Assert.Null(merged.Confidentiality);
        Assert.Null(CompanyTemplate.Merge(null, new CompanyTemplate { NoConfidentiality = true, Confidentiality = "ZZZ QA eigener Vermerk" }).Confidentiality);

        // Gegenproben: ohne Häkchen (null oder false) bleibt der Vermerk.
        Assert.Equal("ZZZ QA global vertraulich", CompanyTemplate.Merge(global, new CompanyTemplate { NoConfidentiality = false }).Confidentiality);
        Assert.Equal("ZZZ QA global vertraulich", CompanyTemplate.Merge(global, new CompanyTemplate()).Confidentiality);
        Assert.Equal("ZZZ QA eigener Vermerk",
            CompanyTemplate.Merge(global, new CompanyTemplate { Confidentiality = "ZZZ QA eigener Vermerk" }).Confidentiality);
        // Die Häkchen gelten nur je Kunde: in der globalen Vorlage gesetzt, ändern sie nichts.
        global.NoConfidentiality = true;
        Assert.Equal("ZZZ QA global vertraulich", CompanyTemplate.Merge(global, null).Confidentiality);
        Assert.Equal("ZZZ QA global vertraulich", CompanyTemplate.Merge(global, new CompanyTemplate { Name = "ZZZ QA Kunde" }).Confidentiality);
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(true, true)]
    public void A_company_override_with_only_a_checkbox_is_kept(bool noConfidentiality, bool noLogo)
    {
        CustomerRedactions.Update(_root, Customer, r => r.Company = new CompanyTemplate
        {
            NoConfidentiality = noConfidentiality ? true : null, NoLogo = noLogo ? true : null,
        });
        var read = CustomerRedactions.Load(_root, Customer)!;
        Assert.NotNull(read.Company);
        // Aufbau 3: Ein ITDoku, das die Häkchen nicht kennt, überschreibt die Datei nicht (es verlöre sie).
        Assert.Equal(3, read.Version);
        Assert.Equal(noConfidentiality ? true : null, read.Company!.NoConfidentiality);
        Assert.Equal(noLogo ? true : null, read.Company.NoLogo);
    }

    [Fact]
    public void A_false_checkbox_is_the_same_as_none_and_is_not_stored()
    {
        // Nur „false“: keine Überschreibung, Version 1, kein Eintrag in der Datei.
        CustomerRedactions.Update(_root, Customer, r => r.Company = new CompanyTemplate { NoConfidentiality = false, NoLogo = false });
        var read = CustomerRedactions.Load(_root, Customer)!;
        Assert.Null(read.Company);
        Assert.Equal(1, read.Version);
        Assert.DoesNotContain("NoLogo", File.ReadAllText(RedactionPath), StringComparison.Ordinal);
        Assert.DoesNotContain("NoConfidentiality", File.ReadAllText(RedactionPath), StringComparison.Ordinal);

        // Mit einem Wert daneben: der Wert bleibt, „false“ wird zu null.
        CustomerRedactions.Update(_root, Customer, r => r.Company = new CompanyTemplate { Name = "ZZZ QA Firma Kunde", NoLogo = false });
        read = CustomerRedactions.Load(_root, Customer)!;
        Assert.Equal("ZZZ QA Firma Kunde", read.Company!.Name);
        Assert.Null(read.Company.NoLogo);
        Assert.DoesNotContain("NoLogo", File.ReadAllText(RedactionPath), StringComparison.Ordinal);

        // Von Hand „false“ eingetragen: gilt als nicht gesetzt, eine sonst leere Überschreibung fällt weg.
        File.WriteAllText(RedactionPath, $$"""{ "Version": 2, "Customer": "{{Customer}}", "Company": { "NoLogo": false, "NoConfidentiality": false } }""");
        Assert.Null(CustomerRedactions.Load(_root, Customer)!.Company);
        // Gegenprobe: von Hand „true“ bleibt.
        File.WriteAllText(RedactionPath, $$"""{ "Version": 2, "Customer": "{{Customer}}", "Company": { "NoLogo": true } }""");
        Assert.True(CustomerRedactions.Load(_root, Customer)!.Company!.NoLogo);
    }

    [Fact]
    public void IsEmpty_counts_the_checkboxes()
    {
        Assert.True(new CompanyTemplate().IsEmpty);
        Assert.False(new CompanyTemplate { NoConfidentiality = true }.IsEmpty);
        Assert.False(new CompanyTemplate { NoLogo = true }.IsEmpty);
        // false ist vor dem Bereinigen noch ein Wert; nach dem Speichern (siehe oben) ist es keiner mehr.
        Assert.False(new CompanyTemplate { NoLogo = false }.IsEmpty);
    }

    [Fact]
    public void Redaction_version_follows_the_checkboxes()
    {
        CustomerRedactions.Update(_root, Customer, r => r.Company = new CompanyTemplate { Name = "ZZZ QA Firma Kunde", NoLogo = true });
        Assert.Equal(3, CustomerRedactions.Load(_root, Customer)!.Version);
        // Gegenprobe: Häkchen weg, Firmenangaben bleiben → wieder Aufbau 2; ganz ohne → 1.
        CustomerRedactions.Update(_root, Customer, r => r.Company!.NoLogo = null);
        Assert.Equal(2, CustomerRedactions.Load(_root, Customer)!.Version);
        CustomerRedactions.Update(_root, Customer, r => r.Company!.NoConfidentiality = true);
        Assert.Equal(3, CustomerRedactions.Load(_root, Customer)!.Version);
        CustomerRedactions.Update(_root, Customer, r => r.Company = null);
        Assert.Equal(1, CustomerRedactions.Load(_root, Customer)!.Version);
    }

    [Fact]
    public void The_global_template_never_stores_the_customer_checkboxes()
    {
        CompanyTemplates.Update(_root, t => { t.Name = "ZZZ QA Firma"; t.NoLogo = true; t.NoConfidentiality = true; });
        var text = File.ReadAllText(FirmaPath);
        Assert.DoesNotContain("NoLogo", text, StringComparison.Ordinal);
        Assert.DoesNotContain("NoConfidentiality", text, StringComparison.Ordinal);
        // Von Hand eingetragen: Ein späteres Speichern entfernt sie.
        File.WriteAllText(FirmaPath, """{ "Version": 1, "Name": "ZZZ QA Firma", "NoLogo": true, "NoConfidentiality": true }""");
        Assert.True(CompanyTemplates.LoadFrom(_root)!.NoLogo);
        CompanyTemplates.Update(_root, t => t.Phone = "0000 111");
        var read = CompanyTemplates.LoadFrom(_root)!;
        Assert.Null(read.NoLogo);
        Assert.Null(read.NoConfidentiality);
        Assert.Equal("ZZZ QA Firma", read.Name);
    }

    [Fact]
    public void ImportLogo_can_keep_the_other_format_until_the_caller_registered_the_new_one()
    {
        CompanyTemplates.ImportLogo(_root, Png);
        Assert.Equal("firmenlogo.jpg", CompanyTemplates.ImportLogo(_root, TestImages.Jpeg, removeOthers: false));
        Assert.True(File.Exists(Path.Combine(_root, "firmenlogo.png")));
        Assert.True(File.Exists(Path.Combine(_root, "firmenlogo.jpg")));
        CompanyTemplates.RemoveLogos(_root, keep: "firmenlogo.jpg");
        Assert.False(File.Exists(Path.Combine(_root, "firmenlogo.png")));
        Assert.True(File.Exists(Path.Combine(_root, "firmenlogo.jpg")));
        // Gegenprobe: Standard entfernt das andere Format sofort.
        CompanyTemplates.ImportLogo(_root, Png);
        Assert.False(File.Exists(Path.Combine(_root, "firmenlogo.jpg")));
    }

    [Fact]
    public void RemoveLogos_deletes_nothing_in_a_linked_folder()
    {
        var real = Path.Combine(_root, "echt");
        Directory.CreateDirectory(real);
        File.WriteAllBytes(Path.Combine(real, "firmenlogo.png"), Png);
        var linked = Path.Combine(_root, "verknuepft");
        TestJunction.Create(linked, real);
        try
        {
            CompanyTemplates.RemoveLogos(linked);
            Assert.True(File.Exists(Path.Combine(real, "firmenlogo.png")));
            // Gegenprobe: im echten Ordner wird gelöscht.
            CompanyTemplates.RemoveLogos(real);
            Assert.False(File.Exists(Path.Combine(real, "firmenlogo.png")));
        }
        finally
        {
            Directory.Delete(linked);
        }
    }
}
