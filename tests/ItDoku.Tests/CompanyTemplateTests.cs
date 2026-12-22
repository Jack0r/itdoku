using System.Text;
using ItDoku.Core.Model;

namespace ItDoku.Tests;

/// <summary>Company template (company.json): merging, color, limits, storage, logo, copy in the run folder; company details per customer in the document edits.</summary>
public sealed class CompanyTemplateTests : IDisposable
{
    private const string Customer = "ZZZ QA Template";
    private readonly string _root = Path.Combine(Path.GetTempPath(), "itdoku-template-" + Guid.NewGuid().ToString("N"));

    public CompanyTemplateTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        if (Directory.Exists(_root)) Directory.Delete(_root, recursive: true);
    }

    private string CompanyPath => CompanyTemplates.PathIn(_root);
    private static readonly byte[] Png = TestImages.Png(8, 4, 200, 30, 120);

    // ---------- Merging ----------

    [Fact]
    public void Merge_takes_each_field_from_the_customer_and_otherwise_from_the_global_template()
    {
        var global = new CompanyTemplate
        {
            Name = "ZZZ QA Company global", Address = "Sample Way 1\nZZZ QA City", Phone = "0000 111", Email = "global@example.invalid",
            Web = "https://global.example.invalid", AccentColor = "#1F3864", Confidentiality = "ZZZ QA intern", Logo = "company-logo.png",
        };
        var customer = new CompanyTemplate { Name = "ZZZ QA Customer Company", Phone = "   ", Email = "", AccentColor = "#E3007A" };

        var merged = CompanyTemplate.Merge(global, customer);
        Assert.Equal("ZZZ QA Customer Company", merged.Name);
        Assert.Equal("#E3007A", merged.AccentColor);
        // Empty or only spaces for the customer: global value.
        Assert.Equal("0000 111", merged.Phone);
        Assert.Equal("global@example.invalid", merged.Email);
        Assert.Equal("Sample Way 1\nZZZ QA City", merged.Address);
        Assert.Equal("ZZZ QA intern", merged.Confidentiality);
        // Merge does not merge the logo (CompanyTemplates chooses the files).
        Assert.Null(merged.Logo);

        // Counter-checks: without customer everything global, without global only customer, without both empty.
        Assert.Equal("ZZZ QA Company global", CompanyTemplate.Merge(global, null).Name);
        var onlyCustomer = CompanyTemplate.Merge(null, customer);
        Assert.Equal("ZZZ QA Customer Company", onlyCustomer.Name);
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
        merged.Name = "changed";
        Assert.Equal("ZZZ QA global", global.Name);
        Assert.Null(customer.Name);
        Assert.Null(global.Phone);
    }

    // ---------- Color ----------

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
    // Whitespace after the "#" is not a color (HexNumber allows leading whitespace: must not slip through).
    [InlineData("# 1F386", null)]
    [InlineData("#\t1F386", null)]
    [InlineData("# 00000", null)]
    [InlineData("#  1234", null)]
    [InlineData("1F386  ", null)]
    // Only ASCII hex digits (no full-width digits).
    [InlineData("#１２３４５６", null)]
    public void NormalizeColor_accepts_only_six_hex_digits(string? input, string? expected) =>
        Assert.Equal(expected, CompanyTemplate.NormalizeColor(input));

    // ---------- Limits ----------

    [Fact]
    public void Problems_reports_too_long_fields_and_invalid_colors()
    {
        // Counter-check first: exactly at the limit and a valid color is fine.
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
        Assert.Contains(problems, p => p.StartsWith("Company name: longer than 500", StringComparison.Ordinal));
        Assert.Contains(problems, p => p.StartsWith("Postal address: longer than 2000", StringComparison.Ordinal));
        Assert.Contains(problems, p => p.StartsWith("Confidentiality notice:", StringComparison.Ordinal));
        Assert.Contains(problems, p => p.StartsWith("Accent color: enter it as #RRGGBB", StringComparison.Ordinal));
    }

    // ---------- Loading ----------

    [Fact]
    public void LoadFrom_returns_null_without_file_and_normalizes_a_hand_edited_file()
    {
        Assert.Null(CompanyTemplates.LoadFrom(_root));

        File.WriteAllText(CompanyPath, """
            { "Version": 1, "Name": "  ZZZ QA Company  ", "Phone": "   ", "AccentColor": "e3007a", "Logo": "company-logo.png" }
            """);
        var t = CompanyTemplates.LoadFrom(_root)!;
        Assert.Equal("ZZZ QA Company", t.Name);
        Assert.Null(t.Phone);
        Assert.Equal("#E3007A", t.AccentColor);
        Assert.Equal("company-logo.png", t.Logo);

        // Foreign logo path by hand: is dropped, the file stays readable.
        File.WriteAllText(CompanyPath, """
            { "Version": 1, "Name": "ZZZ QA Company", "Logo": "..\\..\\foreign.png" }
            """);
        t = CompanyTemplates.LoadFrom(_root)!;
        Assert.Null(t.Logo);
        Assert.Equal("ZZZ QA Company", t.Name);

        // A customer logo name is not a company logo.
        File.WriteAllText(CompanyPath, """{ "Logo": "logo.png" }""");
        Assert.Null(CompanyTemplates.LoadFrom(_root)!.Logo);
    }

    [Fact]
    public void LoadFrom_reads_utf16_and_utf8_with_bom()
    {
        const string json = """{ "Name": "ZZZ QA Müller & Söhne", "Address": "Straße 1\nÖrtchen" }"""; // umlauts on purpose (encoding)
        File.WriteAllText(CompanyPath, json, Encoding.Unicode);
        Assert.Equal("ZZZ QA Müller & Söhne", CompanyTemplates.LoadFrom(_root)!.Name);
        File.WriteAllText(CompanyPath, json, new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));
        Assert.Equal("Straße 1\nÖrtchen", CompanyTemplates.LoadFrom(_root)!.Address);
        // Counter-check: without BOM as UTF-8.
        File.WriteAllText(CompanyPath, json, new UTF8Encoding(false));
        Assert.Equal("ZZZ QA Müller & Söhne", CompanyTemplates.LoadFrom(_root)!.Name);
    }

    [Fact]
    public void LoadFrom_rejects_broken_too_large_and_too_long_files()
    {
        File.WriteAllText(CompanyPath, "{ broken");
        var ex = Assert.Throws<IOException>(() => CompanyTemplates.LoadFrom(_root));
        Assert.Contains("remains unchanged", ex.Message, StringComparison.Ordinal);

        // Over 1 MB: rejected, even if it were valid JSON.
        File.WriteAllText(CompanyPath, "{ \"Name\": \"ZZZ QA\" }" + new string(' ', CompanyTemplates.MaxFileBytes));
        ex = Assert.Throws<IOException>(() => CompanyTemplates.LoadFrom(_root));
        Assert.Contains("larger than 1 MB", ex.Message, StringComparison.Ordinal);

        // Text too long: not silently truncated.
        File.WriteAllText(CompanyPath, $"{{ \"Name\": \"{new string('n', RedactionLimits.MaxShortText + 1)}\" }}");
        ex = Assert.Throws<IOException>(() => CompanyTemplates.LoadFrom(_root));
        Assert.Contains("Company name: longer than", ex.Message, StringComparison.Ordinal);

        // Invalid color by hand: not silently discarded (it would be lost on the next save) but reported.
        File.WriteAllText(CompanyPath, """{ "Name": "ZZZ QA Company", "AccentColor": "purple" }""");
        var bytes = File.ReadAllBytes(CompanyPath);
        ex = Assert.Throws<IOException>(() => CompanyTemplates.LoadFrom(_root));
        Assert.Contains("contains invalid details", ex.Message, StringComparison.Ordinal);
        Assert.Contains("Accent color", ex.Message, StringComparison.Ordinal);
        Assert.Throws<IOException>(() => CompanyTemplates.Update(_root, t => t.AccentColor = "#123456"));
        Assert.Equal(bytes, File.ReadAllBytes(CompanyPath));

        // Counter-check: just under 1 MB is readable.
        File.WriteAllText(CompanyPath, "{ \"Name\": \"ZZZ QA\" }" + new string(' ', CompanyTemplates.MaxFileBytes - 100));
        Assert.Equal("ZZZ QA", CompanyTemplates.LoadFrom(_root)!.Name);
    }

    [Fact]
    public void LoadFrom_does_not_read_through_a_linked_folder()
    {
        var real = Path.Combine(_root, "real");
        Directory.CreateDirectory(real);
        File.WriteAllText(CompanyTemplates.PathIn(real), """{ "Name": "ZZZ QA Company" }""");
        var linked = Path.Combine(_root, "verknuepft");
        TestJunction.Create(linked, real);
        try
        {
            Assert.Throws<IOException>(() => CompanyTemplates.LoadFrom(linked));
            Assert.Throws<IOException>(() => CompanyTemplates.ImportLogo(linked, Png));
            // Counter-check: the same content in the real folder.
            Assert.Equal("ZZZ QA Company", CompanyTemplates.LoadFrom(real)!.Name);
        }
        finally
        {
            Directory.Delete(linked);
        }
    }

    [Fact]
    public void LoadFrom_does_not_read_a_linked_file()
    {
        var target = Path.Combine(_root, "elsewhere.json");
        File.WriteAllText(target, """{ "Name": "ZZZ QA Company" }""");
        var dir = Path.Combine(_root, "folder");
        Directory.CreateDirectory(dir);
        TestJunction.SymbolicLinkOrSkip(CompanyTemplates.PathIn(dir), target);
        Assert.Throws<IOException>(() => CompanyTemplates.LoadFrom(dir));
        // Update does not write through the link either.
        Assert.Throws<IOException>(() => CompanyTemplates.Update(dir, t => t.Name = "ZZZ QA new"));
        Assert.Contains("ZZZ QA Company", File.ReadAllText(target), StringComparison.Ordinal);
        // Counter-check: the target itself is readable.
        File.Copy(target, CompanyTemplates.PathIn(_root));
        Assert.Equal("ZZZ QA Company", CompanyTemplates.LoadFrom(_root)!.Name);
    }

    // ---------- Saving ----------

    [Fact]
    public void Update_round_trips_with_version_and_normalized_values()
    {
        var before = DateTimeOffset.Now.AddSeconds(-1);
        var saved = CompanyTemplates.Update(_root, t =>
        {
            t.Name = "  ZZZ QA Company ";
            t.Address = "Sample Way 1\nZZZ QA City";
            t.Phone = " ";
            t.AccentColor = "e3007a";
            t.Confidentiality = "Confidential";
        });
        Assert.Equal(CompanyTemplate.CurrentVersion, saved.Version);
        Assert.True(saved.Saved >= before);

        var read = CompanyTemplates.LoadFrom(_root)!;
        Assert.Equal("ZZZ QA Company", read.Name);
        Assert.Equal("Sample Way 1\nZZZ QA City", read.Address);
        Assert.Null(read.Phone);
        Assert.Equal("#E3007A", read.AccentColor);
        Assert.Equal("Confidential", read.Confidentiality);
        Assert.Equal(CompanyTemplate.CurrentVersion, read.Version);

        // A second update changes only what was requested.
        CompanyTemplates.Update(_root, t => t.Phone = "0000 333");
        read = CompanyTemplates.LoadFrom(_root)!;
        Assert.Equal("0000 333", read.Phone);
        Assert.Equal("ZZZ QA Company", read.Name);
    }

    [Fact]
    public void Update_rejects_invalid_input_and_leaves_the_file_unchanged()
    {
        CompanyTemplates.Update(_root, t => t.Name = "ZZZ QA Company");
        var bytes = File.ReadAllBytes(CompanyPath);

        var ex = Assert.Throws<InvalidDataException>(() => CompanyTemplates.Update(_root, t => t.AccentColor = "#12"));
        Assert.Contains("Accent color", ex.Message, StringComparison.Ordinal);
        Assert.Equal(bytes, File.ReadAllBytes(CompanyPath));

        Assert.Throws<InvalidDataException>(() => CompanyTemplates.Update(_root, t => t.Web = new string('w', RedactionLimits.MaxShortText + 1)));
        Assert.Equal(bytes, File.ReadAllBytes(CompanyPath));

        // Counter-check: a valid change is written.
        CompanyTemplates.Update(_root, t => t.AccentColor = "#123456");
        Assert.NotEqual(bytes, File.ReadAllBytes(CompanyPath));
    }

    [Fact]
    public void Update_accepts_a_value_at_the_limit_with_surrounding_spaces()
    {
        // Reading trims the edges before the length check; saving does the same, otherwise it rejects what would be valid when
        // read.
        var name = " " + new string('n', RedactionLimits.MaxShortText) + " ";
        CompanyTemplates.Update(_root, t => t.Name = name);
        Assert.Equal(new string('n', RedactionLimits.MaxShortText), CompanyTemplates.LoadFrom(_root)!.Name);
        // Counter-check: one character more (without edges) is still rejected.
        Assert.Throws<InvalidDataException>(() => CompanyTemplates.Update(_root, t => t.Name = " " + new string('n', RedactionLimits.MaxShortText + 1) + " "));
    }

    [Fact]
    public void Update_never_overwrites_a_broken_or_newer_file()
    {
        File.WriteAllText(CompanyPath, "{ broken");
        Assert.Throws<IOException>(() => CompanyTemplates.Update(_root, t => t.Name = "ZZZ QA new"));
        Assert.Equal("{ broken", File.ReadAllText(CompanyPath));

        var newer = $"{{ \"Version\": {CompanyTemplate.CurrentVersion + 1}, \"Name\": \"ZZZ QA future\" }}";
        File.WriteAllText(CompanyPath, newer);
        var bytes = File.ReadAllBytes(CompanyPath);
        var ex = Assert.Throws<IOException>(() => CompanyTemplates.Update(_root, t => t.Name = "ZZZ QA new"));
        Assert.Contains("newer ITDoku version", ex.Message, StringComparison.Ordinal);
        Assert.Equal(bytes, File.ReadAllBytes(CompanyPath));
        // Reading (for the document) still works.
        Assert.Equal("ZZZ QA future", CompanyTemplates.LoadFrom(_root)!.Name);

        // Positive control: the same file in the current version is changed.
        File.WriteAllText(CompanyPath, $"{{ \"Version\": {CompanyTemplate.CurrentVersion}, \"Name\": \"ZZZ QA alt\" }}");
        CompanyTemplates.Update(_root, t => t.Name = "ZZZ QA new");
        Assert.Equal("ZZZ QA new", CompanyTemplates.LoadFrom(_root)!.Name);
    }

    // ---------- Logo ----------

    [Fact]
    public void ImportLogo_checks_the_content_and_keeps_only_one_format()
    {
        Assert.Equal("company-logo.png", CompanyTemplates.ImportLogo(_root, Png));
        Assert.Equal("company-logo.jpg", CompanyTemplates.ImportLogo(_root, TestImages.Jpeg));
        Assert.False(File.Exists(Path.Combine(_root, "company-logo.png")));
        Assert.True(File.Exists(Path.Combine(_root, "company-logo.jpg")));

        Assert.Throws<InvalidDataException>(() => CompanyTemplates.ImportLogo(_root, "GIF89a"u8.ToArray()));
        Assert.Throws<InvalidDataException>(() => CompanyTemplates.ImportLogo(_root, []));
        var huge = new byte[CustomerRedactions.MaxLogoBytes + 1];
        Png.CopyTo(huge, 0);
        Assert.Throws<InvalidDataException>(() => CompanyTemplates.ImportLogo(_root, huge));
        // Rejected images change nothing about the existing logo.
        Assert.Equal(TestImages.Jpeg, File.ReadAllBytes(Path.Combine(_root, "company-logo.jpg")));

        // Counter-check: exactly 2 MB are allowed.
        var max = new byte[CustomerRedactions.MaxLogoBytes];
        Png.CopyTo(max, 0);
        Assert.Equal("company-logo.png", CompanyTemplates.ImportLogo(_root, max));
        Assert.False(File.Exists(Path.Combine(_root, "company-logo.jpg")));
    }

    [Fact]
    public void ReadLogo_returns_the_logo_only_when_registered_present_and_matching_its_name()
    {
        var name = CompanyTemplates.ImportLogo(_root, Png);
        Assert.Equal(Png, CompanyTemplates.ReadLogo(_root, new CompanyTemplate { Logo = name }));

        // Not entered, no template, foreign name: no logo.
        Assert.Null(CompanyTemplates.ReadLogo(_root, new CompanyTemplate()));
        Assert.Null(CompanyTemplates.ReadLogo(_root, null));
        Assert.Null(CompanyTemplates.ReadLogo(_root, new CompanyTemplate { Logo = "logo.png" }));
        // Entered but not there.
        Assert.Null(CompanyTemplates.ReadLogo(_root, new CompanyTemplate { Logo = "company-logo.jpg" }));
        // A PNG under the JPEG name is not valid.
        File.WriteAllBytes(Path.Combine(_root, "company-logo.jpg"), Png);
        Assert.Null(CompanyTemplates.ReadLogo(_root, new CompanyTemplate { Logo = "company-logo.jpg" }));
        // Counter-check: a JPEG under the JPEG name is valid.
        File.WriteAllBytes(Path.Combine(_root, "company-logo.jpg"), TestImages.Jpeg);
        Assert.Equal(TestImages.Jpeg, CompanyTemplates.ReadLogo(_root, new CompanyTemplate { Logo = "company-logo.jpg" }));
        // Too large after the import (replaced by hand): no logo.
        var huge = new byte[CustomerRedactions.MaxLogoBytes + 1];
        Png.CopyTo(huge, 0);
        File.WriteAllBytes(Path.Combine(_root, "company-logo.png"), huge);
        Assert.Null(CompanyTemplates.ReadLogo(_root, new CompanyTemplate { Logo = "company-logo.png" }));
    }

    [Fact]
    public void LogoName_follows_the_content()
    {
        Assert.Equal("company-logo.png", CompanyTemplates.LogoName(Png));
        Assert.Equal("company-logo.jpg", CompanyTemplates.LogoName(TestImages.Jpeg));
        Assert.Null(CompanyTemplates.LogoName("GIF89a"u8));
        Assert.Null(CompanyTemplates.LogoName([]));
    }

    // ---------- Copy in the run folder ----------

    [Fact]
    public void WriteCopy_uses_own_names_and_never_touches_firma_json_in_the_run_folder()
    {
        Assert.Equal("template.json", CompanyTemplates.CopyFileName);
        Assert.Equal(["template-logo.png", "template-logo.jpg"], CompanyTemplates.CopyLogoNames);

        var run = Path.Combine(_root, "run");
        Directory.CreateDirectory(run);
        // Foreign files under the names of the global template (e.g. output folder = run folder) remain untouched.
        File.WriteAllText(CompanyTemplates.PathIn(run), """{ "Name": "ZZZ QA foreign" }""");
        File.WriteAllBytes(Path.Combine(run, "company-logo.jpg"), TestImages.Jpeg);
        // An old copy logo in the other format is still there.
        File.WriteAllBytes(Path.Combine(run, "template-logo.jpg"), TestImages.Jpeg);
        var template = new CompanyTemplate { Name = "ZZZ QA Company", AccentColor = "#E3007A", Logo = "company-logo.jpg" };

        Assert.Null(CompanyTemplates.LoadCopy(run));
        CompanyTemplates.WriteCopy(run, template, Png);
        var copy = CompanyTemplates.LoadCopy(run)!;
        Assert.Equal("ZZZ QA Company", copy.Name);
        Assert.Equal("#E3007A", copy.AccentColor);
        Assert.Null(copy.Logo); // the logo of the copy is found by the file name
        Assert.Equal(Png, CompanyTemplates.ReadCopyLogo(run));
        Assert.True(File.Exists(Path.Combine(run, "template-logo.png")));
        Assert.False(File.Exists(Path.Combine(run, "template-logo.jpg")));
        Assert.Equal("""{ "Name": "ZZZ QA foreign" }""", File.ReadAllText(CompanyTemplates.PathIn(run)));
        Assert.Equal(TestImages.Jpeg, File.ReadAllBytes(Path.Combine(run, "company-logo.jpg")));
        // The passed template remains unchanged.
        Assert.Equal("company-logo.jpg", template.Logo);
        Assert.Null(template.Version);

        // Without a logo: no copy logo file any more.
        CompanyTemplates.WriteCopy(run, template, null);
        Assert.Null(CompanyTemplates.ReadCopyLogo(run));
        Assert.False(File.Exists(Path.Combine(run, "template-logo.png")));
        Assert.Equal("ZZZ QA Company", CompanyTemplates.LoadCopy(run)!.Name);

        // Remove: only the copy.
        CompanyTemplates.WriteCopy(run, template, TestImages.Jpeg);
        CompanyTemplates.RemoveCopy(run);
        Assert.Null(CompanyTemplates.LoadCopy(run));
        Assert.Null(CompanyTemplates.ReadCopyLogo(run));
        Assert.False(File.Exists(Path.Combine(run, "template-logo.jpg")));
        Assert.True(File.Exists(CompanyTemplates.PathIn(run)));
        Assert.True(File.Exists(Path.Combine(run, "company-logo.jpg")));
    }

    [Fact]
    public void ReadCopyLogo_ignores_a_logo_whose_content_does_not_match_its_name()
    {
        var run = Path.Combine(_root, "run");
        Directory.CreateDirectory(run);
        CompanyTemplates.WriteCopy(run, new CompanyTemplate { Name = "ZZZ QA Company" }, null);
        File.WriteAllBytes(Path.Combine(run, "template-logo.jpg"), Png);
        Assert.Null(CompanyTemplates.ReadCopyLogo(run));
        // Counter-check: correct content.
        File.WriteAllBytes(Path.Combine(run, "template-logo.jpg"), TestImages.Jpeg);
        Assert.Equal(TestImages.Jpeg, CompanyTemplates.ReadCopyLogo(run));
    }

    // ---------- Company details per customer in the document edits ----------

    private string CustomerDir => RunStore.CustomerDirectory(_root, Customer);
    private string RedactionPath => CustomerRedactions.PathIn(CustomerDir);

    [Fact]
    public void Redaction_is_saved_as_version_1_without_and_version_2_with_company()
    {
        Assert.Equal(3, CustomerRedaction.CurrentVersion);
        // Without company details the file stays readable and changeable for older ITDoku versions.
        CustomerRedactions.Update(_root, Customer, r => r.Introduction = "ZZZ QA Introduction");
        Assert.Equal(1, CustomerRedactions.Load(_root, Customer)!.Version);
        CustomerRedactions.Update(_root, Customer, r => r.Company = new CompanyTemplate { Name = "ZZZ QA Customer Company" });
        Assert.Equal(2, CustomerRedactions.Load(_root, Customer)!.Version);
        // Counter-check: company details removed again, version 1 again.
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
            Name = " ZZZ QA Customer Company ", AccentColor = "e3007a", Phone = "  ",
            // Version and timestamp belong only in company.json.
            Version = 7, Saved = DateTimeOffset.Now,
        });
        var read = CustomerRedactions.Load(_root, Customer)!;
        Assert.NotNull(read.Company);
        Assert.Equal("ZZZ QA Customer Company", read.Company!.Name);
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

        // Also when entered by hand: empty counts as no override.
        File.WriteAllText(RedactionPath, $$"""{ "Version": 2, "Customer": "{{Customer}}", "Company": { "Name": " " } }""");
        Assert.Null(CustomerRedactions.Load(_root, Customer)!.Company);

        // Counter-check: with a value it remains.
        CustomerRedactions.Update(_root, Customer, r => r.Company = new CompanyTemplate { Web = "https://customer.example.invalid" });
        Assert.Equal("https://customer.example.invalid", CustomerRedactions.Load(_root, Customer)!.Company!.Web);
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

        CustomerRedactions.Update(_root, Customer, r => r.Company = new CompanyTemplate { Name = "ZZZ QA Customer Company" });
        read = CustomerRedactions.Load(_root, Customer)!;
        Assert.Equal(2, read.Version);
        Assert.Equal("ZZZ QA alt", read.Introduction);
        Assert.Equal("ZZZ QA Customer Company", read.Company!.Name);
    }

    [Fact]
    public void An_invalid_company_override_is_rejected_and_the_file_stays()
    {
        CustomerRedactions.Update(_root, Customer, r => r.Introduction = "ZZZ QA Introduction");
        var bytes = File.ReadAllBytes(RedactionPath);

        var ex = Assert.Throws<InvalidDataException>(() =>
            CustomerRedactions.Update(_root, Customer, r => r.Company = new CompanyTemplate { AccentColor = "#nope" }));
        Assert.StartsWith("Invalid document edits: ", ex.Message, StringComparison.Ordinal);
        Assert.Contains("Customer's company details – Accent color", ex.Message, StringComparison.Ordinal);
        Assert.Equal(bytes, File.ReadAllBytes(RedactionPath));

        ex = Assert.Throws<InvalidDataException>(() =>
            CustomerRedactions.Update(_root, Customer, r => r.Company = new CompanyTemplate { Name = new string('n', RedactionLimits.MaxShortText + 1) }));
        Assert.Contains("Customer's company details – Company name", ex.Message, StringComparison.Ordinal);
        Assert.Equal(bytes, File.ReadAllBytes(RedactionPath));

        // Counter-check: a valid color is saved.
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
        Assert.Contains("Customer's company details", ex.Message, StringComparison.Ordinal);
        Assert.Throws<IOException>(() => CustomerRedactions.Update(_root, Customer, r => r.Company = null));
        Assert.Contains(new string('n', RedactionLimits.MaxShortText + 1), File.ReadAllText(RedactionPath), StringComparison.Ordinal);
    }

    [Fact]
    public void An_invalid_company_color_in_the_file_is_reported_not_dropped()
    {
        Directory.CreateDirectory(CustomerDir);
        File.WriteAllText(RedactionPath, $$"""{ "Version": 2, "Customer": "{{Customer}}", "Company": { "Name": "ZZZ QA", "AccentColor": "purple" } }""");
        var bytes = File.ReadAllBytes(RedactionPath);
        var ex = Assert.Throws<IOException>(() => CustomerRedactions.Load(_root, Customer));
        Assert.Contains("exceeds limits: Customer's company details – Accent color", ex.Message, StringComparison.Ordinal);
        Assert.Throws<IOException>(() => CustomerRedactions.Update(_root, Customer, r => r.Introduction = "x"));
        Assert.Equal(bytes, File.ReadAllBytes(RedactionPath));
        // Counter-check: a valid color in the same file.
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

        // Positive control: the current version is changed.
        File.WriteAllText(RedactionPath, $$"""{ "Version": {{CustomerRedaction.CurrentVersion}}, "Customer": "{{Customer}}" }""");
        CustomerRedactions.Update(_root, Customer, r => r.Company = new CompanyTemplate { Name = "ZZZ QA" });
        Assert.Equal("ZZZ QA", CustomerRedactions.Load(_root, Customer)!.Company!.Name);
    }

    // ---------- Check boxes per customer: no notice, no company logo ----------

    [Fact]
    public void Merge_clears_the_confidentiality_note_only_with_the_customer_checkbox()
    {
        var global = new CompanyTemplate { Name = "ZZZ QA Company global", Confidentiality = "ZZZ QA global confidential" };

        // Check box for the customer: no notice, neither the global one nor its own; other fields as usual.
        var merged = CompanyTemplate.Merge(global, new CompanyTemplate { NoConfidentiality = true });
        Assert.Null(merged.Confidentiality);
        Assert.Equal("ZZZ QA Company global", merged.Name);
        merged = CompanyTemplate.Merge(global, new CompanyTemplate { NoConfidentiality = true, Confidentiality = "ZZZ QA own mark" });
        Assert.Null(merged.Confidentiality);
        Assert.Null(CompanyTemplate.Merge(null, new CompanyTemplate { NoConfidentiality = true, Confidentiality = "ZZZ QA own mark" }).Confidentiality);

        // Counter-checks: without the check box (null or false) the notice stays.
        Assert.Equal("ZZZ QA global confidential", CompanyTemplate.Merge(global, new CompanyTemplate { NoConfidentiality = false }).Confidentiality);
        Assert.Equal("ZZZ QA global confidential", CompanyTemplate.Merge(global, new CompanyTemplate()).Confidentiality);
        Assert.Equal("ZZZ QA own mark",
            CompanyTemplate.Merge(global, new CompanyTemplate { Confidentiality = "ZZZ QA own mark" }).Confidentiality);
        // The check boxes apply only per customer: set in the global template, they change nothing.
        global.NoConfidentiality = true;
        Assert.Equal("ZZZ QA global confidential", CompanyTemplate.Merge(global, null).Confidentiality);
        Assert.Equal("ZZZ QA global confidential", CompanyTemplate.Merge(global, new CompanyTemplate { Name = "ZZZ QA Customer" }).Confidentiality);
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
        // Format 3: an ITDoku that does not know the check boxes does not overwrite the file (it would lose them).
        Assert.Equal(3, read.Version);
        Assert.Equal(noConfidentiality ? true : null, read.Company!.NoConfidentiality);
        Assert.Equal(noLogo ? true : null, read.Company.NoLogo);
    }

    [Fact]
    public void A_false_checkbox_is_the_same_as_none_and_is_not_stored()
    {
        // Only "false": no override, version 1, no entry in the file.
        CustomerRedactions.Update(_root, Customer, r => r.Company = new CompanyTemplate { NoConfidentiality = false, NoLogo = false });
        var read = CustomerRedactions.Load(_root, Customer)!;
        Assert.Null(read.Company);
        Assert.Equal(1, read.Version);
        Assert.DoesNotContain("NoLogo", File.ReadAllText(RedactionPath), StringComparison.Ordinal);
        Assert.DoesNotContain("NoConfidentiality", File.ReadAllText(RedactionPath), StringComparison.Ordinal);

        // With a value next to it: the value stays, "false" becomes null.
        CustomerRedactions.Update(_root, Customer, r => r.Company = new CompanyTemplate { Name = "ZZZ QA Customer Company", NoLogo = false });
        read = CustomerRedactions.Load(_root, Customer)!;
        Assert.Equal("ZZZ QA Customer Company", read.Company!.Name);
        Assert.Null(read.Company.NoLogo);
        Assert.DoesNotContain("NoLogo", File.ReadAllText(RedactionPath), StringComparison.Ordinal);

        // "false" entered by hand: counts as not set, an otherwise empty override is dropped.
        File.WriteAllText(RedactionPath, $$"""{ "Version": 2, "Customer": "{{Customer}}", "Company": { "NoLogo": false, "NoConfidentiality": false } }""");
        Assert.Null(CustomerRedactions.Load(_root, Customer)!.Company);
        // Counter-check: "true" entered by hand stays.
        File.WriteAllText(RedactionPath, $$"""{ "Version": 2, "Customer": "{{Customer}}", "Company": { "NoLogo": true } }""");
        Assert.True(CustomerRedactions.Load(_root, Customer)!.Company!.NoLogo);
    }

    [Fact]
    public void IsEmpty_counts_the_checkboxes()
    {
        Assert.True(new CompanyTemplate().IsEmpty);
        Assert.False(new CompanyTemplate { NoConfidentiality = true }.IsEmpty);
        Assert.False(new CompanyTemplate { NoLogo = true }.IsEmpty);
        // false is still a value before cleanup; after saving (see above) it no longer is.
        Assert.False(new CompanyTemplate { NoLogo = false }.IsEmpty);
    }

    [Fact]
    public void Redaction_version_follows_the_checkboxes()
    {
        CustomerRedactions.Update(_root, Customer, r => r.Company = new CompanyTemplate { Name = "ZZZ QA Customer Company", NoLogo = true });
        Assert.Equal(3, CustomerRedactions.Load(_root, Customer)!.Version);
        // Counter-check: check box cleared, company details stay → format 2 again; none at all → 1.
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
        CompanyTemplates.Update(_root, t => { t.Name = "ZZZ QA Company"; t.NoLogo = true; t.NoConfidentiality = true; });
        var text = File.ReadAllText(CompanyPath);
        Assert.DoesNotContain("NoLogo", text, StringComparison.Ordinal);
        Assert.DoesNotContain("NoConfidentiality", text, StringComparison.Ordinal);
        // Entered by hand: a later save removes them.
        File.WriteAllText(CompanyPath, """{ "Version": 1, "Name": "ZZZ QA Company", "NoLogo": true, "NoConfidentiality": true }""");
        Assert.True(CompanyTemplates.LoadFrom(_root)!.NoLogo);
        CompanyTemplates.Update(_root, t => t.Phone = "0000 111");
        var read = CompanyTemplates.LoadFrom(_root)!;
        Assert.Null(read.NoLogo);
        Assert.Null(read.NoConfidentiality);
        Assert.Equal("ZZZ QA Company", read.Name);
    }

    [Fact]
    public void ImportLogo_can_keep_the_other_format_until_the_caller_registered_the_new_one()
    {
        CompanyTemplates.ImportLogo(_root, Png);
        Assert.Equal("company-logo.jpg", CompanyTemplates.ImportLogo(_root, TestImages.Jpeg, removeOthers: false));
        Assert.True(File.Exists(Path.Combine(_root, "company-logo.png")));
        Assert.True(File.Exists(Path.Combine(_root, "company-logo.jpg")));
        CompanyTemplates.RemoveLogos(_root, keep: "company-logo.jpg");
        Assert.False(File.Exists(Path.Combine(_root, "company-logo.png")));
        Assert.True(File.Exists(Path.Combine(_root, "company-logo.jpg")));
        // Counter-check: the default removes the other format immediately.
        CompanyTemplates.ImportLogo(_root, Png);
        Assert.False(File.Exists(Path.Combine(_root, "company-logo.jpg")));
    }

    [Fact]
    public void RemoveLogos_deletes_nothing_in_a_linked_folder()
    {
        var real = Path.Combine(_root, "real");
        Directory.CreateDirectory(real);
        File.WriteAllBytes(Path.Combine(real, "company-logo.png"), Png);
        var linked = Path.Combine(_root, "verknuepft");
        TestJunction.Create(linked, real);
        try
        {
            CompanyTemplates.RemoveLogos(linked);
            Assert.True(File.Exists(Path.Combine(real, "company-logo.png")));
            // Counter-check: in the real folder it is deleted.
            CompanyTemplates.RemoveLogos(real);
            Assert.False(File.Exists(Path.Combine(real, "company-logo.png")));
        }
        finally
        {
            Directory.Delete(linked);
        }
    }
}
