using System.ComponentModel;
using ItDoku.Core.Model;
using ItDoku.Report;
using ItDoku.ViewModels;

namespace ItDoku.Tests;

/// <summary>
/// Company template in the UI: color preview, logo selection, "Company template" window (global) and the "Company details for
/// this customer" card in the Edit document step.
/// </summary>
public sealed partial class WizardViewModelTests
{
    private static readonly byte[] FirmPng = TestImages.Png(24, 12, 227, 0, 122);
    private static readonly byte[] OwnFirmPng = TestImages.Png(20, 20, 0, 160, 80);

    private static string TempRoot(string name)
    {
        var root = Path.Combine(Path.GetTempPath(), $"itdoku-vm-{name}-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        return root;
    }

    private static string WriteFile(string root, string name, byte[] content)
    {
        var path = Path.Combine(root, name);
        File.WriteAllBytes(path, content);
        return path;
    }

    // ---------- Color preview ----------

    [Fact]
    public void Company_fields_show_the_color_as_entered_and_as_used()
    {
        var item = new CompanyFieldsItem();
        var changed = new List<string?>();
        item.PropertyChanged += (_, e) => changed.Add(e.PropertyName);

        Assert.Null(item.ColorPreview);
        Assert.Null(item.UsedColor);
        Assert.Equal("Without a color: the default colors.", item.ColorNote);

        // Dark enough: used unchanged.
        item.AccentColor = "1f3864";
        Assert.Equal("#1F3864", item.ColorPreview);
        Assert.Equal("#1F3864", item.UsedColor);
        Assert.Equal("Is used as entered.", item.ColorNote);
        Assert.Contains(nameof(CompanyFieldsItem.ColorPreview), changed);
        Assert.Contains(nameof(CompanyFieldsItem.UsedColor), changed);
        Assert.Contains(nameof(CompanyFieldsItem.ColorNote), changed);

        // Too light: preview as entered, a darker shade is used, and the hint names it.
        item.AccentColor = "#FFFF00";
        Assert.Equal("#FFFF00", item.ColorPreview);
        Assert.NotNull(item.UsedColor);
        Assert.NotEqual("#FFFF00", item.UsedColor);
        Assert.Equal("#" + AccentColors.From("#FFFF00").Title, item.UsedColor);
        Assert.StartsWith("Darkened to #", item.ColorNote, StringComparison.Ordinal);
        Assert.Contains(item.UsedColor!, item.ColorNote, StringComparison.Ordinal);

        // Invalid: no preview, no color, hint on the format.
        item.AccentColor = "#12";
        Assert.Null(item.ColorPreview);
        Assert.Null(item.UsedColor);
        Assert.StartsWith("Enter as #RRGGBB", item.ColorNote, StringComparison.Ordinal);
        item.AccentColor = "   ";
        Assert.Equal("Without a color: the default colors.", item.ColorNote);
    }

    [Fact]
    public void Company_fields_round_trip_and_empty_fields_become_null()
    {
        var item = new CompanyFieldsItem();
        item.LoadFields(new CompanyTemplate { Name = "ZZZ QA Company", Address = "1 Sample Street\nZZZ QA Town", AccentColor = "#1F3864" });
        Assert.Equal("ZZZ QA Company", item.Name);
        Assert.Equal("", item.Phone);
        item.Phone = "   ";
        item.Web = " https://company.example.invalid ";
        var t = item.ToTemplate();
        Assert.Equal("ZZZ QA Company", t.Name);
        Assert.Equal("1 Sample Street\nZZZ QA Town", t.Address);
        Assert.Null(t.Phone);
        Assert.Equal("https://company.example.invalid", t.Web);
        Assert.Null(t.Logo);
        // Without template: everything empty.
        item.LoadFields(null);
        Assert.True(item.ToTemplate().IsEmpty);
    }

    // ---------- Choose logo ----------

    [Fact]
    public void LogoFile_reads_only_local_png_or_jpeg_up_to_the_limit()
    {
        var root = TempRoot("logo");
        try
        {
            var (bytes, message) = LogoFile.Read(@"\\zzzqa.example.invalid\share\logo.png");
            Assert.Null(bytes);
            Assert.StartsWith("The logo must be on this computer", message, StringComparison.Ordinal);

            (bytes, message) = LogoFile.Read(Path.Combine(root, "missing.png"));
            Assert.Null(bytes);
            Assert.StartsWith("Logo not readable: ", message, StringComparison.Ordinal);

            (bytes, message) = LogoFile.Read(WriteFile(root, "text.png", "no image"u8.ToArray()));
            Assert.Null(bytes);
            Assert.Equal("The logo must be a PNG or JPEG image.", message);

            var huge = new byte[CustomerRedactions.MaxLogoBytes + 1];
            FirmPng.CopyTo(huge, 0);
            (bytes, message) = LogoFile.Read(WriteFile(root, "large.png", huge));
            Assert.Null(bytes);
            Assert.Equal($"The logo is larger than {CustomerRedactions.MaxLogoBytes / 1024 / 1024} MB.", message);

            // Counter-checks: exactly at the limit, PNG and JPEG.
            var max = new byte[CustomerRedactions.MaxLogoBytes];
            FirmPng.CopyTo(max, 0);
            (bytes, _) = LogoFile.Read(WriteFile(root, "limit.png", max));
            // Read; the bytes appended after the end of the image are dropped.
            Assert.Equal(FirmPng, bytes);
            (bytes, message) = LogoFile.Read(WriteFile(root, "company.png", FirmPng));
            Assert.Equal(FirmPng, bytes);
            Assert.Equal("New logo selected (company.png); it is applied when saving.", message);
            (bytes, _) = LogoFile.Read(WriteFile(root, "company.jpg", TestImages.Jpeg));
            Assert.Equal(TestImages.Jpeg, bytes);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    // ---------- "Company template" window ----------

    [Fact]
    public async Task Company_template_window_saves_fields_and_logo_and_reports_saved()
    {
        var root = TempRoot("company");
        try
        {
            var shell = new FakeShell();
            var vm = new CompanyTemplateViewModel(root, shell);
            Assert.False(vm.Blocked);
            Assert.True(vm.SaveCommand.CanExecute(null));
            Assert.Equal(root, vm.OutputRoot);
            Assert.Equal("No company logo.", vm.LogoStatus);
            var saved = 0;
            vm.Saved += (_, _) => saved++;

            vm.Name = " ZZZ QA IT Services ";
            vm.Phone = "0000 111";
            vm.AccentColor = "e3007a";
            vm.Confidentiality = "ZZZ QA confidential";
            // Cancel in the dialog changes nothing.
            shell.PickedImage = null;
            vm.ChooseLogoCommand.Execute(null);
            Assert.Equal("No company logo.", vm.LogoStatus);
            shell.PickedImage = WriteFile(root, "source.png", FirmPng);
            vm.ChooseLogoCommand.Execute(null);
            Assert.StartsWith("New logo selected", vm.LogoStatus, StringComparison.Ordinal);
            await vm.SaveCommand.ExecuteAsync(null);

            Assert.Equal("Saved.", vm.Status);
            Assert.Equal(1, saved);
            var t = CompanyTemplates.LoadFrom(root)!;
            Assert.Equal("ZZZ QA IT Services", t.Name);
            Assert.Equal("0000 111", t.Phone);
            Assert.Equal("#E3007A", t.AccentColor);
            Assert.Equal("ZZZ QA confidential", t.Confidentiality);
            Assert.Equal("company-logo.png", t.Logo);
            Assert.Equal(FirmPng, File.ReadAllBytes(Path.Combine(root, "company-logo.png")));

            // Reopened: shows what was saved; saving without a logo change keeps the logo, an emptied field becomes null.
            var again = new CompanyTemplateViewModel(root, shell);
            Assert.Equal("ZZZ QA IT Services", again.Name);
            Assert.Equal("#E3007A", again.AccentColor);
            Assert.Equal("Company logo saved (company-logo.png).", again.LogoStatus);
            again.Phone = "";
            await again.SaveCommand.ExecuteAsync(null);
            t = CompanyTemplates.LoadFrom(root)!;
            Assert.Null(t.Phone);
            Assert.Equal("company-logo.png", t.Logo);
            Assert.True(File.Exists(Path.Combine(root, "company-logo.png")));

            // JPEG replaces PNG: only one format remains.
            shell.PickedImage = WriteFile(root, "source.jpg", TestImages.Jpeg);
            again.ChooseLogoCommand.Execute(null);
            await again.SaveCommand.ExecuteAsync(null);
            Assert.Equal("company-logo.jpg", CompanyTemplates.LoadFrom(root)!.Logo);
            Assert.False(File.Exists(Path.Combine(root, "company-logo.png")));
            Assert.True(File.Exists(Path.Combine(root, "company-logo.jpg")));

            // Remove: entry and file gone.
            again.RemoveLogoCommand.Execute(null);
            Assert.Equal("No company logo (removed when saving).", again.LogoStatus);
            await again.SaveCommand.ExecuteAsync(null);
            Assert.Null(CompanyTemplates.LoadFrom(root)!.Logo);
            Assert.DoesNotContain(CompanyTemplates.LogoNames, n => File.Exists(Path.Combine(root, n)));
            Assert.Equal("ZZZ QA IT Services", CompanyTemplates.LoadFrom(root)!.Name);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task Company_template_window_rejects_invalid_input_without_writing()
    {
        var root = TempRoot("company");
        try
        {
            var shell = new FakeShell();
            var vm = new CompanyTemplateViewModel(root, shell);
            var saved = 0;
            vm.Saved += (_, _) => saved++;
            shell.PickedImage = WriteFile(root, "source.png", FirmPng);
            vm.ChooseLogoCommand.Execute(null);

            vm.Name = "ZZZ QA Company";
            vm.AccentColor = "purple";
            await vm.SaveCommand.ExecuteAsync(null);
            Assert.StartsWith("Not saved: Accent color", vm.Status, StringComparison.Ordinal);
            vm.AccentColor = "";
            vm.Address = new string('a', CompanyTemplate.MaxAddress + 1);
            await vm.SaveCommand.ExecuteAsync(null);
            Assert.StartsWith("Not saved: Postal address", vm.Status, StringComparison.Ordinal);
            Assert.Equal(0, saved);
            Assert.False(File.Exists(CompanyTemplates.PathIn(root)));
            Assert.DoesNotContain(CompanyTemplates.LogoNames, n => File.Exists(Path.Combine(root, n)));

            // Counter-check: corrected, it is saved (including the pending logo).
            vm.Address = "1 Sample Street";
            await vm.SaveCommand.ExecuteAsync(null);
            Assert.Equal(1, saved);
            Assert.Equal("1 Sample Street", CompanyTemplates.LoadFrom(root)!.Address);
            Assert.True(File.Exists(Path.Combine(root, "company-logo.png")));
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Theory]
    [InlineData("newer")]
    [InlineData("broken")]
    public async Task Company_template_window_is_blocked_for_a_newer_or_unreadable_file(string kind)
    {
        var root = TempRoot("company");
        try
        {
            var shell = new FakeShell();
            var templateFile = CompanyTemplates.PathIn(root);
            File.WriteAllText(templateFile, kind == "newer"
                ? $$"""{ "Version": {{CompanyTemplate.CurrentVersion + 1}}, "Name": "ZZZ QA future", "Logo": "company-logo.png" }"""
                : "{ broken");
            var logo = WriteFile(root, "company-logo.png", FirmPng);
            var bytes = File.ReadAllBytes(templateFile);

            var vm = new CompanyTemplateViewModel(root, shell);
            Assert.True(vm.Blocked);
            Assert.False(vm.SaveCommand.CanExecute(null));
            Assert.False(vm.ChooseLogoCommand.CanExecute(null));
            Assert.False(vm.RemoveLogoCommand.CanExecute(null));
            Assert.Contains(kind == "newer" ? "newer ITDoku version" : "could not be read", vm.Status, StringComparison.Ordinal);
            var saved = 0;
            vm.Saved += (_, _) => saved++;

            // Even if saving is triggered anyway: file byte-identical, logo neither replaced nor deleted.
            vm.Name = "ZZZ QA new";
            vm.RemoveLogoCommand.Execute(null);
            await vm.SaveCommand.ExecuteAsync(null);
            shell.PickedImage = WriteFile(root, "source.jpg", TestImages.Jpeg);
            vm.ChooseLogoCommand.Execute(null);
            await vm.SaveCommand.ExecuteAsync(null);
            Assert.Equal(bytes, File.ReadAllBytes(templateFile));
            Assert.Equal(FirmPng, File.ReadAllBytes(logo));
            Assert.False(File.Exists(Path.Combine(root, "company-logo.jpg")));
            Assert.Equal(0, saved);
            Assert.NotEqual("Saved.", vm.Status);

            // Positive control: the same file in the current version is not locked and is saved.
            File.WriteAllText(templateFile, $$"""{ "Version": {{CompanyTemplate.CurrentVersion}}, "Name": "ZZZ QA old" }""");
            var ok = new CompanyTemplateViewModel(root, shell);
            Assert.False(ok.Blocked);
            Assert.True(ok.ChooseLogoCommand.CanExecute(null));
            Assert.True(ok.RemoveLogoCommand.CanExecute(null));
            Assert.Equal("ZZZ QA old", ok.Name);
            ok.Name = "ZZZ QA new";
            await ok.SaveCommand.ExecuteAsync(null);
            Assert.Equal("ZZZ QA new", CompanyTemplates.LoadFrom(root)!.Name);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task Company_template_window_does_not_overwrite_a_file_that_became_newer_while_open()
    {
        var root = TempRoot("company");
        try
        {
            var shell = new FakeShell();
            CompanyTemplates.Update(root, t => t.Name = "ZZZ QA old");
            var vm = new CompanyTemplateViewModel(root, shell);
            Assert.False(vm.Blocked);
            // Meanwhile saved by a newer ITDoku version.
            var templateFile = CompanyTemplates.PathIn(root);
            File.WriteAllText(templateFile, $$"""{ "Version": {{CompanyTemplate.CurrentVersion + 1}}, "Name": "ZZZ QA future" }""");
            var bytes = File.ReadAllBytes(templateFile);
            var saved = 0;
            vm.Saved += (_, _) => saved++;
            shell.PickedImage = WriteFile(root, "source.png", FirmPng);
            vm.ChooseLogoCommand.Execute(null);
            vm.Name = "ZZZ QA new";
            await vm.SaveCommand.ExecuteAsync(null);
            Assert.StartsWith("Not saved:", vm.Status, StringComparison.Ordinal);
            Assert.Equal(bytes, File.ReadAllBytes(templateFile));
            Assert.DoesNotContain(CompanyTemplates.LogoNames, n => File.Exists(Path.Combine(root, n)));
            Assert.Equal(0, saved);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task Company_template_window_keeps_the_logo_pending_when_it_cannot_be_stored()
    {
        var root = TempRoot("company");
        try
        {
            var shell = new FakeShell();
            var vm = new CompanyTemplateViewModel(root, shell);
            var saved = 0;
            vm.Saved += (_, _) => saved++;
            // A folder with the logo's name: applying it fails.
            var blocker = Path.Combine(root, "company-logo.png");
            Directory.CreateDirectory(blocker);
            shell.PickedImage = WriteFile(root, "source.png", FirmPng);
            vm.ChooseLogoCommand.Execute(null);
            vm.Name = "ZZZ QA Company";
            await vm.SaveCommand.ExecuteAsync(null);
            Assert.StartsWith("Details saved, company logo not applied: ", vm.Status, StringComparison.Ordinal);
            Assert.Equal(0, saved);
            Assert.Null(CompanyTemplates.LoadFrom(root)!.Logo);
            Assert.Equal("ZZZ QA Company", CompanyTemplates.LoadFrom(root)!.Name);

            // Counter-check: without the obstacle the pending logo is applied.
            Directory.Delete(blocker);
            await vm.SaveCommand.ExecuteAsync(null);
            Assert.Equal(1, saved);
            Assert.Equal("company-logo.png", CompanyTemplates.LoadFrom(root)!.Logo);
            Assert.Equal("ZZZ QA Company", CompanyTemplates.LoadFrom(root)!.Name);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    /// <summary>State of the window at the moment Busy changes.</summary>
    private sealed record BusySnapshot(bool Busy, bool Editable, bool Save, bool Choose, bool Remove, string? Status);

    private static System.Collections.Concurrent.ConcurrentQueue<BusySnapshot> RecordBusy(CompanyTemplateViewModel vm)
    {
        var log = new System.Collections.Concurrent.ConcurrentQueue<BusySnapshot>();
        vm.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(CompanyTemplateViewModel.Busy))
                log.Enqueue(new BusySnapshot(vm.Busy, vm.Editable, vm.SaveCommand.CanExecute(null), vm.ChooseLogoCommand.CanExecute(null),
                    vm.RemoveLogoCommand.CanExecute(null), vm.Status));
        };
        return log;
    }

    private static void AssertFree(CompanyTemplateViewModel vm)
    {
        Assert.False(vm.Busy);
        Assert.True(vm.Editable);
        Assert.True(vm.SaveCommand.CanExecute(null));
        Assert.True(vm.ChooseLogoCommand.CanExecute(null));
        Assert.True(vm.RemoveLogoCommand.CanExecute(null));
    }

    [Fact]
    public async Task Company_template_window_locks_its_buttons_while_saving()
    {
        var root = TempRoot("company");
        try
        {
            var shell = new FakeShell();
            var vm = new CompanyTemplateViewModel(root, shell);
            var log = RecordBusy(vm);
            var editableChanged = 0;
            vm.PropertyChanged += (_, e) => { if (e.PropertyName == nameof(CompanyTemplateViewModel.Editable)) Interlocked.Increment(ref editableChanged); };
            bool? busyAtSaved = null;
            vm.Saved += (_, _) => busyAtSaved = vm.Busy;
            var statusWhileBusy = new System.Collections.Concurrent.ConcurrentQueue<string?>();
            vm.PropertyChanged += (_, e) => { if (e.PropertyName == nameof(CompanyTemplateViewModel.Status) && vm.Busy) statusWhileBusy.Enqueue(vm.Status); };
            AssertFree(vm);

            shell.PickedImage = WriteFile(root, "source.png", FirmPng);
            vm.ChooseLogoCommand.Execute(null);
            vm.Name = "ZZZ QA Company";
            await vm.SaveCommand.ExecuteAsync(null);

            // While saving: everything locked, including choosing and removing the logo (they do not run by themselves).
            var snapshots = log.ToArray();
            Assert.Equal(2, snapshots.Length);
            Assert.Equal(new BusySnapshot(true, false, false, false, false, snapshots[0].Status), snapshots[0]);
            Assert.Contains("Saving …", statusWhileBusy);
            // Afterwards free again, and only then does the window report "saved".
            // (SaveCommand itself is still running at this moment; it is free after the await, see AssertFree.)
            Assert.Equal(new BusySnapshot(false, true, snapshots[1].Save, true, true, "Saved."), snapshots[1]);
            Assert.Equal(2, editableChanged);
            Assert.False(busyAtSaved);
            AssertFree(vm);
            Assert.Equal("company-logo.png", CompanyTemplates.LoadFrom(root)!.Logo);

            // Invalid input: nothing is saved at all, Busy never changes.
            log.Clear();
            vm.AccentColor = "purple";
            await vm.SaveCommand.ExecuteAsync(null);
            Assert.StartsWith("Not saved: Accent color", vm.Status, StringComparison.Ordinal);
            Assert.Empty(log);
            AssertFree(vm);

            // Error while applying the logo: even then the window is usable again afterwards.
            vm.AccentColor = "";
            File.Delete(Path.Combine(root, "company-logo.png"));
            Directory.CreateDirectory(Path.Combine(root, "company-logo.png"));
            shell.PickedImage = WriteFile(root, "source2.png", OwnFirmPng);
            vm.ChooseLogoCommand.Execute(null);
            await vm.SaveCommand.ExecuteAsync(null);
            Assert.StartsWith("Details saved, company logo not applied: ", vm.Status, StringComparison.Ordinal);
            Assert.True(Assert.Single(log, s => s.Busy) is { Save: false, Choose: false, Remove: false, Editable: false });
            AssertFree(vm);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    // ---------- Open company template from the wizard ----------

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData(@"\\zzzqa.example.invalid\share")]
    public async Task Edit_company_template_needs_a_local_output_folder(string output)
    {
        var (vm, _, shell) = Create();
        vm.OutputDirectory = output;
        await vm.EditCompanyTemplateCommand.ExecuteAsync(null);
        Assert.Equal("Company template: first choose a local output folder (not on the network).", vm.Error);
        Assert.Empty(shell.CompanyTemplates);

        // Positive control: locally the window gets a model for exactly this folder, and the error is gone.
        var root = TempRoot("company");
        try
        {
            vm.OutputDirectory = root;
            await vm.EditCompanyTemplateCommand.ExecuteAsync(null);
            Assert.Null(vm.Error);
            var template = Assert.Single(shell.CompanyTemplates);
            Assert.Equal(root, template.OutputRoot);
            Assert.False(template.Blocked);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task Edit_company_template_opens_even_with_an_unreadable_file_but_blocked()
    {
        var (vm, _, shell) = Create();
        var root = TempRoot("company");
        try
        {
            File.WriteAllText(CompanyTemplates.PathIn(root), "{ broken");
            vm.OutputDirectory = root;
            await vm.EditCompanyTemplateCommand.ExecuteAsync(null);
            Assert.Null(vm.Error);
            Assert.True(Assert.Single(shell.CompanyTemplates).Blocked);
            Assert.Equal("{ broken", File.ReadAllText(CompanyTemplates.PathIn(root)));
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    // ---------- "Company details for this customer" card ----------

    /// <summary>Global template with company logo in the output folder.</summary>
    private static void GlobalCompany(string root)
    {
        var logo = CompanyTemplates.ImportLogo(root, FirmPng);
        CompanyTemplates.Update(root, t =>
        {
            t.Name = "ZZZ QA Company global";
            t.Address = "1 Sample Street\n  ZZZ QA Town\n";
            t.AccentColor = "#1F7A3D";
            t.Confidentiality = "ZZZ QA global confidential";
            t.Logo = logo;
        });
    }

    private static string CompanyCustomerDir(string root) => RunStore.CustomerDirectory(root, "ZZZ QA Customer");

    [Fact]
    public async Task Redaction_company_card_shows_the_global_values_as_hints()
    {
        var (vm, _, root) = CreateForRedaction();
        try
        {
            var run = RedactionRun(root, RedactionWin("192.0.2.10", "zzzqa-srv01", "ZZZQA-SN-1"));
            vm.RunDirectory = run;
            await vm.OpenRedactionCommand.ExecuteAsync(null);
            var card = vm.RedactionCompany;
            // Without company template.
            Assert.Equal("Empty: nothing entered in the company template either.", card.NameHint);
            Assert.False(card.GlobalHasLogo);
            Assert.Equal("No own company logo; the company template has none either.", vm.CompanyLogoStatus);
            Assert.Equal("Without a color: the default colors.", card.ColorNote);
            Assert.Equal("", card.GlobalProblem);

            GlobalCompany(root);
            CustomerRedactions.Update(root, "ZZZ QA Customer", r => r.Company = new CompanyTemplate { Phone = "0000 222", NoConfidentiality = true });
            await vm.OpenRedactionCommand.ExecuteAsync(null);
            Assert.Equal("Empty: from the company template – ZZZ QA Company global", card.NameHint);
            Assert.Equal("Empty: from the company template – 1 Sample Street, ZZZ QA Town", card.AddressHint);
            Assert.Equal("Empty: from the company template – ZZZ QA global confidential", card.ConfidentialityHint);
            Assert.Equal("Empty: nothing entered in the company template either.", card.PhoneHint);
            Assert.True(card.GlobalHasLogo);
            Assert.Equal("No own company logo: the one from the company template applies.", vm.CompanyLogoStatus);
            Assert.Equal("Without a color: those of the company template (#1F7A3D).", card.ColorNote);
            // Saved customer override.
            Assert.Equal("0000 222", card.Phone);
            Assert.Equal("", card.Name);
            Assert.True(card.NoConfidentiality);
            Assert.False(card.NoLogo);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task An_unreadable_company_template_does_not_block_the_redaction()
    {
        var (vm, _, root) = CreateForRedaction();
        try
        {
            var run = RedactionRun(root, RedactionWin("192.0.2.10", "zzzqa-srv01", "ZZZQA-SN-1"));
            var templateFile = CompanyTemplates.PathIn(root);
            File.WriteAllText(templateFile, "{ broken");
            vm.RunDirectory = run;
            vm.Step = WizardStep.Result;
            await vm.OpenRedactionCommand.ExecuteAsync(null);
            Assert.Null(vm.Error);
            Assert.Equal(WizardStep.Redaction, vm.Step);
            Assert.StartsWith("Company template not readable:", vm.RedactionCompany.GlobalProblem, StringComparison.Ordinal);
            Assert.True(vm.RedactionCompany.GlobalUnknown);
            // The hints claim nothing about the (unknown) values of the template.
            Assert.Equal("Empty: value from the company template (currently not readable).", vm.RedactionCompany.NameHint);
            Assert.Equal("Empty: value from the company template (currently not readable).", vm.RedactionCompany.ConfidentialityHint);
            Assert.Equal("No own company logo: the one from the company template applies (currently not readable).", vm.CompanyLogoStatus);

            vm.RedactionCompany.Name = "ZZZ QA Company Customer";
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.Contains("Saved", vm.RedactionStatus, StringComparison.Ordinal);
            Assert.Equal("ZZZ QA Company Customer", CustomerRedactions.Load(root, "ZZZ QA Customer")!.Company!.Name);
            Assert.Equal("{ broken", File.ReadAllText(templateFile));

            // Counter-check: readable again, the hints are specific.
            File.WriteAllText(templateFile, """{ "Version": 1, "Name": "ZZZ QA Company global" }""");
            await vm.OpenRedactionCommand.ExecuteAsync(null);
            Assert.False(vm.RedactionCompany.GlobalUnknown);
            Assert.Equal("Empty: nothing entered in the company template either.", vm.RedactionCompany.ConfidentialityHint);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task Company_logo_status_follows_the_no_logo_checkbox()
    {
        var (vm, shell, root) = CreateForRedaction();
        try
        {
            GlobalCompany(root);
            var run = RedactionRun(root, RedactionWin("192.0.2.10", "zzzqa-srv01", "ZZZQA-SN-1"));
            vm.RunDirectory = run;
            await vm.OpenRedactionCommand.ExecuteAsync(null);
            Assert.True(vm.RedactionCompany.ConfidentialityEnabled);
            vm.RedactionCompany.NoConfidentiality = true;
            Assert.False(vm.RedactionCompany.ConfidentialityEnabled);

            Assert.Equal("No own company logo: the one from the company template applies.", vm.CompanyLogoStatus);
            vm.RedactionCompany.NoLogo = true;
            Assert.Equal("No company logo for this customer (checkbox).", vm.CompanyLogoStatus);
            vm.RedactionCompany.NoLogo = false;
            Assert.Equal("No own company logo: the one from the company template applies.", vm.CompanyLogoStatus);

            // With own logo: the checkbox says that it stays saved but does not appear.
            shell.PickedImage = WriteFile(root, "own.png", OwnFirmPng);
            vm.ChooseCompanyLogoCommand.Execute(null);
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.Equal("Own company logo saved (company-logo.png).", vm.CompanyLogoStatus);
            vm.RedactionCompany.NoLogo = true;
            Assert.Equal("No company logo for this customer (checkbox). Their own (company-logo.png) remains stored.", vm.CompanyLogoStatus);
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.True(File.Exists(Path.Combine(CompanyCustomerDir(root), "company-logo.png")));
            var company = CustomerRedactions.Load(root, "ZZZ QA Customer")!.Company!;
            Assert.True(company.NoLogo);
            Assert.Equal("company-logo.png", company.Logo);
            Assert.DoesNotContain("class=\"logo company\"", MainHtml(run), StringComparison.Ordinal);
            // Reopened: checkbox and status as saved.
            await vm.OpenRedactionCommand.ExecuteAsync(null);
            Assert.True(vm.RedactionCompany.NoLogo);
            Assert.StartsWith("No company logo for this customer (checkbox).", vm.CompanyLogoStatus, StringComparison.Ordinal);
            // Counter-check: checkbox cleared, the own logo is back in the document.
            vm.RedactionCompany.NoLogo = false;
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.Contains(Convert.ToBase64String(OwnFirmPng), MainHtml(run), StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task An_unregistered_firm_logo_in_the_customer_folder_is_only_deleted_on_request()
    {
        var (vm, _, root) = CreateForRedaction();
        try
        {
            var run = RedactionRun(root, RedactionWin("192.0.2.10", "zzzqa-srv01", "ZZZQA-SN-1"));
            // Is there but not entered (e.g. placed by hand).
            var stray = Path.Combine(CompanyCustomerDir(root), "company-logo.png");
            File.WriteAllBytes(stray, OwnFirmPng);
            vm.RunDirectory = run;
            await vm.OpenRedactionCommand.ExecuteAsync(null);
            vm.RedactionIntroduction = "ZZZ QA introduction";
            vm.RedactionCompany.Name = "ZZZ QA Company Customer";
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.StartsWith("Saved", vm.RedactionStatus, StringComparison.Ordinal);
            Assert.Equal(OwnFirmPng, File.ReadAllBytes(stray));
            Assert.Null(CustomerRedactions.Load(root, "ZZZ QA Customer")!.Company!.Logo);
            // "Remove" without an entered logo: even then the file stays.
            vm.RemoveCompanyLogoCommand.Execute(null);
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.True(File.Exists(stray));
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task Redaction_saves_company_overrides_and_checkboxes()
    {
        var (vm, _, root) = CreateForRedaction();
        try
        {
            GlobalCompany(root);
            var run = RedactionRun(root, RedactionWin("192.0.2.10", "zzzqa-srv01", "ZZZQA-SN-1"));
            vm.RunDirectory = run;
            await vm.OpenRedactionCommand.ExecuteAsync(null);
            Assert.Contains("ZZZ QA global confidential", MainHtml(run), StringComparison.Ordinal);

            vm.RedactionCompany.Name = "ZZZ QA Company Customer";
            vm.RedactionCompany.AccentColor = "e3007a";
            vm.RedactionCompany.NoConfidentiality = true;
            vm.RedactionCompany.NoLogo = true;
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.StartsWith("Saved", vm.RedactionStatus, StringComparison.Ordinal);
            var company = CustomerRedactions.Load(root, "ZZZ QA Customer")!.Company!;
            Assert.Equal("ZZZ QA Company Customer", company.Name);
            Assert.Equal("#E3007A", company.AccentColor);
            Assert.True(company.NoConfidentiality);
            Assert.True(company.NoLogo);
            Assert.Null(company.Address); // empty: global applies
            var html = MainHtml(run);
            Assert.Contains("ZZZ QA Company Customer", html, StringComparison.Ordinal);
            Assert.DoesNotContain("ZZZ QA global confidential", html, StringComparison.Ordinal);
            Assert.DoesNotContain("class=\"logo company\"", html, StringComparison.Ordinal);
            Assert.Contains("1 Sample Street", html, StringComparison.Ordinal);

            // Counter-check: checkbox cleared, the confidentiality note and global company logo back in the document; the
            // checkboxes are no longer in the file.
            vm.RedactionCompany.NoConfidentiality = false;
            vm.RedactionCompany.NoLogo = false;
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            company = CustomerRedactions.Load(root, "ZZZ QA Customer")!.Company!;
            Assert.Null(company.NoConfidentiality);
            Assert.Null(company.NoLogo);
            html = MainHtml(run);
            Assert.Contains("ZZZ QA global confidential", html, StringComparison.Ordinal);
            Assert.Contains("class=\"logo company\"", html, StringComparison.Ordinal);

            // Everything cleared: no override any more.
            vm.RedactionCompany.Name = "";
            vm.RedactionCompany.AccentColor = " ";
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.Null(CustomerRedactions.Load(root, "ZZZ QA Customer")!.Company);
            Assert.Contains("ZZZ QA Company global", MainHtml(run), StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task An_invalid_company_color_is_rejected_before_asking_about_word()
    {
        var (vm, shell, root) = CreateForRedaction();
        try
        {
            var run = RedactionRun(root, RedactionWin("192.0.2.10", "zzzqa-srv01", "ZZZQA-SN-1"));
            CustomerRedactions.Update(root, "ZZZ QA Customer", r => r.Introduction = "ZZZ QA introduction");
            var file = CustomerRedactions.PathIn(CompanyCustomerDir(root));
            var bytes = File.ReadAllBytes(file);
            // Word edited by hand: without the upfront check, the confirmation would now appear.
            var word = ReportWriter.MainFiles(run, "ZZZ QA Customer", RedactionDate).Word;
            File.SetLastWriteTimeUtc(word, File.GetLastWriteTimeUtc(word).AddMinutes(10));
            vm.RunDirectory = run;
            await vm.OpenRedactionCommand.ExecuteAsync(null);

            vm.RedactionCompany.AccentColor = "purple";
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.StartsWith("Not saved:", vm.RedactionStatus, StringComparison.Ordinal);
            Assert.Contains("Accent color", vm.RedactionStatus, StringComparison.Ordinal);
            Assert.Empty(shell.Confirmations);
            Assert.Equal(bytes, File.ReadAllBytes(file));

            // Company name too long: likewise before the confirmation.
            vm.RedactionCompany.AccentColor = "";
            vm.RedactionCompany.Name = new string('n', RedactionLimits.MaxShortText + 1);
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.StartsWith("Not saved:", vm.RedactionStatus, StringComparison.Ordinal);
            Assert.Empty(shell.Confirmations);
            Assert.Equal(bytes, File.ReadAllBytes(file));

            // Counter-check: valid color, then the confirmation appears exactly once, and with "Yes" it is saved.
            vm.RedactionCompany.Name = "";
            vm.RedactionCompany.AccentColor = "#00AA00";
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.Single(shell.Confirmations);
            Assert.Equal("#00AA00", CustomerRedactions.Load(root, "ZZZ QA Customer")!.Company!.AccentColor);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task Own_firm_logo_is_stored_in_the_customer_folder_and_removed_again()
    {
        var (vm, shell, root) = CreateForRedaction();
        try
        {
            GlobalCompany(root);
            var globalLogo = Path.Combine(root, "company-logo.png");
            var run = RedactionRun(root, RedactionWin("192.0.2.10", "zzzqa-srv01", "ZZZQA-SN-1"));
            vm.RunDirectory = run;
            await vm.OpenRedactionCommand.ExecuteAsync(null);
            var own = Path.Combine(CompanyCustomerDir(root), "company-logo.png");

            // Invalid file: nothing pending.
            shell.PickedImage = WriteFile(root, "not-an-image.png", "no image"u8.ToArray());
            vm.ChooseCompanyLogoCommand.Execute(null);
            Assert.Equal("The logo must be a PNG or JPEG image.", vm.CompanyLogoStatus);
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.False(File.Exists(own));

            shell.PickedImage = WriteFile(root, "own.png", OwnFirmPng);
            vm.ChooseCompanyLogoCommand.Execute(null);
            Assert.StartsWith("New logo selected", vm.CompanyLogoStatus, StringComparison.Ordinal);
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.StartsWith("Saved", vm.RedactionStatus, StringComparison.Ordinal);
            Assert.Equal(OwnFirmPng, File.ReadAllBytes(own));
            // Only the logo, without other details: the override is kept.
            Assert.Equal("company-logo.png", CustomerRedactions.Load(root, "ZZZ QA Customer")!.Company!.Logo);
            Assert.Equal("Own company logo saved (company-logo.png).", vm.CompanyLogoStatus);
            var html = MainHtml(run);
            Assert.Contains(Convert.ToBase64String(OwnFirmPng), html, StringComparison.Ordinal);
            Assert.DoesNotContain(Convert.ToBase64String(FirmPng), html, StringComparison.Ordinal);
            // The global company logo in the output folder stays untouched.
            Assert.Equal(FirmPng, File.ReadAllBytes(globalLogo));

            // Another save without change keeps the own logo.
            vm.RedactionIntroduction = "ZZZ QA introduction";
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.True(File.Exists(own));
            Assert.Equal("company-logo.png", CustomerRedactions.Load(root, "ZZZ QA Customer")!.Company!.Logo);

            // Remove: file in the customer folder gone, global logo again; the global one stays byte-identical.
            vm.RemoveCompanyLogoCommand.Execute(null);
            Assert.Equal("No own company logo: the one from the company template applies. The previous one is removed when saving.", vm.CompanyLogoStatus);
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.False(File.Exists(own));
            Assert.Null(CustomerRedactions.Load(root, "ZZZ QA Customer")!.Company);
            Assert.Equal("No own company logo: the one from the company template applies.", vm.CompanyLogoStatus);
            html = MainHtml(run);
            Assert.Contains(Convert.ToBase64String(FirmPng), html, StringComparison.Ordinal);
            Assert.DoesNotContain(Convert.ToBase64String(OwnFirmPng), html, StringComparison.Ordinal);
            Assert.Equal(FirmPng, File.ReadAllBytes(globalLogo));
            Assert.True(File.Exists(CompanyTemplates.PathIn(root)));
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task Own_firm_logo_survives_a_rejected_save()
    {
        var (vm, shell, root) = CreateForRedaction();
        try
        {
            var run = RedactionRun(root, RedactionWin("192.0.2.10", "zzzqa-srv01", "ZZZQA-SN-1"));
            vm.RunDirectory = run;
            await vm.OpenRedactionCommand.ExecuteAsync(null);
            shell.PickedImage = WriteFile(root, "own.png", OwnFirmPng);
            vm.ChooseCompanyLogoCommand.Execute(null);
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            var own = Path.Combine(CompanyCustomerDir(root), "company-logo.png");
            Assert.True(File.Exists(own));

            // Meanwhile saved by a newer version: both remove and replace leave file and logo untouched.
            var file = CustomerRedactions.PathIn(CompanyCustomerDir(root));
            var newer = $$"""{ "Version": {{CustomerRedaction.CurrentVersion + 1}}, "Customer": "ZZZ QA Customer" }""";
            File.WriteAllText(file, newer);
            vm.RemoveCompanyLogoCommand.Execute(null);
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.StartsWith("Not saved:", vm.RedactionStatus, StringComparison.Ordinal);
            Assert.Equal(OwnFirmPng, File.ReadAllBytes(own));
            shell.PickedImage = WriteFile(root, "other.jpg", TestImages.Jpeg);
            vm.ChooseCompanyLogoCommand.Execute(null);
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.StartsWith("Not saved:", vm.RedactionStatus, StringComparison.Ordinal);
            Assert.Equal(OwnFirmPng, File.ReadAllBytes(own));
            Assert.False(File.Exists(Path.Combine(CompanyCustomerDir(root), "company-logo.jpg")));
            Assert.Equal(newer, File.ReadAllText(file));
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task An_own_firm_logo_that_cannot_be_stored_is_reported_and_the_rest_is_saved()
    {
        var (vm, shell, root) = CreateForRedaction();
        try
        {
            var run = RedactionRun(root, RedactionWin("192.0.2.10", "zzzqa-srv01", "ZZZQA-SN-1"));
            vm.RunDirectory = run;
            await vm.OpenRedactionCommand.ExecuteAsync(null);
            var blocker = Path.Combine(CompanyCustomerDir(root), "company-logo.png");
            Directory.CreateDirectory(blocker);
            shell.PickedImage = WriteFile(root, "own.png", OwnFirmPng);
            vm.ChooseCompanyLogoCommand.Execute(null);
            vm.RedactionCompany.Name = "ZZZ QA Company Customer";
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.StartsWith("Company logo not applied", vm.RedactionStatus, StringComparison.Ordinal);
            Assert.Contains("Saved; the document has been regenerated.", vm.RedactionStatus, StringComparison.Ordinal);
            Assert.StartsWith("Company logo not applied: ", vm.CompanyLogoStatus, StringComparison.Ordinal);
            var company = CustomerRedactions.Load(root, "ZZZ QA Customer")!.Company!;
            Assert.Equal("ZZZ QA Company Customer", company.Name);
            Assert.Null(company.Logo);

            // Counter-check: without the obstacle the pending logo is added.
            Directory.Delete(blocker);
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.Equal("company-logo.png", CustomerRedactions.Load(root, "ZZZ QA Customer")!.Company!.Logo);
            Assert.Equal(OwnFirmPng, File.ReadAllBytes(blocker));
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }
}
