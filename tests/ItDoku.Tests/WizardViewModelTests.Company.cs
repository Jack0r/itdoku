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
        Assert.Equal("Ohne Farbe: die Standardfarben.", item.ColorNote);

        // Dark enough: used unchanged.
        item.AccentColor = "1f3864";
        Assert.Equal("#1F3864", item.ColorPreview);
        Assert.Equal("#1F3864", item.UsedColor);
        Assert.Equal("Wird so verwendet.", item.ColorNote);
        Assert.Contains(nameof(CompanyFieldsItem.ColorPreview), changed);
        Assert.Contains(nameof(CompanyFieldsItem.UsedColor), changed);
        Assert.Contains(nameof(CompanyFieldsItem.ColorNote), changed);

        // Too light: preview as entered, a darker shade is used, and the hint names it.
        item.AccentColor = "#FFFF00";
        Assert.Equal("#FFFF00", item.ColorPreview);
        Assert.NotNull(item.UsedColor);
        Assert.NotEqual("#FFFF00", item.UsedColor);
        Assert.Equal("#" + AccentColors.From("#FFFF00").Title, item.UsedColor);
        Assert.StartsWith("Für die Lesbarkeit", item.ColorNote, StringComparison.Ordinal);
        Assert.Contains(item.UsedColor!, item.ColorNote, StringComparison.Ordinal);

        // Invalid: no preview, no color, hint on the format.
        item.AccentColor = "#12";
        Assert.Null(item.ColorPreview);
        Assert.Null(item.UsedColor);
        Assert.StartsWith("Bitte als #RRGGBB", item.ColorNote, StringComparison.Ordinal);
        item.AccentColor = "   ";
        Assert.Equal("Ohne Farbe: die Standardfarben.", item.ColorNote);
    }

    [Fact]
    public void Company_fields_round_trip_and_empty_fields_become_null()
    {
        var item = new CompanyFieldsItem();
        item.LoadFields(new CompanyTemplate { Name = "ZZZ QA Firma", Address = "Musterweg 1\nZZZ QA Stadt", AccentColor = "#1F3864" });
        Assert.Equal("ZZZ QA Firma", item.Name);
        Assert.Equal("", item.Phone);
        item.Phone = "   ";
        item.Web = " https://firma.example.invalid ";
        var t = item.ToTemplate();
        Assert.Equal("ZZZ QA Firma", t.Name);
        Assert.Equal("Musterweg 1\nZZZ QA Stadt", t.Address);
        Assert.Null(t.Phone);
        Assert.Equal("https://firma.example.invalid", t.Web);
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
            var (bytes, message) = LogoFile.Read(@"\\zzzqa.example.invalid\freigabe\logo.png");
            Assert.Null(bytes);
            Assert.StartsWith("Das Logo muss auf diesem Rechner", message, StringComparison.Ordinal);

            (bytes, message) = LogoFile.Read(Path.Combine(root, "fehlt.png"));
            Assert.Null(bytes);
            Assert.StartsWith("Logo nicht lesbar: ", message, StringComparison.Ordinal);

            (bytes, message) = LogoFile.Read(WriteFile(root, "text.png", "kein Bild"u8.ToArray()));
            Assert.Null(bytes);
            Assert.Equal("Das Logo muss ein PNG- oder JPEG-Bild sein.", message);

            var huge = new byte[CustomerRedactions.MaxLogoBytes + 1];
            FirmPng.CopyTo(huge, 0);
            (bytes, message) = LogoFile.Read(WriteFile(root, "gross.png", huge));
            Assert.Null(bytes);
            Assert.Equal($"Das Logo ist größer als {CustomerRedactions.MaxLogoBytes / 1024 / 1024} MB.", message);

            // Counter-checks: exactly at the limit, PNG and JPEG.
            var max = new byte[CustomerRedactions.MaxLogoBytes];
            FirmPng.CopyTo(max, 0);
            (bytes, _) = LogoFile.Read(WriteFile(root, "grenze.png", max));
            // Read; the bytes appended after the end of the image are dropped.
            Assert.Equal(FirmPng, bytes);
            (bytes, message) = LogoFile.Read(WriteFile(root, "firma.png", FirmPng));
            Assert.Equal(FirmPng, bytes);
            Assert.Equal("Neues Logo gewählt (firma.png); wird beim Speichern übernommen.", message);
            (bytes, _) = LogoFile.Read(WriteFile(root, "firma.jpg", TestImages.Jpeg));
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
        var root = TempRoot("firma");
        try
        {
            var shell = new FakeShell();
            var vm = new CompanyTemplateViewModel(root, shell);
            Assert.False(vm.Blocked);
            Assert.True(vm.SaveCommand.CanExecute(null));
            Assert.Equal(root, vm.OutputRoot);
            Assert.Equal("Kein Firmenlogo.", vm.LogoStatus);
            var saved = 0;
            vm.Saved += (_, _) => saved++;

            vm.Name = " ZZZ QA Systemhaus ";
            vm.Phone = "0000 111";
            vm.AccentColor = "e3007a";
            vm.Confidentiality = "ZZZ QA vertraulich";
            // Cancel in the dialog changes nothing.
            shell.PickedImage = null;
            vm.ChooseLogoCommand.Execute(null);
            Assert.Equal("Kein Firmenlogo.", vm.LogoStatus);
            shell.PickedImage = WriteFile(root, "quelle.png", FirmPng);
            vm.ChooseLogoCommand.Execute(null);
            Assert.StartsWith("Neues Logo gewählt", vm.LogoStatus, StringComparison.Ordinal);
            await vm.SaveCommand.ExecuteAsync(null);

            Assert.Equal("Gespeichert.", vm.Status);
            Assert.Equal(1, saved);
            var t = CompanyTemplates.LoadFrom(root)!;
            Assert.Equal("ZZZ QA Systemhaus", t.Name);
            Assert.Equal("0000 111", t.Phone);
            Assert.Equal("#E3007A", t.AccentColor);
            Assert.Equal("ZZZ QA vertraulich", t.Confidentiality);
            Assert.Equal("company-logo.png", t.Logo);
            Assert.Equal(FirmPng, File.ReadAllBytes(Path.Combine(root, "company-logo.png")));

            // Reopened: shows what was saved; saving without a logo change keeps the logo, an emptied field becomes null.
            var again = new CompanyTemplateViewModel(root, shell);
            Assert.Equal("ZZZ QA Systemhaus", again.Name);
            Assert.Equal("#E3007A", again.AccentColor);
            Assert.Equal("Firmenlogo gespeichert (company-logo.png).", again.LogoStatus);
            again.Phone = "";
            await again.SaveCommand.ExecuteAsync(null);
            t = CompanyTemplates.LoadFrom(root)!;
            Assert.Null(t.Phone);
            Assert.Equal("company-logo.png", t.Logo);
            Assert.True(File.Exists(Path.Combine(root, "company-logo.png")));

            // JPEG replaces PNG: only one format remains.
            shell.PickedImage = WriteFile(root, "quelle.jpg", TestImages.Jpeg);
            again.ChooseLogoCommand.Execute(null);
            await again.SaveCommand.ExecuteAsync(null);
            Assert.Equal("company-logo.jpg", CompanyTemplates.LoadFrom(root)!.Logo);
            Assert.False(File.Exists(Path.Combine(root, "company-logo.png")));
            Assert.True(File.Exists(Path.Combine(root, "company-logo.jpg")));

            // Remove: entry and file gone.
            again.RemoveLogoCommand.Execute(null);
            Assert.Equal("Kein Firmenlogo (wird beim Speichern entfernt).", again.LogoStatus);
            await again.SaveCommand.ExecuteAsync(null);
            Assert.Null(CompanyTemplates.LoadFrom(root)!.Logo);
            Assert.DoesNotContain(CompanyTemplates.LogoNames, n => File.Exists(Path.Combine(root, n)));
            Assert.Equal("ZZZ QA Systemhaus", CompanyTemplates.LoadFrom(root)!.Name);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task Company_template_window_rejects_invalid_input_without_writing()
    {
        var root = TempRoot("firma");
        try
        {
            var shell = new FakeShell();
            var vm = new CompanyTemplateViewModel(root, shell);
            var saved = 0;
            vm.Saved += (_, _) => saved++;
            shell.PickedImage = WriteFile(root, "quelle.png", FirmPng);
            vm.ChooseLogoCommand.Execute(null);

            vm.Name = "ZZZ QA Firma";
            vm.AccentColor = "lila";
            await vm.SaveCommand.ExecuteAsync(null);
            Assert.StartsWith("Nicht gespeichert: Akzentfarbe", vm.Status, StringComparison.Ordinal);
            vm.AccentColor = "";
            vm.Address = new string('a', CompanyTemplate.MaxAddress + 1);
            await vm.SaveCommand.ExecuteAsync(null);
            Assert.StartsWith("Nicht gespeichert: Anschrift", vm.Status, StringComparison.Ordinal);
            Assert.Equal(0, saved);
            Assert.False(File.Exists(CompanyTemplates.PathIn(root)));
            Assert.DoesNotContain(CompanyTemplates.LogoNames, n => File.Exists(Path.Combine(root, n)));

            // Counter-check: corrected, it is saved (including the pending logo).
            vm.Address = "Musterweg 1";
            await vm.SaveCommand.ExecuteAsync(null);
            Assert.Equal(1, saved);
            Assert.Equal("Musterweg 1", CompanyTemplates.LoadFrom(root)!.Address);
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
        var root = TempRoot("firma");
        try
        {
            var shell = new FakeShell();
            var firma = CompanyTemplates.PathIn(root);
            File.WriteAllText(firma, kind == "newer"
                ? $$"""{ "Version": {{CompanyTemplate.CurrentVersion + 1}}, "Name": "ZZZ QA künftig", "Logo": "company-logo.png" }"""
                : "{ kaputt");
            var logo = WriteFile(root, "company-logo.png", FirmPng);
            var bytes = File.ReadAllBytes(firma);

            var vm = new CompanyTemplateViewModel(root, shell);
            Assert.True(vm.Blocked);
            Assert.False(vm.SaveCommand.CanExecute(null));
            Assert.False(vm.ChooseLogoCommand.CanExecute(null));
            Assert.False(vm.RemoveLogoCommand.CanExecute(null));
            Assert.Contains(kind == "newer" ? "neueren ITDoku-Version" : "ließ sich nicht lesen", vm.Status, StringComparison.Ordinal);
            var saved = 0;
            vm.Saved += (_, _) => saved++;

            // Even if saving is triggered anyway: file byte-identical, logo neither replaced nor deleted.
            vm.Name = "ZZZ QA neu";
            vm.RemoveLogoCommand.Execute(null);
            await vm.SaveCommand.ExecuteAsync(null);
            shell.PickedImage = WriteFile(root, "quelle.jpg", TestImages.Jpeg);
            vm.ChooseLogoCommand.Execute(null);
            await vm.SaveCommand.ExecuteAsync(null);
            Assert.Equal(bytes, File.ReadAllBytes(firma));
            Assert.Equal(FirmPng, File.ReadAllBytes(logo));
            Assert.False(File.Exists(Path.Combine(root, "company-logo.jpg")));
            Assert.Equal(0, saved);
            Assert.NotEqual("Gespeichert.", vm.Status);

            // Positive control: the same file in the current version is not locked and is saved.
            File.WriteAllText(firma, $$"""{ "Version": {{CompanyTemplate.CurrentVersion}}, "Name": "ZZZ QA alt" }""");
            var ok = new CompanyTemplateViewModel(root, shell);
            Assert.False(ok.Blocked);
            Assert.True(ok.ChooseLogoCommand.CanExecute(null));
            Assert.True(ok.RemoveLogoCommand.CanExecute(null));
            Assert.Equal("ZZZ QA alt", ok.Name);
            ok.Name = "ZZZ QA neu";
            await ok.SaveCommand.ExecuteAsync(null);
            Assert.Equal("ZZZ QA neu", CompanyTemplates.LoadFrom(root)!.Name);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task Company_template_window_does_not_overwrite_a_file_that_became_newer_while_open()
    {
        var root = TempRoot("firma");
        try
        {
            var shell = new FakeShell();
            CompanyTemplates.Update(root, t => t.Name = "ZZZ QA alt");
            var vm = new CompanyTemplateViewModel(root, shell);
            Assert.False(vm.Blocked);
            // Meanwhile saved by a newer ITDoku version.
            var firma = CompanyTemplates.PathIn(root);
            File.WriteAllText(firma, $$"""{ "Version": {{CompanyTemplate.CurrentVersion + 1}}, "Name": "ZZZ QA künftig" }""");
            var bytes = File.ReadAllBytes(firma);
            var saved = 0;
            vm.Saved += (_, _) => saved++;
            shell.PickedImage = WriteFile(root, "quelle.png", FirmPng);
            vm.ChooseLogoCommand.Execute(null);
            vm.Name = "ZZZ QA neu";
            await vm.SaveCommand.ExecuteAsync(null);
            Assert.StartsWith("Nicht gespeichert:", vm.Status, StringComparison.Ordinal);
            Assert.Equal(bytes, File.ReadAllBytes(firma));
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
        var root = TempRoot("firma");
        try
        {
            var shell = new FakeShell();
            var vm = new CompanyTemplateViewModel(root, shell);
            var saved = 0;
            vm.Saved += (_, _) => saved++;
            // A folder with the logo's name: applying it fails.
            var blocker = Path.Combine(root, "company-logo.png");
            Directory.CreateDirectory(blocker);
            shell.PickedImage = WriteFile(root, "quelle.png", FirmPng);
            vm.ChooseLogoCommand.Execute(null);
            vm.Name = "ZZZ QA Firma";
            await vm.SaveCommand.ExecuteAsync(null);
            Assert.StartsWith("Angaben gespeichert, Firmenlogo nicht übernommen: ", vm.Status, StringComparison.Ordinal);
            Assert.Equal(0, saved);
            Assert.Null(CompanyTemplates.LoadFrom(root)!.Logo);
            Assert.Equal("ZZZ QA Firma", CompanyTemplates.LoadFrom(root)!.Name);

            // Counter-check: without the obstacle the pending logo is applied.
            Directory.Delete(blocker);
            await vm.SaveCommand.ExecuteAsync(null);
            Assert.Equal(1, saved);
            Assert.Equal("company-logo.png", CompanyTemplates.LoadFrom(root)!.Logo);
            Assert.Equal("ZZZ QA Firma", CompanyTemplates.LoadFrom(root)!.Name);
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
        var root = TempRoot("firma");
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

            shell.PickedImage = WriteFile(root, "quelle.png", FirmPng);
            vm.ChooseLogoCommand.Execute(null);
            vm.Name = "ZZZ QA Firma";
            await vm.SaveCommand.ExecuteAsync(null);

            // While saving: everything locked, including choosing and removing the logo (they do not run by themselves).
            var snapshots = log.ToArray();
            Assert.Equal(2, snapshots.Length);
            Assert.Equal(new BusySnapshot(true, false, false, false, false, snapshots[0].Status), snapshots[0]);
            Assert.Contains("Speichere …", statusWhileBusy);
            // Afterwards free again, and only then does the window report "saved".
            // (SaveCommand itself is still running at this moment; it is free after the await, see AssertFree.)
            Assert.Equal(new BusySnapshot(false, true, snapshots[1].Save, true, true, "Gespeichert."), snapshots[1]);
            Assert.Equal(2, editableChanged);
            Assert.False(busyAtSaved);
            AssertFree(vm);
            Assert.Equal("company-logo.png", CompanyTemplates.LoadFrom(root)!.Logo);

            // Invalid input: nothing is saved at all, Busy never changes.
            log.Clear();
            vm.AccentColor = "lila";
            await vm.SaveCommand.ExecuteAsync(null);
            Assert.StartsWith("Nicht gespeichert: Akzentfarbe", vm.Status, StringComparison.Ordinal);
            Assert.Empty(log);
            AssertFree(vm);

            // Error while applying the logo: even then the window is usable again afterwards.
            vm.AccentColor = "";
            File.Delete(Path.Combine(root, "company-logo.png"));
            Directory.CreateDirectory(Path.Combine(root, "company-logo.png"));
            shell.PickedImage = WriteFile(root, "quelle2.png", OwnFirmPng);
            vm.ChooseLogoCommand.Execute(null);
            await vm.SaveCommand.ExecuteAsync(null);
            Assert.StartsWith("Angaben gespeichert, Firmenlogo nicht übernommen: ", vm.Status, StringComparison.Ordinal);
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
    [InlineData(@"\\zzzqa.example.invalid\freigabe")]
    public async Task Edit_company_template_needs_a_local_output_folder(string output)
    {
        var (vm, _, shell) = Create();
        vm.OutputDirectory = output;
        await vm.EditCompanyTemplateCommand.ExecuteAsync(null);
        Assert.Equal("Firmenvorlage: Zuerst einen lokalen Ausgabeordner wählen (nicht im Netzwerk).", vm.Error);
        Assert.Empty(shell.CompanyTemplates);

        // Positive control: locally the window gets a model for exactly this folder, and the error is gone.
        var root = TempRoot("firma");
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
        var root = TempRoot("firma");
        try
        {
            File.WriteAllText(CompanyTemplates.PathIn(root), "{ kaputt");
            vm.OutputDirectory = root;
            await vm.EditCompanyTemplateCommand.ExecuteAsync(null);
            Assert.Null(vm.Error);
            Assert.True(Assert.Single(shell.CompanyTemplates).Blocked);
            Assert.Equal("{ kaputt", File.ReadAllText(CompanyTemplates.PathIn(root)));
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
            t.Name = "ZZZ QA Firma global";
            t.Address = "Musterweg 1\n  ZZZ QA Stadt\n";
            t.AccentColor = "#1F7A3D";
            t.Confidentiality = "ZZZ QA global vertraulich";
            t.Logo = logo;
        });
    }

    private static string CompanyCustomerDir(string root) => RunStore.CustomerDirectory(root, "ZZZ QA Kunde");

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
            Assert.Equal("Leer: auch in der Firmenvorlage nichts eingetragen.", card.NameHint);
            Assert.False(card.GlobalHasLogo);
            Assert.Equal("Kein eigenes Firmenlogo; auch die Firmenvorlage hat keins.", vm.CompanyLogoStatus);
            Assert.Equal("Ohne Farbe: die Standardfarben.", card.ColorNote);
            Assert.Equal("", card.GlobalProblem);

            GlobalCompany(root);
            CustomerRedactions.Update(root, "ZZZ QA Kunde", r => r.Company = new CompanyTemplate { Phone = "0000 222", NoConfidentiality = true });
            await vm.OpenRedactionCommand.ExecuteAsync(null);
            Assert.Equal("Leer: aus der Firmenvorlage – ZZZ QA Firma global", card.NameHint);
            Assert.Equal("Leer: aus der Firmenvorlage – Musterweg 1, ZZZ QA Stadt", card.AddressHint);
            Assert.Equal("Leer: aus der Firmenvorlage – ZZZ QA global vertraulich", card.ConfidentialityHint);
            Assert.Equal("Leer: auch in der Firmenvorlage nichts eingetragen.", card.PhoneHint);
            Assert.True(card.GlobalHasLogo);
            Assert.Equal("Kein eigenes Firmenlogo: Es gilt das der Firmenvorlage.", vm.CompanyLogoStatus);
            Assert.Equal("Ohne Farbe: die der Firmenvorlage (#1F7A3D).", card.ColorNote);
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
            var firma = CompanyTemplates.PathIn(root);
            File.WriteAllText(firma, "{ kaputt");
            vm.RunDirectory = run;
            vm.Step = WizardStep.Result;
            await vm.OpenRedactionCommand.ExecuteAsync(null);
            Assert.Null(vm.Error);
            Assert.Equal(WizardStep.Redaction, vm.Step);
            Assert.StartsWith("Firmenvorlage nicht lesbar:", vm.RedactionCompany.GlobalProblem, StringComparison.Ordinal);
            Assert.True(vm.RedactionCompany.GlobalUnknown);
            // The hints claim nothing about the (unknown) values of the template.
            Assert.Equal("Leer: Wert aus der Firmenvorlage (derzeit nicht lesbar).", vm.RedactionCompany.NameHint);
            Assert.Equal("Leer: Wert aus der Firmenvorlage (derzeit nicht lesbar).", vm.RedactionCompany.ConfidentialityHint);
            Assert.Equal("Kein eigenes Firmenlogo: Es gilt das der Firmenvorlage (derzeit nicht lesbar).", vm.CompanyLogoStatus);

            vm.RedactionCompany.Name = "ZZZ QA Firma Kunde";
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.Contains("Gespeichert", vm.RedactionStatus, StringComparison.Ordinal);
            Assert.Equal("ZZZ QA Firma Kunde", CustomerRedactions.Load(root, "ZZZ QA Kunde")!.Company!.Name);
            Assert.Equal("{ kaputt", File.ReadAllText(firma));

            // Counter-check: readable again, the hints are specific.
            File.WriteAllText(firma, """{ "Version": 1, "Name": "ZZZ QA Firma global" }""");
            await vm.OpenRedactionCommand.ExecuteAsync(null);
            Assert.False(vm.RedactionCompany.GlobalUnknown);
            Assert.Equal("Leer: auch in der Firmenvorlage nichts eingetragen.", vm.RedactionCompany.ConfidentialityHint);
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

            Assert.Equal("Kein eigenes Firmenlogo: Es gilt das der Firmenvorlage.", vm.CompanyLogoStatus);
            vm.RedactionCompany.NoLogo = true;
            Assert.Equal("Kein Firmenlogo für diesen Kunden (Häkchen).", vm.CompanyLogoStatus);
            vm.RedactionCompany.NoLogo = false;
            Assert.Equal("Kein eigenes Firmenlogo: Es gilt das der Firmenvorlage.", vm.CompanyLogoStatus);

            // With own logo: the checkbox says that it stays saved but does not appear.
            shell.PickedImage = WriteFile(root, "eigenes.png", OwnFirmPng);
            vm.ChooseCompanyLogoCommand.Execute(null);
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.Equal("Eigenes Firmenlogo gespeichert (company-logo.png).", vm.CompanyLogoStatus);
            vm.RedactionCompany.NoLogo = true;
            Assert.Equal("Kein Firmenlogo für diesen Kunden (Häkchen). Das eigene (company-logo.png) bleibt gespeichert.", vm.CompanyLogoStatus);
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.True(File.Exists(Path.Combine(CompanyCustomerDir(root), "company-logo.png")));
            var company = CustomerRedactions.Load(root, "ZZZ QA Kunde")!.Company!;
            Assert.True(company.NoLogo);
            Assert.Equal("company-logo.png", company.Logo);
            Assert.DoesNotContain("class=\"logo company\"", MainHtml(run), StringComparison.Ordinal);
            // Reopened: checkbox and status as saved.
            await vm.OpenRedactionCommand.ExecuteAsync(null);
            Assert.True(vm.RedactionCompany.NoLogo);
            Assert.StartsWith("Kein Firmenlogo für diesen Kunden (Häkchen).", vm.CompanyLogoStatus, StringComparison.Ordinal);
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
            vm.RedactionIntroduction = "ZZZ QA Einleitung";
            vm.RedactionCompany.Name = "ZZZ QA Firma Kunde";
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.StartsWith("Gespeichert", vm.RedactionStatus, StringComparison.Ordinal);
            Assert.Equal(OwnFirmPng, File.ReadAllBytes(stray));
            Assert.Null(CustomerRedactions.Load(root, "ZZZ QA Kunde")!.Company!.Logo);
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
            Assert.Contains("ZZZ QA global vertraulich", MainHtml(run), StringComparison.Ordinal);

            vm.RedactionCompany.Name = "ZZZ QA Firma Kunde";
            vm.RedactionCompany.AccentColor = "e3007a";
            vm.RedactionCompany.NoConfidentiality = true;
            vm.RedactionCompany.NoLogo = true;
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.StartsWith("Gespeichert", vm.RedactionStatus, StringComparison.Ordinal);
            var company = CustomerRedactions.Load(root, "ZZZ QA Kunde")!.Company!;
            Assert.Equal("ZZZ QA Firma Kunde", company.Name);
            Assert.Equal("#E3007A", company.AccentColor);
            Assert.True(company.NoConfidentiality);
            Assert.True(company.NoLogo);
            Assert.Null(company.Address); // empty: global applies
            var html = MainHtml(run);
            Assert.Contains("ZZZ QA Firma Kunde", html, StringComparison.Ordinal);
            Assert.DoesNotContain("ZZZ QA global vertraulich", html, StringComparison.Ordinal);
            Assert.DoesNotContain("class=\"logo company\"", html, StringComparison.Ordinal);
            Assert.Contains("Musterweg 1", html, StringComparison.Ordinal);

            // Counter-check: checkbox cleared, the confidentiality note and global company logo back in the document; the
            // checkboxes are no longer in the file.
            vm.RedactionCompany.NoConfidentiality = false;
            vm.RedactionCompany.NoLogo = false;
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            company = CustomerRedactions.Load(root, "ZZZ QA Kunde")!.Company!;
            Assert.Null(company.NoConfidentiality);
            Assert.Null(company.NoLogo);
            html = MainHtml(run);
            Assert.Contains("ZZZ QA global vertraulich", html, StringComparison.Ordinal);
            Assert.Contains("class=\"logo company\"", html, StringComparison.Ordinal);

            // Everything cleared: no override any more.
            vm.RedactionCompany.Name = "";
            vm.RedactionCompany.AccentColor = " ";
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.Null(CustomerRedactions.Load(root, "ZZZ QA Kunde")!.Company);
            Assert.Contains("ZZZ QA Firma global", MainHtml(run), StringComparison.Ordinal);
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
            CustomerRedactions.Update(root, "ZZZ QA Kunde", r => r.Introduction = "ZZZ QA Einleitung");
            var file = CustomerRedactions.PathIn(CompanyCustomerDir(root));
            var bytes = File.ReadAllBytes(file);
            // Word edited by hand: without the upfront check, the confirmation would now appear.
            var word = ReportWriter.MainFiles(run, "ZZZ QA Kunde", RedactionDate).Word;
            File.SetLastWriteTimeUtc(word, File.GetLastWriteTimeUtc(word).AddMinutes(10));
            vm.RunDirectory = run;
            await vm.OpenRedactionCommand.ExecuteAsync(null);

            vm.RedactionCompany.AccentColor = "lila";
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.StartsWith("Nicht gespeichert:", vm.RedactionStatus, StringComparison.Ordinal);
            Assert.Contains("Akzentfarbe", vm.RedactionStatus, StringComparison.Ordinal);
            Assert.Empty(shell.Confirmations);
            Assert.Equal(bytes, File.ReadAllBytes(file));

            // Company name too long: likewise before the confirmation.
            vm.RedactionCompany.AccentColor = "";
            vm.RedactionCompany.Name = new string('n', RedactionLimits.MaxShortText + 1);
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.StartsWith("Nicht gespeichert:", vm.RedactionStatus, StringComparison.Ordinal);
            Assert.Empty(shell.Confirmations);
            Assert.Equal(bytes, File.ReadAllBytes(file));

            // Counter-check: valid color, then the confirmation appears exactly once, and with "Yes" it is saved.
            vm.RedactionCompany.Name = "";
            vm.RedactionCompany.AccentColor = "#00AA00";
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.Single(shell.Confirmations);
            Assert.Equal("#00AA00", CustomerRedactions.Load(root, "ZZZ QA Kunde")!.Company!.AccentColor);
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
            shell.PickedImage = WriteFile(root, "kein-bild.png", "kein Bild"u8.ToArray());
            vm.ChooseCompanyLogoCommand.Execute(null);
            Assert.Equal("Das Logo muss ein PNG- oder JPEG-Bild sein.", vm.CompanyLogoStatus);
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.False(File.Exists(own));

            shell.PickedImage = WriteFile(root, "eigenes.png", OwnFirmPng);
            vm.ChooseCompanyLogoCommand.Execute(null);
            Assert.StartsWith("Neues Logo gewählt", vm.CompanyLogoStatus, StringComparison.Ordinal);
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.StartsWith("Gespeichert", vm.RedactionStatus, StringComparison.Ordinal);
            Assert.Equal(OwnFirmPng, File.ReadAllBytes(own));
            // Only the logo, without other details: the override is kept.
            Assert.Equal("company-logo.png", CustomerRedactions.Load(root, "ZZZ QA Kunde")!.Company!.Logo);
            Assert.Equal("Eigenes Firmenlogo gespeichert (company-logo.png).", vm.CompanyLogoStatus);
            var html = MainHtml(run);
            Assert.Contains(Convert.ToBase64String(OwnFirmPng), html, StringComparison.Ordinal);
            Assert.DoesNotContain(Convert.ToBase64String(FirmPng), html, StringComparison.Ordinal);
            // The global company logo in the output folder stays untouched.
            Assert.Equal(FirmPng, File.ReadAllBytes(globalLogo));

            // Another save without change keeps the own logo.
            vm.RedactionIntroduction = "ZZZ QA Einleitung";
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.True(File.Exists(own));
            Assert.Equal("company-logo.png", CustomerRedactions.Load(root, "ZZZ QA Kunde")!.Company!.Logo);

            // Remove: file in the customer folder gone, global logo again; the global one stays byte-identical.
            vm.RemoveCompanyLogoCommand.Execute(null);
            Assert.Equal("Kein eigenes Firmenlogo: Es gilt das der Firmenvorlage. Das bisherige wird beim Speichern entfernt.", vm.CompanyLogoStatus);
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.False(File.Exists(own));
            Assert.Null(CustomerRedactions.Load(root, "ZZZ QA Kunde")!.Company);
            Assert.Equal("Kein eigenes Firmenlogo: Es gilt das der Firmenvorlage.", vm.CompanyLogoStatus);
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
            shell.PickedImage = WriteFile(root, "eigenes.png", OwnFirmPng);
            vm.ChooseCompanyLogoCommand.Execute(null);
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            var own = Path.Combine(CompanyCustomerDir(root), "company-logo.png");
            Assert.True(File.Exists(own));

            // Meanwhile saved by a newer version: both remove and replace leave file and logo untouched.
            var file = CustomerRedactions.PathIn(CompanyCustomerDir(root));
            var newer = $$"""{ "Version": {{CustomerRedaction.CurrentVersion + 1}}, "Customer": "ZZZ QA Kunde" }""";
            File.WriteAllText(file, newer);
            vm.RemoveCompanyLogoCommand.Execute(null);
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.StartsWith("Nicht gespeichert:", vm.RedactionStatus, StringComparison.Ordinal);
            Assert.Equal(OwnFirmPng, File.ReadAllBytes(own));
            shell.PickedImage = WriteFile(root, "anderes.jpg", TestImages.Jpeg);
            vm.ChooseCompanyLogoCommand.Execute(null);
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.StartsWith("Nicht gespeichert:", vm.RedactionStatus, StringComparison.Ordinal);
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
            shell.PickedImage = WriteFile(root, "eigenes.png", OwnFirmPng);
            vm.ChooseCompanyLogoCommand.Execute(null);
            vm.RedactionCompany.Name = "ZZZ QA Firma Kunde";
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.StartsWith("Firmenlogo nicht übernommen", vm.RedactionStatus, StringComparison.Ordinal);
            Assert.Contains("Gespeichert; das Dokument ist neu erzeugt.", vm.RedactionStatus, StringComparison.Ordinal);
            Assert.StartsWith("Firmenlogo nicht übernommen: ", vm.CompanyLogoStatus, StringComparison.Ordinal);
            var company = CustomerRedactions.Load(root, "ZZZ QA Kunde")!.Company!;
            Assert.Equal("ZZZ QA Firma Kunde", company.Name);
            Assert.Null(company.Logo);

            // Counter-check: without the obstacle the pending logo is added.
            Directory.Delete(blocker);
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.Equal("company-logo.png", CustomerRedactions.Load(root, "ZZZ QA Kunde")!.Company!.Logo);
            Assert.Equal(OwnFirmPng, File.ReadAllBytes(blocker));
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }
}
