using System.Text.Json.Nodes;
using ItDoku.Core.Model;
using ItDoku.Report;
using ItDoku.ViewModels;

namespace ItDoku.Tests;

/// <summary>"Edit document" step: loading from result and run list, saving with regeneration, confirmation and logo.</summary>
public sealed partial class WizardViewModelTests
{
    private static readonly DateTimeOffset RedactionDate = new(2026, 5, 11, 9, 0, 0, TimeSpan.FromHours(2));

    private static CollectorOutput RedactionWin(string target, string name, string serial) => new()
    {
        Collector = "windows", Target = target, HostName = name + ".zzzqa.example.invalid",
        Data = new JsonObject
        {
            ["os"] = new JsonObject { ["Caption"] = "Microsoft Windows Server 2022 Standard", ["BuildNumber"] = "20348" },
            ["computerSystem"] = new JsonObject { ["DNSHostName"] = name, ["Manufacturer"] = "Contoso", ["Model"] = "QA Server" },
            ["bios"] = new JsonObject { ["SMBIOSBIOSVersion"] = "2.1.0", ["SerialNumber"] = serial },
        },
    };

    /// <summary>Run folder with run.json, targets, raw data and generated document (as after a run).</summary>
    private static string RedactionRun(string root, params CollectorOutput[] outputs)
    {
        string dir;
        using (var store = RunStore.Create(root, "ZZZ QA Customer", RedactionDate))
        {
            store.WriteJson("run.json", new RunInfo("ZZZ QA Customer", RedactionDate));
            foreach (var o in outputs) store.WriteRaw(o);
            store.WriteJson("targets.json", outputs.Select(o => new Target { Address = o.Target }).ToArray());
            dir = store.Directory;
        }
        ReportWriter.WriteWithCustomerRedaction(dir, "ZZZ QA Customer", RedactionDate);
        return dir;
    }

    private static (WizardViewModel Vm, FakeShell Shell, string Root) CreateForRedaction()
    {
        var root = Path.Combine(Path.GetTempPath(), "itdoku-vm-edit-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        var (vm, _, shell) = Create();
        vm.OutputDirectory = root;
        return (vm, shell, root);
    }

    private static string MainHtml(string run) => File.ReadAllText(ReportWriter.MainFiles(run, "ZZZ QA Customer", RedactionDate).Html);

    [Fact]
    public async Task Redaction_from_the_result_saves_for_the_customer_and_rewrites_the_document()
    {
        var (vm, shell, root) = CreateForRedaction();
        try
        {
            var run = RedactionRun(root, RedactionWin("192.0.2.10", "zzzqa-srv01", "ZZZQA-SN-1"), RedactionWin("192.0.2.11", "zzzqa-srv02", "ZZZQA-SN-2"));
            vm.RunDirectory = run;
            vm.Step = WizardStep.Result;
            Assert.True(vm.OpenRedactionCommand.CanExecute(null));
            Assert.False(vm.SaveRedactionCommand.CanExecute(null));

            await vm.OpenRedactionCommand.ExecuteAsync(null);
            Assert.Null(vm.Error);
            Assert.Equal(WizardStep.Redaction, vm.Step);
            Assert.False(vm.NextCommand.CanExecute(null));
            Assert.StartsWith("ZZZ QA Customer, run of 2026-05-11", vm.RedactionRunLabel, StringComparison.Ordinal);
            Assert.Contains(vm.RedactionChapters, c => c.Id == DocumentBuilder.Chapters.Protocol);
            Assert.Equal(2, vm.RedactionDevices.Count);
            Assert.All(vm.RedactionDevices, d => Assert.False(d.Hidden));

            vm.RedactionIntroduction = "ZZZ QA introduction text";
            vm.RedactionChapters.Single(c => c.Id == DocumentBuilder.Chapters.Protocol).Hidden = true;
            vm.RedactionChapters.Single(c => c.Id == DocumentBuilder.Chapters.Windows).Assessment = "ZZZ QA assessment";
            vm.RedactionDevices.Single(d => d.Label.Contains("zzzqa-srv02", StringComparison.OrdinalIgnoreCase)).Hidden = true;
            vm.CustomerContact.Name = "ZZZ QA Contact";
            vm.CustomerContact.Email = "qa@example.invalid";
            await vm.SaveRedactionCommand.ExecuteAsync(null);

            Assert.StartsWith("Saved", vm.RedactionStatus, StringComparison.Ordinal);
            Assert.Empty(shell.Confirmations); // not edited by hand: no confirmation
            var html = MainHtml(run);
            Assert.Contains("ZZZ QA introduction text", html, StringComparison.Ordinal);
            Assert.Contains("ZZZ QA assessment", html, StringComparison.Ordinal);
            Assert.Contains("qa@example.invalid", html, StringComparison.Ordinal);
            Assert.DoesNotContain("Query log", html, StringComparison.Ordinal);
            Assert.DoesNotContain("zzzqa-srv02", html, StringComparison.OrdinalIgnoreCase);
            // Counter-check: the device not hidden is still in it.
            Assert.Contains("zzzqa-srv01", html, StringComparison.OrdinalIgnoreCase);
            Assert.Equal(ReportWriter.MainFiles(run, "ZZZ QA Customer", RedactionDate).Html, vm.Report!.Html); // result shows the new document
            Assert.Null(vm.Report!.RedactionNote);

            var saved = CustomerRedactions.Load(root, "ZZZ QA Customer")!;
            Assert.Equal("ZZZ QA introduction text", saved.Introduction);
            Assert.Equal("ZZZQA-SN-2", Assert.Single(Assert.Single(saved.HiddenDevices).Serials));
            Assert.Equal("ZZZ QA Contact", Assert.Single(saved.Contacts).Name);

            vm.CloseRedactionCommand.Execute(null);
            Assert.Equal(WizardStep.Result, vm.Step);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task Redaction_of_an_earlier_run_from_the_run_list_returns_to_the_project()
    {
        var (_, _, root) = CreateForRedaction();
        try
        {
            var run = RedactionRun(root, RedactionWin("192.0.2.10", "zzzqa-srv01", "ZZZQA-SN-1"));
            var (vm, _, _) = CreateWith(new FileCustomerProfiles(), root);
            // Without a loaded profile the wizard does not know whom the run belongs to: nothing happens.
            var stray = new ProfileRunItem(new RunEntry(null, RedactionDate, run), run, found: true);
            vm.Step = WizardStep.Project;
            await vm.RedactRunCommand.ExecuteAsync(stray);
            Assert.Equal(WizardStep.Project, vm.Step);

            CustomerProfiles.Update(root, "ZZZ QA Customer", _ => { });
            await vm.LoadProfileCommand.ExecuteAsync(null);
            var item = Assert.Single(vm.ProfileRuns);
            Assert.True(item.Found);
            Assert.True(vm.RedactRunCommand.CanExecute(item));
            // Another run (different run ID) under the same path is not edited.
            await vm.RedactRunCommand.ExecuteAsync(new ProfileRunItem(item.Entry with { RunId = Guid.NewGuid(), Started = RedactionDate.AddDays(-1) }, run, found: true));
            Assert.Equal(WizardStep.Project, vm.Step);
            // Counter-check: runs not found or on the network cannot be edited.
            Assert.False(vm.RedactRunCommand.CanExecute(new ProfileRunItem(item.Entry, run, found: false)));
            Assert.False(vm.RedactRunCommand.CanExecute(new ProfileRunItem(item.Entry, run, found: false, remote: true)));

            vm.Step = WizardStep.Project;
            await vm.RedactRunCommand.ExecuteAsync(item);
            Assert.Equal(WizardStep.Redaction, vm.Step);
            Assert.Equal(run, vm.RedactionRunDirectory);
            Assert.Null(vm.RunDirectory); // no ongoing result is touched

            vm.RedactionChapters.Single(c => c.Id == DocumentBuilder.Chapters.Protocol).Hidden = true;
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.DoesNotContain("Query log", MainHtml(run), StringComparison.Ordinal);
            Assert.Null(vm.Report);

            vm.OpenRedactionHtmlCommand.Execute(null);
            vm.CloseRedactionCommand.Execute(null);
            Assert.Equal(WizardStep.Project, vm.Step);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task Saving_over_an_edited_word_document_asks_first()
    {
        var (vm, shell, root) = CreateForRedaction();
        try
        {
            var run = RedactionRun(root, RedactionWin("192.0.2.10", "zzzqa-srv01", "ZZZQA-SN-1"));
            var word = ReportWriter.MainFiles(run, "ZZZ QA Customer", RedactionDate).Word;
            File.SetLastWriteTimeUtc(word, File.GetLastWriteTimeUtc(word).AddMinutes(10));
            var edited = File.ReadAllBytes(word);
            vm.RunDirectory = run;
            await vm.OpenRedactionCommand.ExecuteAsync(null);
            vm.RedactionIntroduction = "ZZZ QA introduction text";

            shell.ConfirmAnswer = false;
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.Single(shell.Confirmations);
            Assert.StartsWith("Not regenerated", vm.RedactionStatus, StringComparison.Ordinal);
            Assert.Equal(edited, File.ReadAllBytes(word));
            Assert.Null(CustomerRedactions.Load(root, "ZZZ QA Customer"));

            // Counter-check: with "Yes" it is saved and regenerated.
            shell.ConfirmAnswer = true;
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.Equal(2, shell.Confirmations.Count);
            Assert.StartsWith("Saved", vm.RedactionStatus, StringComparison.Ordinal);
            Assert.NotEqual(edited, File.ReadAllBytes(word));
            Assert.Equal("ZZZ QA introduction text", CustomerRedactions.Load(root, "ZZZ QA Customer")!.Introduction);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task Logo_is_checked_on_choice_and_stored_on_save()
    {
        var (vm, shell, root) = CreateForRedaction();
        try
        {
            var run = RedactionRun(root, RedactionWin("192.0.2.10", "zzzqa-srv01", "ZZZQA-SN-1"));
            var text = Path.Combine(root, "not-an-image.png");
            File.WriteAllText(text, "no image");
            var png = Path.Combine(root, "logo-source.png");
            File.WriteAllBytes(png, WordRenderer.PlaceholderPng());
            vm.RunDirectory = run;
            await vm.OpenRedactionCommand.ExecuteAsync(null);
            Assert.Equal("No logo.", vm.LogoStatus);

            // Cancel in the dialog changes nothing.
            shell.PickedImage = null;
            vm.ChooseLogoCommand.Execute(null);
            Assert.Equal("No logo.", vm.LogoStatus);

            shell.PickedImage = text;
            vm.ChooseLogoCommand.Execute(null);
            Assert.Equal("The logo must be a PNG or JPEG image.", vm.LogoStatus);
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.Null(CustomerRedactions.Load(root, "ZZZ QA Customer")!.Logo);
            Assert.DoesNotContain("class=\"logo\"", MainHtml(run), StringComparison.Ordinal);

            // Counter-check: a real PNG is adopted and is in the document.
            shell.PickedImage = png;
            vm.ChooseLogoCommand.Execute(null);
            Assert.StartsWith("New logo selected", vm.LogoStatus, StringComparison.Ordinal);
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.Equal("logo.png", CustomerRedactions.Load(root, "ZZZ QA Customer")!.Logo);
            Assert.True(File.Exists(Path.Combine(RunStore.CustomerDirectory(root, "ZZZ QA Customer"), "logo.png")));
            Assert.Contains("class=\"logo\"", MainHtml(run), StringComparison.Ordinal);
            Assert.Equal("Logo saved (logo.png).", vm.LogoStatus);

            vm.RemoveLogoCommand.Execute(null);
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.Null(CustomerRedactions.Load(root, "ZZZ QA Customer")!.Logo);
            Assert.DoesNotContain("class=\"logo\"", MainHtml(run), StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task Settings_for_devices_and_chapters_not_in_this_run_are_kept()
    {
        var (vm, _, root) = CreateForRedaction();
        try
        {
            CustomerRedactions.Update(root, "ZZZ QA Customer", r =>
            {
                r.HiddenDevices.Add(new HiddenDevice { Label = "zzzqa-old", Serials = ["ZZZQA-SN-OLD"] });
                r.Chapters.Add(new ChapterRedaction { Id = DocumentBuilder.Chapters.Veeam, Assessment = "ZZZ QA backup ok" });
            });
            var run = RedactionRun(root, RedactionWin("192.0.2.10", "zzzqa-srv01", "ZZZQA-SN-1"));
            vm.RunDirectory = run;
            await vm.OpenRedactionCommand.ExecuteAsync(null);

            var absent = Assert.Single(vm.RedactionDevices, d => !d.InRun);
            Assert.True(absent.Hidden);
            Assert.Equal("not in this run", absent.Note);
            Assert.DoesNotContain(vm.RedactionChapters, c => c.Id == DocumentBuilder.Chapters.Veeam);

            await vm.SaveRedactionCommand.ExecuteAsync(null);
            var saved = CustomerRedactions.Load(root, "ZZZ QA Customer")!;
            Assert.Equal("ZZZQA-SN-OLD", Assert.Single(Assert.Single(saved.HiddenDevices).Serials));
            Assert.Equal("ZZZ QA backup ok", saved.Chapter(DocumentBuilder.Chapters.Veeam)!.Assessment);

            // Counter-check: deselected, the entry is gone.
            absent.Hidden = false;
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.Empty(CustomerRedactions.Load(root, "ZZZ QA Customer")!.HiddenDevices);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task An_unreadable_redaction_is_reported_and_not_overwritten()
    {
        var (vm, _, root) = CreateForRedaction();
        try
        {
            var run = RedactionRun(root, RedactionWin("192.0.2.10", "zzzqa-srv01", "ZZZQA-SN-1"));
            var file = CustomerRedactions.PathIn(RunStore.CustomerDirectory(root, "ZZZ QA Customer"));
            File.WriteAllText(file, "{ broken");
            vm.RunDirectory = run;
            vm.Step = WizardStep.Result;
            await vm.OpenRedactionCommand.ExecuteAsync(null);
            Assert.StartsWith("Editing not possible:", vm.Error, StringComparison.Ordinal);
            Assert.Equal(WizardStep.Result, vm.Step);
            Assert.Equal("{ broken", File.ReadAllText(file));
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task Contacts_not_shown_and_the_old_logo_survive_a_rejected_save()
    {
        var (vm, shell, root) = CreateForRedaction();
        try
        {
            var run = RedactionRun(root, RedactionWin("192.0.2.10", "zzzqa-srv01", "ZZZQA-SN-1"));
            CustomerRedactions.Update(root, "ZZZ QA Customer", r =>
            {
                r.Contacts.Add(new RedactionContact { Side = ContactSide.Customer, Name = "ZZZ QA First" });
                r.Contacts.Add(new RedactionContact { Side = ContactSide.Customer, Name = "ZZZ QA Second" });
            });
            vm.RunDirectory = run;
            await vm.OpenRedactionCommand.ExecuteAsync(null);
            Assert.Equal("ZZZ QA First", vm.CustomerContact.Name);
            vm.CustomerContact.Name = "ZZZ QA Changed";
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.Equal(["ZZZ QA Changed", "ZZZ QA Second"], CustomerRedactions.Load(root, "ZZZ QA Customer")!.Contacts.Select(c => c.Name));

            // Meanwhile saved by a newer version: neither document edits nor logo are touched.
            var file = CustomerRedactions.PathIn(RunStore.CustomerDirectory(root, "ZZZ QA Customer"));
            var node = JsonNode.Parse(File.ReadAllText(file))!;
            node["Version"] = 99;
            var newer = node.ToJsonString();
            File.WriteAllText(file, newer);
            var png = Path.Combine(root, "logo-source.png");
            File.WriteAllBytes(png, WordRenderer.PlaceholderPng());
            shell.PickedImage = png;
            vm.ChooseLogoCommand.Execute(null);
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.StartsWith("Not saved:", vm.RedactionStatus, StringComparison.Ordinal);
            Assert.False(File.Exists(Path.Combine(RunStore.CustomerDirectory(root, "ZZZ QA Customer"), "logo.png")));
            Assert.Equal(newer, File.ReadAllText(file));
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task A_locked_word_document_is_reported_but_the_redaction_is_saved()
    {
        var (vm, _, root) = CreateForRedaction();
        try
        {
            var run = RedactionRun(root, RedactionWin("192.0.2.10", "zzzqa-srv01", "ZZZQA-SN-1"));
            vm.RunDirectory = run;
            await vm.OpenRedactionCommand.ExecuteAsync(null);
            vm.RedactionIntroduction = "ZZZ QA introduction text";
            var word = ReportWriter.MainFiles(run, "ZZZ QA Customer", RedactionDate).Word;
            using (new FileStream(word, FileMode.Open, FileAccess.Read, FileShare.None))
                await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.StartsWith("Document edits saved, but the document was not regenerated", vm.RedactionStatus, StringComparison.Ordinal);
            Assert.Equal("ZZZ QA introduction text", CustomerRedactions.Load(root, "ZZZ QA Customer")!.Introduction);
            // Counter-check: free again, the document is generated.
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.StartsWith("Saved", vm.RedactionStatus, StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task Redaction_needs_a_local_output_folder()
    {
        var (vm, _, root) = CreateForRedaction();
        try
        {
            var run = RedactionRun(root, RedactionWin("192.0.2.10", "zzzqa-srv01", "ZZZQA-SN-1"));
            vm.RunDirectory = run;
            vm.Step = WizardStep.Result;
            vm.OutputDirectory = @"\\zzzqa.example.invalid\share";
            await vm.OpenRedactionCommand.ExecuteAsync(null);
            // Rejected before any access to the network path happens.
            Assert.Equal("Editing not possible: the output folder is missing or on the network.", vm.Error);
            Assert.Equal(WizardStep.Result, vm.Step);
            // Counter-check: locally it works.
            vm.OutputDirectory = root;
            await vm.OpenRedactionCommand.ExecuteAsync(null);
            Assert.Equal(WizardStep.Redaction, vm.Step);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task A_logo_that_cannot_be_stored_is_reported_and_the_rest_is_saved()
    {
        var (vm, shell, root) = CreateForRedaction();
        try
        {
            var run = RedactionRun(root, RedactionWin("192.0.2.10", "zzzqa-srv01", "ZZZQA-SN-1"));
            var png = Path.Combine(root, "logo-source.png");
            File.WriteAllBytes(png, WordRenderer.PlaceholderPng());
            vm.RunDirectory = run;
            await vm.OpenRedactionCommand.ExecuteAsync(null);

            // No logo is read from the network.
            shell.PickedImage = @"\\zzzqa.example.invalid\share\logo.png";
            vm.ChooseLogoCommand.Execute(null);
            Assert.StartsWith("The logo must be on this computer", vm.LogoStatus, StringComparison.Ordinal);

            // A folder with the logo's name: applying it fails, the other document edits are saved anyway.
            var blocker = Path.Combine(RunStore.CustomerDirectory(root, "ZZZ QA Customer"), "logo.png");
            Directory.CreateDirectory(blocker);
            shell.PickedImage = png;
            vm.ChooseLogoCommand.Execute(null);
            vm.RedactionIntroduction = "ZZZ QA introduction text";
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.StartsWith("Logo not applied", vm.RedactionStatus, StringComparison.Ordinal);
            Assert.Contains("Saved; the document has been regenerated.", vm.RedactionStatus, StringComparison.Ordinal);
            var saved = CustomerRedactions.Load(root, "ZZZ QA Customer")!;
            Assert.Equal("ZZZ QA introduction text", saved.Introduction);
            Assert.Null(saved.Logo);

            // Counter-check: without the obstacle the logo is added.
            Directory.Delete(blocker);
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.Equal("logo.png", CustomerRedactions.Load(root, "ZZZ QA Customer")!.Logo);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task Redaction_marks_devices_with_only_environment_queries()
    {
        var (vm, _, root) = CreateForRedaction();
        try
        {
            var vcenter = new CollectorOutput
            {
                Collector = "vcenter", Target = "192.0.2.30", HostName = "zzzqa-vc.example.invalid",
                Data = new JsonObject { ["vsphere"] = new JsonObject { ["about"] = new JsonObject { ["fullName"] = "VMware vCenter Server 8.0.2" } } },
            };
            var run = RedactionRun(root, vcenter, RedactionWin("192.0.2.10", "zzzqa-srv01", "ZZZQA-SN-1"));
            vm.RunDirectory = run;
            await vm.OpenRedactionCommand.ExecuteAsync(null);

            var vc = Assert.Single(vm.RedactionDevices, d => d.Addresses.Contains("192.0.2.30", StringComparison.Ordinal));
            Assert.True(vc.EnvironmentOnly);
            // The vCenter query provides no serial number and no name for the device: hence also "only by address".
            Assert.Equal("identifiable only by its address; only queries for the whole environment, they remain in the document", vc.Note);
            // Counter-check: the Windows server with its own query.
            var srv = Assert.Single(vm.RedactionDevices, d => d.Addresses.Contains("192.0.2.10", StringComparison.Ordinal));
            Assert.False(srv.EnvironmentOnly);
            Assert.Equal("", srv.Note);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }
}
