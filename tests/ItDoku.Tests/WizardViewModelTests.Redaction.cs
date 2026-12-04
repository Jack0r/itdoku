using System.Text.Json.Nodes;
using ItDoku.Core.Model;
using ItDoku.Report;
using ItDoku.ViewModels;

namespace ItDoku.Tests;

/// <summary>Schritt „Redaktion“: Laden aus Ergebnis und Laufliste, Speichern mit Neuerzeugen, Rückfrage und Logo.</summary>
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

    /// <summary>Laufordner mit run.json, Zielen, Rohdaten und erzeugtem Dokument (wie nach einem Lauf).</summary>
    private static string RedactionRun(string root, params CollectorOutput[] outputs)
    {
        string dir;
        using (var store = RunStore.Create(root, "ZZZ QA Kunde", RedactionDate))
        {
            store.WriteJson("run.json", new RunInfo("ZZZ QA Kunde", RedactionDate));
            foreach (var o in outputs) store.WriteRaw(o);
            store.WriteJson("targets.json", outputs.Select(o => new Target { Address = o.Target }).ToArray());
            dir = store.Directory;
        }
        ReportWriter.WriteWithCustomerRedaction(dir, "ZZZ QA Kunde", RedactionDate);
        return dir;
    }

    private static (WizardViewModel Vm, FakeShell Shell, string Root) CreateForRedaction()
    {
        var root = Path.Combine(Path.GetTempPath(), "itdoku-vm-redaktion-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        var (vm, _, shell) = Create();
        vm.OutputDirectory = root;
        return (vm, shell, root);
    }

    private static string MainHtml(string run) => File.ReadAllText(ReportWriter.MainFiles(run, "ZZZ QA Kunde", RedactionDate).Html);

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
            Assert.StartsWith("ZZZ QA Kunde, Lauf vom 11.05.2026", vm.RedactionRunLabel, StringComparison.Ordinal);
            Assert.Contains(vm.RedactionChapters, c => c.Id == DocumentBuilder.Chapters.Protocol);
            Assert.Equal(2, vm.RedactionDevices.Count);
            Assert.All(vm.RedactionDevices, d => Assert.False(d.Hidden));

            vm.RedactionIntroduction = "ZZZ QA Einleitungstext";
            vm.RedactionChapters.Single(c => c.Id == DocumentBuilder.Chapters.Protocol).Hidden = true;
            vm.RedactionChapters.Single(c => c.Id == DocumentBuilder.Chapters.Windows).Assessment = "ZZZ QA Bewertung";
            vm.RedactionDevices.Single(d => d.Label.Contains("zzzqa-srv02", StringComparison.OrdinalIgnoreCase)).Hidden = true;
            vm.CustomerContact.Name = "ZZZ QA Ansprech";
            vm.CustomerContact.Email = "qa@example.invalid";
            await vm.SaveRedactionCommand.ExecuteAsync(null);

            Assert.StartsWith("Gespeichert", vm.RedactionStatus, StringComparison.Ordinal);
            Assert.Empty(shell.Confirmations); // nicht von Hand bearbeitet: keine Rückfrage
            var html = MainHtml(run);
            Assert.Contains("ZZZ QA Einleitungstext", html, StringComparison.Ordinal);
            Assert.Contains("ZZZ QA Bewertung", html, StringComparison.Ordinal);
            Assert.Contains("qa@example.invalid", html, StringComparison.Ordinal);
            Assert.DoesNotContain("Abfrageprotokoll", html, StringComparison.Ordinal);
            Assert.DoesNotContain("zzzqa-srv02", html, StringComparison.OrdinalIgnoreCase);
            // Gegenprobe: das nicht ausgeblendete Gerät steht weiter drin.
            Assert.Contains("zzzqa-srv01", html, StringComparison.OrdinalIgnoreCase);
            Assert.Equal(ReportWriter.MainFiles(run, "ZZZ QA Kunde", RedactionDate).Html, vm.Report!.Html); // Ergebnis zeigt das neue Dokument
            Assert.Null(vm.Report!.RedactionNote);

            var saved = CustomerRedactions.Load(root, "ZZZ QA Kunde")!;
            Assert.Equal("ZZZ QA Einleitungstext", saved.Introduction);
            Assert.Equal("ZZZQA-SN-2", Assert.Single(Assert.Single(saved.HiddenDevices).Serials));
            Assert.Equal("ZZZ QA Ansprech", Assert.Single(saved.Contacts).Name);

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
            // Ohne geladenes Profil weiß der Assistent nicht, zu wem der Lauf gehört: nichts passiert.
            var stray = new ProfileRunItem(new RunEntry(null, RedactionDate, run), run, found: true);
            vm.Step = WizardStep.Project;
            await vm.RedactRunCommand.ExecuteAsync(stray);
            Assert.Equal(WizardStep.Project, vm.Step);

            CustomerProfiles.Update(root, "ZZZ QA Kunde", _ => { });
            await vm.LoadProfileCommand.ExecuteAsync(null);
            var item = Assert.Single(vm.ProfileRuns);
            Assert.True(item.Found);
            Assert.True(vm.RedactRunCommand.CanExecute(item));
            // Ein anderer Lauf (andere Lauf-ID) unter demselben Pfad wird nicht redigiert.
            await vm.RedactRunCommand.ExecuteAsync(new ProfileRunItem(item.Entry with { RunId = Guid.NewGuid(), Started = RedactionDate.AddDays(-1) }, run, found: true));
            Assert.Equal(WizardStep.Project, vm.Step);
            // Gegenprobe: nicht gefundene oder Netzwerk-Läufe lassen sich nicht redigieren.
            Assert.False(vm.RedactRunCommand.CanExecute(new ProfileRunItem(item.Entry, run, found: false)));
            Assert.False(vm.RedactRunCommand.CanExecute(new ProfileRunItem(item.Entry, run, found: false, remote: true)));

            vm.Step = WizardStep.Project;
            await vm.RedactRunCommand.ExecuteAsync(item);
            Assert.Equal(WizardStep.Redaction, vm.Step);
            Assert.Equal(run, vm.RedactionRunDirectory);
            Assert.Null(vm.RunDirectory); // kein laufendes Ergebnis wird berührt

            vm.RedactionChapters.Single(c => c.Id == DocumentBuilder.Chapters.Protocol).Hidden = true;
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.DoesNotContain("Abfrageprotokoll", MainHtml(run), StringComparison.Ordinal);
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
            var word = ReportWriter.MainFiles(run, "ZZZ QA Kunde", RedactionDate).Word;
            File.SetLastWriteTimeUtc(word, File.GetLastWriteTimeUtc(word).AddMinutes(10));
            var edited = File.ReadAllBytes(word);
            vm.RunDirectory = run;
            await vm.OpenRedactionCommand.ExecuteAsync(null);
            vm.RedactionIntroduction = "ZZZ QA Einleitungstext";

            shell.ConfirmAnswer = false;
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.Single(shell.Confirmations);
            Assert.StartsWith("Nicht neu erzeugt", vm.RedactionStatus, StringComparison.Ordinal);
            Assert.Equal(edited, File.ReadAllBytes(word));
            Assert.Null(CustomerRedactions.Load(root, "ZZZ QA Kunde"));

            // Gegenprobe: mit „Ja“ wird gespeichert und neu erzeugt.
            shell.ConfirmAnswer = true;
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.Equal(2, shell.Confirmations.Count);
            Assert.StartsWith("Gespeichert", vm.RedactionStatus, StringComparison.Ordinal);
            Assert.NotEqual(edited, File.ReadAllBytes(word));
            Assert.Equal("ZZZ QA Einleitungstext", CustomerRedactions.Load(root, "ZZZ QA Kunde")!.Introduction);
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
            var text = Path.Combine(root, "kein-bild.png");
            File.WriteAllText(text, "kein Bild");
            var png = Path.Combine(root, "logo-quelle.png");
            File.WriteAllBytes(png, WordRenderer.PlaceholderPng());
            vm.RunDirectory = run;
            await vm.OpenRedactionCommand.ExecuteAsync(null);
            Assert.Equal("Kein Logo.", vm.LogoStatus);

            // Abbruch im Dialog ändert nichts.
            shell.PickedImage = null;
            vm.ChooseLogoCommand.Execute(null);
            Assert.Equal("Kein Logo.", vm.LogoStatus);

            shell.PickedImage = text;
            vm.ChooseLogoCommand.Execute(null);
            Assert.Equal("Das Logo muss ein PNG- oder JPEG-Bild sein.", vm.LogoStatus);
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.Null(CustomerRedactions.Load(root, "ZZZ QA Kunde")!.Logo);
            Assert.DoesNotContain("class=\"logo\"", MainHtml(run), StringComparison.Ordinal);

            // Gegenprobe: ein echtes PNG wird übernommen und steht im Dokument.
            shell.PickedImage = png;
            vm.ChooseLogoCommand.Execute(null);
            Assert.StartsWith("Neues Logo gewählt", vm.LogoStatus, StringComparison.Ordinal);
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.Equal("logo.png", CustomerRedactions.Load(root, "ZZZ QA Kunde")!.Logo);
            Assert.True(File.Exists(Path.Combine(RunStore.CustomerDirectory(root, "ZZZ QA Kunde"), "logo.png")));
            Assert.Contains("class=\"logo\"", MainHtml(run), StringComparison.Ordinal);
            Assert.Equal("Logo gespeichert (logo.png).", vm.LogoStatus);

            vm.RemoveLogoCommand.Execute(null);
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.Null(CustomerRedactions.Load(root, "ZZZ QA Kunde")!.Logo);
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
            CustomerRedactions.Update(root, "ZZZ QA Kunde", r =>
            {
                r.HiddenDevices.Add(new HiddenDevice { Label = "zzzqa-alt", Serials = ["ZZZQA-SN-ALT"] });
                r.Chapters.Add(new ChapterRedaction { Id = DocumentBuilder.Chapters.Veeam, Assessment = "ZZZ QA Sicherung ok" });
            });
            var run = RedactionRun(root, RedactionWin("192.0.2.10", "zzzqa-srv01", "ZZZQA-SN-1"));
            vm.RunDirectory = run;
            await vm.OpenRedactionCommand.ExecuteAsync(null);

            var absent = Assert.Single(vm.RedactionDevices, d => !d.InRun);
            Assert.True(absent.Hidden);
            Assert.Equal("nicht in diesem Lauf", absent.Note);
            Assert.DoesNotContain(vm.RedactionChapters, c => c.Id == DocumentBuilder.Chapters.Veeam);

            await vm.SaveRedactionCommand.ExecuteAsync(null);
            var saved = CustomerRedactions.Load(root, "ZZZ QA Kunde")!;
            Assert.Equal("ZZZQA-SN-ALT", Assert.Single(Assert.Single(saved.HiddenDevices).Serials));
            Assert.Equal("ZZZ QA Sicherung ok", saved.Chapter(DocumentBuilder.Chapters.Veeam)!.Assessment);

            // Gegenprobe: abgewählt, ist der Eintrag weg.
            absent.Hidden = false;
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.Empty(CustomerRedactions.Load(root, "ZZZ QA Kunde")!.HiddenDevices);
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
            var file = CustomerRedactions.PathIn(RunStore.CustomerDirectory(root, "ZZZ QA Kunde"));
            File.WriteAllText(file, "{ kaputt");
            vm.RunDirectory = run;
            vm.Step = WizardStep.Result;
            await vm.OpenRedactionCommand.ExecuteAsync(null);
            Assert.StartsWith("Redaktion nicht möglich:", vm.Error, StringComparison.Ordinal);
            Assert.Equal(WizardStep.Result, vm.Step);
            Assert.Equal("{ kaputt", File.ReadAllText(file));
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
            CustomerRedactions.Update(root, "ZZZ QA Kunde", r =>
            {
                r.Contacts.Add(new RedactionContact { Side = ContactSide.Customer, Name = "ZZZ QA Erster" });
                r.Contacts.Add(new RedactionContact { Side = ContactSide.Customer, Name = "ZZZ QA Zweiter" });
            });
            vm.RunDirectory = run;
            await vm.OpenRedactionCommand.ExecuteAsync(null);
            Assert.Equal("ZZZ QA Erster", vm.CustomerContact.Name);
            vm.CustomerContact.Name = "ZZZ QA Geändert";
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.Equal(["ZZZ QA Geändert", "ZZZ QA Zweiter"], CustomerRedactions.Load(root, "ZZZ QA Kunde")!.Contacts.Select(c => c.Name));

            // Inzwischen von einer neueren Version gespeichert: weder Redaktion noch Logo werden angefasst.
            var file = CustomerRedactions.PathIn(RunStore.CustomerDirectory(root, "ZZZ QA Kunde"));
            var node = JsonNode.Parse(File.ReadAllText(file))!;
            node["Version"] = 99;
            var newer = node.ToJsonString();
            File.WriteAllText(file, newer);
            var png = Path.Combine(root, "logo-quelle.png");
            File.WriteAllBytes(png, WordRenderer.PlaceholderPng());
            shell.PickedImage = png;
            vm.ChooseLogoCommand.Execute(null);
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.StartsWith("Nicht gespeichert:", vm.RedactionStatus, StringComparison.Ordinal);
            Assert.False(File.Exists(Path.Combine(RunStore.CustomerDirectory(root, "ZZZ QA Kunde"), "logo.png")));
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
            vm.RedactionIntroduction = "ZZZ QA Einleitungstext";
            var word = ReportWriter.MainFiles(run, "ZZZ QA Kunde", RedactionDate).Word;
            using (new FileStream(word, FileMode.Open, FileAccess.Read, FileShare.None))
                await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.StartsWith("Redaktion gespeichert, das Dokument aber nicht neu erzeugt", vm.RedactionStatus, StringComparison.Ordinal);
            Assert.Equal("ZZZ QA Einleitungstext", CustomerRedactions.Load(root, "ZZZ QA Kunde")!.Introduction);
            // Gegenprobe: wieder frei, wird das Dokument erzeugt.
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.StartsWith("Gespeichert", vm.RedactionStatus, StringComparison.Ordinal);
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
            vm.OutputDirectory = @"\\zzzqa.example.invalid\freigabe";
            await vm.OpenRedactionCommand.ExecuteAsync(null);
            // Abgelehnt, bevor irgendein Zugriff auf den Netzwerkpfad geschieht.
            Assert.Equal("Redaktion nicht möglich: Der Ausgabeordner fehlt oder liegt im Netzwerk.", vm.Error);
            Assert.Equal(WizardStep.Result, vm.Step);
            // Gegenprobe: lokal geht es.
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
            var png = Path.Combine(root, "logo-quelle.png");
            File.WriteAllBytes(png, WordRenderer.PlaceholderPng());
            vm.RunDirectory = run;
            await vm.OpenRedactionCommand.ExecuteAsync(null);

            // Aus dem Netzwerk wird kein Logo gelesen.
            shell.PickedImage = @"\\zzzqa.example.invalid\freigabe\logo.png";
            vm.ChooseLogoCommand.Execute(null);
            Assert.StartsWith("Das Logo muss auf diesem Rechner", vm.LogoStatus, StringComparison.Ordinal);

            // Ein Ordner unter dem Namen des Logos: Übernehmen scheitert, die übrige Redaktion ist trotzdem gespeichert.
            var blocker = Path.Combine(RunStore.CustomerDirectory(root, "ZZZ QA Kunde"), "logo.png");
            Directory.CreateDirectory(blocker);
            shell.PickedImage = png;
            vm.ChooseLogoCommand.Execute(null);
            vm.RedactionIntroduction = "ZZZ QA Einleitungstext";
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.StartsWith("Logo nicht übernommen", vm.RedactionStatus, StringComparison.Ordinal);
            Assert.Contains("Gespeichert; das Dokument ist neu erzeugt.", vm.RedactionStatus, StringComparison.Ordinal);
            var saved = CustomerRedactions.Load(root, "ZZZ QA Kunde")!;
            Assert.Equal("ZZZ QA Einleitungstext", saved.Introduction);
            Assert.Null(saved.Logo);

            // Gegenprobe: ohne Hindernis wird das Logo nachgetragen.
            Directory.Delete(blocker);
            await vm.SaveRedactionCommand.ExecuteAsync(null);
            Assert.Equal("logo.png", CustomerRedactions.Load(root, "ZZZ QA Kunde")!.Logo);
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
            // Die vCenter-Abfrage liefert keine Seriennummer und keinen Namen fürs Gerät: daher auch „nur an der Adresse“.
            Assert.Equal("nur an der Adresse erkennbar; nur Abfragen für die ganze Umgebung, sie bleiben im Dokument", vc.Note);
            // Gegenprobe: der Windows-Server mit eigener Abfrage.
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
