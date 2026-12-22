using System.Net;
using System.Text.Json.Nodes;
using DocumentFormat.OpenXml.Packaging;
using ItDoku.Core.Model;
using ItDoku.Report;

namespace ItDoku.Tests;

/// <summary>Document edits per customer: storage, logo, applying to the document and recognizing hidden devices.</summary>
public sealed partial class RedactionTests : IDisposable
{
    private const string Customer = "ZZZ QA Redaktion";
    private static readonly DateTimeOffset Date = new(2026, 4, 13, 9, 0, 0, TimeSpan.FromHours(2));
    private readonly string _root = Path.Combine(Path.GetTempPath(), "itdoku-redaktion-" + Guid.NewGuid().ToString("N"));

    public RedactionTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        if (Directory.Exists(_root)) Directory.Delete(_root, recursive: true);
    }

    // ---------- Test data ----------

    /// <summary>PNG 3 × 2 pixels (only the header matters for size and format).</summary>
    private static byte[] Png()
    {
        var png = WordRenderer.PlaceholderPng();
        // Write width 3, height 2 into the IHDR.
        png[19] = 3;
        png[23] = 2;
        return png;
    }

    /// <summary>JPEG header with SOF0 (height 20, width 40); reading the size needs no more.</summary>
    private static readonly byte[] Jpeg =
    [
        0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, (byte)'J', (byte)'F', (byte)'I', (byte)'F', 0, 1, 1, 0, 0, 1, 0, 1, 0, 0,
        0xFF, 0xC0, 0x00, 0x11, 0x08, 0x00, 0x14, 0x00, 0x28, 0x03, 1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1, 0xFF, 0xD9,
    ];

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

    private static Target T(string address) => new() { Address = address };

    private static string Html(DocumentModel doc) => WebUtility.HtmlDecode(HtmlRenderer.Render(doc));

    private static RedactionInput Input(Action<CustomerRedaction> change)
    {
        var r = new CustomerRedaction { Customer = Customer };
        change(r);
        return new RedactionInput(r);
    }

    // ---------- Storage ----------

    [Fact]
    public void Update_round_trips_and_drops_empty_entries()
    {
        CustomerRedactions.Update(_root, Customer, r =>
        {
            r.Introduction = "ZZZ QA Einleitung";
            r.Chapters.Add(new ChapterRedaction { Id = "windows", Hidden = true });
            r.Chapters.Add(new ChapterRedaction { Id = "linux" });
            r.Contacts.Add(new RedactionContact { Side = ContactSide.Customer, Name = "ZZZ QA Ansprechpartner" });
        });
        var read = CustomerRedactions.Load(_root, Customer)!;
        Assert.Equal("ZZZ QA Einleitung", read.Introduction);
        Assert.True(read.Chapter("windows")!.Hidden);
        // A chapter without entries is not saved.
        Assert.Null(read.Chapter("linux"));
        Assert.Equal(Customer, read.Customer);
        Assert.NotNull(read.Saved);
        // Counter-check: without a file no edits.
        Assert.Null(CustomerRedactions.Load(_root, "ZZZ QA Anderer"));
    }

    [Fact]
    public void Unreadable_foreign_or_newer_files_are_never_overwritten()
    {
        var dir = RunStore.CustomerDirectory(_root, Customer);
        Directory.CreateDirectory(dir);
        var path = CustomerRedactions.PathIn(dir);

        File.WriteAllText(path, "{ kaputt");
        Assert.Throws<IOException>(() => CustomerRedactions.Update(_root, Customer, r => r.Introduction = "x"));
        Assert.Equal("{ kaputt", File.ReadAllText(path));

        File.WriteAllText(path, "{\"Version\":1,\"Customer\":\"ZZZ QA Fremd\"}");
        Assert.Throws<IOException>(() => CustomerRedactions.Update(_root, Customer, r => r.Introduction = "x"));
        Assert.Contains("ZZZ QA Fremd", File.ReadAllText(path));

        File.WriteAllText(path, "{\"Version\":99,\"Customer\":\"ZZZ QA Redaktion\"}");
        Assert.Throws<IOException>(() => CustomerRedactions.Update(_root, Customer, r => r.Introduction = "x"));
        Assert.Contains("99", File.ReadAllText(path));

        // Positive control: a valid file of the same version is changed.
        File.WriteAllText(path, "{\"Version\":1,\"Customer\":\"ZZZ QA Redaktion\"}");
        CustomerRedactions.Update(_root, Customer, r => r.Introduction = "ZZZ QA neu");
        Assert.Equal("ZZZ QA neu", CustomerRedactions.Load(_root, Customer)!.Introduction);
    }

    [Fact]
    public void Hidden_devices_without_any_feature_are_dropped_when_read()
    {
        var dir = RunStore.CustomerDirectory(_root, Customer);
        Directory.CreateDirectory(dir);
        File.WriteAllText(CustomerRedactions.PathIn(dir),
            "{\"Version\":1,\"Customer\":\"ZZZ QA Redaktion\",\"HiddenDevices\":[{\"Label\":\"leer\"},{\"Label\":\"srv\",\"Serials\":[\"ZZZQA-SN-1\"]},null]}");
        var device = Assert.Single(CustomerRedactions.Load(_root, Customer)!.HiddenDevices);
        Assert.Equal("srv", device.Label);
    }

    // ---------- Logo ----------

    [Fact]
    public void Logo_is_checked_by_content_and_only_one_format_is_kept()
    {
        Assert.Equal("logo.png", CustomerRedactions.ImportLogo(_root, Customer, Png()));
        Assert.Equal("logo.jpg", CustomerRedactions.ImportLogo(_root, Customer, Jpeg));
        var dir = RunStore.CustomerDirectory(_root, Customer);
        Assert.False(File.Exists(Path.Combine(dir, "logo.png")));
        Assert.True(File.Exists(Path.Combine(dir, "logo.jpg")));

        // Not an image (even a matching extension in the name does not matter): rejected.
        Assert.Throws<InvalidDataException>(() => CustomerRedactions.ImportLogo(_root, Customer, "GIF89a"u8.ToArray()));
        var huge = new byte[CustomerRedactions.MaxLogoBytes + 1];
        Png().CopyTo(huge, 0);
        Assert.Throws<InvalidDataException>(() => CustomerRedactions.ImportLogo(_root, Customer, huge));

        // Read only with matching content: a PNG file under the JPEG name does not count.
        var r = new CustomerRedaction { Customer = Customer, Logo = "logo.jpg" };
        Assert.Equal(Jpeg, CustomerRedactions.ReadLogo(dir, r));
        File.WriteAllBytes(Path.Combine(dir, "logo.jpg"), Png());
        Assert.Null(CustomerRedactions.ReadLogo(dir, r));
        // A path instead of one of the fixed names is never read.
        Assert.Null(CustomerRedactions.ReadLogo(dir, new CustomerRedaction { Logo = "..\\logo.png" }));
    }

    [Fact]
    public void Logo_size_is_read_from_png_and_jpeg_headers()
    {
        Assert.Equal((3, 2), ImageSize.Of(Png()));
        Assert.Equal((40, 20), ImageSize.Of(Jpeg));
        Assert.Null(ImageSize.Of("GIF89a"u8));
    }

    [Fact]
    public void Logo_is_shown_in_html_and_word()
    {
        var doc = DocumentBuilder.Build(Customer, [], Date, redaction: new RedactionInput(new CustomerRedaction { Customer = Customer }, Png()));
        Assert.Contains("src=\"data:image/png;base64,", HtmlRenderer.Render(doc), StringComparison.Ordinal);
        var path = Path.Combine(_root, "logo.docx");
        WordRenderer.Render(doc, path);
        using (var word = WordprocessingDocument.Open(path, false))
            Assert.Contains(word.MainDocumentPart!.ImageParts, p => p.ContentType == "image/png");

        // Counter-check: without a logo no image in HTML or in Word.
        var plain = DocumentBuilder.Build(Customer, [], Date, redaction: Input(_ => { }));
        Assert.DoesNotContain("class=\"logo\"", HtmlRenderer.Render(plain), StringComparison.Ordinal);
        WordRenderer.Render(plain, path);
        using (var word = WordprocessingDocument.Open(path, false))
            Assert.Empty(word.MainDocumentPart!.ImageParts);
    }

    // ---------- Applying to the document ----------

    [Fact]
    public void Chapters_are_hidden_and_get_own_texts()
    {
        var outputs = new[] { Win("192.0.2.10", "zzzqa-srv01", "ZZZQA-SN-1") };
        var doc = DocumentBuilder.Build(Customer, outputs, Date, redaction: Input(r =>
        {
            r.Introduction = "ZZZ QA Vorwort Zeile 1\nZZZ QA Vorwort Zeile 2";
            r.Chapters.Add(new ChapterRedaction { Id = DocumentBuilder.Chapters.Protocol, Hidden = true });
            r.Chapters.Add(new ChapterRedaction { Id = DocumentBuilder.Chapters.Windows, Introduction = "ZZZ QA Einleitung Windows", Assessment = "ZZZ QA Bewertung Windows" });
            r.Contacts.Add(new RedactionContact { Side = ContactSide.Provider, Name = "ZZZ QA Techniker", Phone = "+49 000 000" });
        }));

        Assert.DoesNotContain(doc.Sections, s => s.Id == DocumentBuilder.Chapters.Protocol);
        Assert.Equal(DocumentBuilder.Chapters.Introduction, doc.Sections[0].Id);
        Assert.Equal(2, doc.Sections[0].Blocks.Count);
        Assert.Equal(DocumentBuilder.Chapters.Contacts, doc.Sections[1].Id);
        var windows = Assert.Single(doc.Sections, s => s.Id == DocumentBuilder.Chapters.Windows);
        Assert.Equal("ZZZ QA Einleitung Windows", Assert.IsType<ParagraphBlock>(windows.Blocks[0]).Text);
        Assert.Equal("Bewertung", windows.Subsections[^1].Title);
        var html = Html(doc);
        Assert.Contains("ZZZ QA Bewertung Windows", html);
        Assert.Contains("ZZZ QA Techniker", html);

        // Counter-check: without edits the log is there and none of this is in the document.
        var plain = DocumentBuilder.Build(Customer, outputs, Date);
        Assert.Contains(plain.Sections, s => s.Id == DocumentBuilder.Chapters.Protocol);
        Assert.DoesNotContain("ZZZ QA", Html(plain).Replace(Customer, ""));
    }

    [Fact]
    public void A_hidden_device_is_recognized_by_serial_after_an_address_change()
    {
        var srv01 = Win("192.0.2.10", "zzzqa-srv01", "ZZZQA-SN-1");
        var srv02 = Win("192.0.2.11", "zzzqa-srv02", "ZZZQA-SN-2");
        var choices = DocumentRedaction.DeviceChoices(null, [T("192.0.2.10"), T("192.0.2.11")], [srv01, srv02]);
        var hide = Assert.Single(choices, c => c.Label == "zzzqa-srv01").Facts;
        Assert.Contains("ZZZQA-SN-1", hide.Serials);

        // Next run: srv01 has a new address and a new name, only the serial number remains.
        var moved = Win("192.0.2.50", "zzzqa-srv01-neu", "ZZZQA-SN-1");
        var input = Input(r => r.HiddenDevices.Add(hide));
        var doc = DocumentBuilder.Build(Customer, [moved, srv02], Date, [T("192.0.2.50"), T("192.0.2.11")], redaction: input);
        var html = Html(doc);
        Assert.DoesNotContain("zzzqa-srv01-neu", html);
        Assert.DoesNotContain("192.0.2.50", html);
        Assert.Contains("1 Abfrage gehört zu Geräten, die in der Redaktion ausgeblendet sind", html);
        // Positive control: the other device remains; without edits srv01 would be in the document.
        Assert.Contains("zzzqa-srv02", html);
        Assert.Contains("zzzqa-srv01-neu", Html(DocumentBuilder.Build(Customer, [moved, srv02], Date, [T("192.0.2.50"), T("192.0.2.11")])));

        // The selection shows it as hidden, and it does not count as "not in this run".
        Assert.True(Assert.Single(DocumentRedaction.DeviceChoices(input.Redaction, [], [moved, srv02]), c => c.Label == "zzzqa-srv01-neu").Hidden);
        Assert.Empty(DocumentRedaction.Unmatched(input.Redaction, [], [moved, srv02]));
        Assert.Single(DocumentRedaction.Unmatched(input.Redaction, [], [srv02]));
    }

    [Fact]
    public void An_address_alone_does_not_hide_a_different_device()
    {
        // Same address but different serial number: a different device (as in the run comparison), stays visible.
        var input = Input(r => r.HiddenDevices.Add(new HiddenDevice { Label = "alt", Serials = ["ZZZQA-SN-ALT"], Addresses = ["192.0.2.10"] }));
        var html = Html(DocumentBuilder.Build(Customer, [Win("192.0.2.10", "zzzqa-srv09", "ZZZQA-SN-9")], Date, redaction: input));
        Assert.Contains("zzzqa-srv09", html);
        // Counter-check: without a serial number in the entry the address is enough.
        var byAddress = Input(r => r.HiddenDevices.Add(new HiddenDevice { Label = "alt", Addresses = ["192.0.2.10"] }));
        Assert.DoesNotContain("zzzqa-srv09", Html(DocumentBuilder.Build(Customer, [Win("192.0.2.10", "zzzqa-srv09", "ZZZQA-SN-9")], Date, redaction: byAddress)));
    }

    // ---------- Writing and rewriting ----------

    private string NewRun(params CollectorOutput[] outputs)
    {
        using var store = RunStore.Create(_root, Customer, Date);
        foreach (var o in outputs) store.WriteRaw(o);
        store.WriteJson("targets.json", outputs.Select(o => T(o.Target)).ToArray());
        return store.Directory;
    }

    [Fact]
    public void A_run_uses_the_customer_redaction_and_a_rewrite_keeps_it()
    {
        CustomerRedactions.Update(_root, Customer, r => r.Chapters.Add(new ChapterRedaction { Id = DocumentBuilder.Chapters.Protocol, Hidden = true }));
        var run = NewRun(Win("192.0.2.10", "zzzqa-srv01", "ZZZQA-SN-1"));

        var files = ReportWriter.WriteWithCustomerRedaction(run, Customer, Date);
        Assert.Null(files.RedactionNote);
        Assert.DoesNotContain("Abfrageprotokoll", File.ReadAllText(files.Html));
        Assert.True(File.Exists(CustomerRedactions.PathIn(run)));

        // Changed later: rewriting from the run folder (run comparison) still shows the state of this document.
        CustomerRedactions.Update(_root, Customer, r => r.Chapters.Clear());
        ReportWriter.WriteAll(run, Customer, Date, writeDrawIo: false);
        Assert.DoesNotContain("Abfrageprotokoll", File.ReadAllText(files.Html));
        // Counter-check: regenerated with the current edits, the log is back.
        ReportWriter.WriteWithCustomerRedaction(run, Customer, Date);
        Assert.Contains("Abfrageprotokoll", File.ReadAllText(files.Html));
    }

    [Fact]
    public void An_unreadable_customer_redaction_does_not_stop_the_document()
    {
        var run = NewRun(Win("192.0.2.10", "zzzqa-srv01", "ZZZQA-SN-1"));
        File.WriteAllText(CustomerRedactions.PathIn(RunStore.CustomerDirectory(_root, Customer)), "{ kaputt");
        var files = ReportWriter.WriteWithCustomerRedaction(run, Customer, Date);
        Assert.NotNull(files.RedactionNote);
        Assert.Contains("zzzqa-srv01", File.ReadAllText(files.Html));
        // Counter-check: readable, without a note.
        File.Delete(CustomerRedactions.PathIn(RunStore.CustomerDirectory(_root, Customer)));
        Assert.Null(ReportWriter.WriteWithCustomerRedaction(run, Customer, Date).RedactionNote);
    }
}
