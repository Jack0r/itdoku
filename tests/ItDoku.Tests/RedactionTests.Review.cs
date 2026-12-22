using System.Text.Json.Nodes;
using DocumentFormat.OpenXml.Packaging;
using DocumentFormat.OpenXml.Validation;
using ItDoku.Core.Model;
using ItDoku.Report;

namespace ItDoku.Tests;

/// <summary>Edits: cases from code and security review (copy in the run folder, recognition, side files, logo, links).</summary>
public sealed partial class RedactionTests
{
    private static CollectorOutput Failed(string target) => new()
    {
        Collector = "windows", Target = target, Status = CollectStatus.Failed, Errors = ["Zugriff verweigert"],
    };

    private static CollectorOutput NetCli(string target, string name) => new()
    {
        Collector = "netcli", Target = target, HostName = name,
        Data = new JsonObject
        {
            ["netcli"] = new JsonObject
            {
                ["system"] = new JsonObject { ["hostname"] = name },
                ["config"] = new JsonObject { ["text"] = "hostname " + name, ["lines"] = 1, ["redactions"] = 0 },
            },
        },
    };

    [Fact]
    public void An_unreadable_customer_redaction_keeps_the_copy_of_the_run()
    {
        CustomerRedactions.Update(_root, Customer, r => r.Chapters.Add(new ChapterRedaction { Id = DocumentBuilder.Chapters.Protocol, Hidden = true }));
        var run = NewRun(Win("192.0.2.10", "zzzqa-srv01", "ZZZQA-SN-1"));
        var files = ReportWriter.WriteWithCustomerRedaction(run, Customer, Date);
        var copy = File.ReadAllText(CustomerRedactions.PathIn(run));

        File.WriteAllText(CustomerRedactions.PathIn(RunStore.CustomerDirectory(_root, Customer)), "{ kaputt");
        files = ReportWriter.WriteWithCustomerRedaction(run, Customer, Date);
        Assert.Contains("zuletzt angewandten Redaktion", files.RedactionNote, StringComparison.Ordinal);
        Assert.Equal(copy, File.ReadAllText(CustomerRedactions.PathIn(run)));
        Assert.DoesNotContain("Abfrageprotokoll", File.ReadAllText(files.Html), StringComparison.Ordinal);

        // Counter-check: a run without a copy is created without edits, with a note.
        File.Delete(CustomerRedactions.PathIn(run));
        files = ReportWriter.WriteWithCustomerRedaction(run, Customer, Date);
        Assert.Contains("ohne Redaktion", files.RedactionNote, StringComparison.Ordinal);
        Assert.Contains("Abfrageprotokoll", File.ReadAllText(files.Html), StringComparison.Ordinal);
    }

    [Fact]
    public void Saved_facts_are_kept_when_a_run_recognises_the_device_only_by_address()
    {
        var r = new CustomerRedaction { Customer = Customer };
        r.HiddenDevices.Add(new HiddenDevice { Label = "zzzqa-srv01", Serials = ["ZZZQA-SN-1"], Addresses = ["192.0.2.10"] });
        // This run could not read the device: only the address.
        var choice = Assert.Single(DocumentRedaction.DeviceChoices(r, [T("192.0.2.10")], [Failed("192.0.2.10")]));
        Assert.True(choice.Hidden);
        Assert.Contains("ZZZQA-SN-1", choice.Facts.Serials);

        // Counter-check: with the traits saved this way it stays hidden after an address change.
        var saved = new CustomerRedaction { Customer = Customer, HiddenDevices = [choice.Facts] };
        Assert.True(Assert.Single(DocumentRedaction.DeviceChoices(saved, [T("192.0.2.77")], [Win("192.0.2.77", "zzzqa-srv01", "ZZZQA-SN-1")])).Hidden);
    }

    [Fact]
    public void Same_address_with_another_name_is_another_device()
    {
        var r = new CustomerRedaction { Customer = Customer };
        r.HiddenDevices.Add(new HiddenDevice { Label = "zzzqa-srv01", Names = ["zzzqa-srv01"], Addresses = ["192.0.2.10"] });
        var other = new CollectorOutput
        {
            Collector = "windows", Target = "192.0.2.10",
            Data = new JsonObject { ["os"] = new JsonObject { ["Caption"] = "Windows" }, ["computerSystem"] = new JsonObject { ["DNSHostName"] = "zzzqa-drucker" } },
        };
        Assert.False(Assert.Single(DocumentRedaction.DeviceChoices(r, [T("192.0.2.10")], [other])).Hidden);
        // Counter-check: the same name at the same address is recognized.
        Assert.True(Assert.Single(DocumentRedaction.DeviceChoices(r, [T("192.0.2.10")], [Win("192.0.2.10", "zzzqa-srv01", "ZZZQA-SN-1")])).Hidden);
        Assert.False(DocumentRedaction.AddressOnly(r.HiddenDevices[0]));
        Assert.True(DocumentRedaction.AddressOnly(new HiddenDevice { Addresses = ["192.0.2.10"] }));
    }

    [Fact]
    public void Hiding_a_server_keeps_queries_for_the_whole_environment()
    {
        var ad = new CollectorOutput { Collector = "activedirectory", Target = "192.0.2.10", Data = new JsonObject { ["dc"] = new JsonObject() } };
        var outputs = new[] { Win("192.0.2.10", "zzzqa-dc01", "ZZZQA-SN-1"), ad, Win("192.0.2.11", "zzzqa-srv02", "ZZZQA-SN-2") };
        var r = new CustomerRedaction { Customer = Customer };
        r.HiddenDevices.Add(new HiddenDevice { Label = "zzzqa-dc01", Serials = ["ZZZQA-SN-1"] });

        var (kept, targets, hidden) = DocumentRedaction.HideDevices(r, [T("192.0.2.10"), T("192.0.2.11")], outputs);
        Assert.Equal(1, hidden);
        Assert.Contains(ad, kept);
        Assert.DoesNotContain(outputs[0], kept);
        Assert.Equal("192.0.2.11", Assert.Single(targets).Address);
        // Counter-check: without hiding everything remains.
        Assert.Equal(3, DocumentRedaction.HideDevices(new CustomerRedaction(), [T("192.0.2.10")], outputs).Outputs.Count);
    }

    [Fact]
    public void Side_files_of_hidden_devices_are_not_written_and_removed()
    {
        var run = NewRun(NetCli("192.0.2.20", "zzzqa-sw01"), NetCli("192.0.2.21", "zzzqa-sw02"));
        var outputs = RunStore.ReadRaw(run);
        string Config(string target) => Path.Combine(run, DocumentBuilder.ConfigFolder, DocumentBuilder.ConfigFileName(outputs.Single(o => o.Target == target)));

        ReportWriter.WriteAll(run, Customer, Date, writeDrawIo: false);
        Assert.True(File.Exists(Config("192.0.2.20")));

        var r = new CustomerRedaction { Customer = Customer };
        r.HiddenDevices.Add(new HiddenDevice { Label = "zzzqa-sw01", Names = ["zzzqa-sw01"] });
        ReportWriter.WriteAll(run, Customer, Date, writeDrawIo: false, redaction: new RedactionInput(r));
        Assert.False(File.Exists(Config("192.0.2.20")));
        // Counter-check: the other switch's file remains.
        Assert.True(File.Exists(Config("192.0.2.21")));
    }

    [Fact]
    public void Broken_image_headers_give_no_size_and_no_exception()
    {
        Assert.Null(ImageSize.Of([]));
        Assert.Null(ImageSize.Of([0xFF]));
        Assert.Null(ImageSize.Of(Jpeg.AsSpan(0, 12)));
        Assert.Null(ImageSize.Of([0xFF, 0xD8, 0xFF, .. Enumerable.Repeat((byte)0xFF, 5000)]));
        // PNG whose first chunk is not IHDR.
        var png = Png();
        png[12] = (byte)'X';
        Assert.Null(ImageSize.Of(png));
        // Counter-check: an RST marker before the SOF is skipped, the size is found.
        byte[] withRst = [0xFF, 0xD8, 0xFF, 0xD0, .. Jpeg.AsSpan(2)];
        Assert.Equal((40, 20), ImageSize.Of(withRst));
    }

    [Fact]
    public void Oversized_logo_is_not_read()
    {
        var dir = RunStore.CustomerDirectory(_root, Customer);
        Directory.CreateDirectory(dir);
        var r = new CustomerRedaction { Customer = Customer, Logo = "logo.png" };
        var big = new byte[CustomerRedactions.MaxLogoBytes + 1];
        Png().CopyTo(big, 0);
        File.WriteAllBytes(Path.Combine(dir, "logo.png"), big);
        Assert.Null(CustomerRedactions.ReadLogo(dir, r));
        // Counter-check: exactly at the limit is read (without the bytes appended after the end of the image).
        File.WriteAllBytes(Path.Combine(dir, "logo.png"), big[..CustomerRedactions.MaxLogoBytes]);
        Assert.Equal(Png(), CustomerRedactions.ReadLogo(dir, r));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Word_with_logo_and_contacts_is_valid_and_texts_are_escaped(bool png)
    {
        var input = Input(r =>
        {
            r.Introduction = "<script>alert(1)</script> & Co";
            r.Contacts.Add(new RedactionContact { Side = ContactSide.Customer, Name = "<b>ZZZ QA</b>", Email = "qa@example.invalid" });
        }) with { Logo = png ? Png() : Jpeg };
        var doc = DocumentBuilder.Build(Customer, [Win("192.0.2.10", "zzzqa-srv01", "ZZZQA-SN-1")], Date, redaction: input);

        var html = HtmlRenderer.Render(doc);
        Assert.DoesNotContain("<script>alert", html, StringComparison.Ordinal);
        Assert.DoesNotContain("<b>ZZZ QA</b>", html, StringComparison.Ordinal);
        Assert.Contains("&lt;script&gt;", html, StringComparison.Ordinal);

        var path = Path.Combine(_root, "valid.docx");
        WordRenderer.Render(doc, path);
        using var word = WordprocessingDocument.Open(path, false);
        var errors = new OpenXmlValidator().Validate(word, TestContext.Current.CancellationToken).Select(e => $"{e.Path?.XPath}: {e.Description}").ToList();
        Assert.True(errors.Count == 0, string.Join(Environment.NewLine, errors.Take(6)));
        Assert.Contains(word.MainDocumentPart!.ImageParts, p => p.ContentType == (png ? "image/png" : "image/jpeg"));
        Assert.Contains("<script>alert(1)</script> & Co", word.MainDocumentPart.Document!.InnerText, StringComparison.Ordinal);
    }

    [Fact]
    public void A_linked_customer_folder_is_neither_read_nor_written()
    {
        var target = Path.Combine(_root, "woanders");
        Directory.CreateDirectory(target);
        var dir = RunStore.CustomerDirectory(_root, Customer);
        TestJunction.Create(dir, target);
        try
        {
            Assert.Throws<IOException>(() => CustomerRedactions.Load(_root, Customer));
            Assert.Throws<IOException>(() => CustomerRedactions.Update(_root, Customer, r => r.Introduction = "x"));
            Assert.Throws<IOException>(() => CustomerRedactions.ImportLogo(_root, Customer, Png()));
            Assert.Empty(Directory.GetFileSystemEntries(target));
        }
        finally
        {
            Directory.Delete(dir);
        }
        // Counter-check: as an ordinary folder both work.
        CustomerRedactions.Update(_root, Customer, r => r.Introduction = "x");
        Assert.Equal("logo.png", CustomerRedactions.ImportLogo(_root, Customer, Png()));
    }

    [Fact]
    public void Side_files_behind_a_link_or_locked_are_left_and_reported()
    {
        var run = NewRun(NetCli("192.0.2.20", "zzzqa-sw01"));
        ReportWriter.WriteAll(run, Customer, Date, writeDrawIo: false);
        var folder = Path.Combine(run, DocumentBuilder.ConfigFolder);
        var file = Path.Combine(folder, DocumentBuilder.ConfigFileName(RunStore.ReadRaw(run).Single()));
        var r = new CustomerRedaction { Customer = Customer };
        r.HiddenDevices.Add(new HiddenDevice { Label = "zzzqa-sw01", Names = ["zzzqa-sw01"] });

        // Locked: the document is still generated, with a note.
        ReportFiles files;
        using (new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.None))
            files = ReportWriter.WriteAll(run, Customer, Date, writeDrawIo: false, redaction: new RedactionInput(r));
        Assert.Contains("ließen sich nicht entfernen", files.RedactionNote, StringComparison.Ordinal);
        Assert.DoesNotContain("zzzqa-sw01", File.ReadAllText(files.Html), StringComparison.OrdinalIgnoreCase);
        Assert.True(File.Exists(file));

        // Folder as a link: the file behind it is never deleted.
        var elsewhere = Path.Combine(_root, "woanders");
        Directory.Move(folder, elsewhere);
        TestJunction.Create(folder, elsewhere);
        try
        {
            ReportWriter.WriteAll(run, Customer, Date, writeDrawIo: false, redaction: new RedactionInput(r));
            Assert.True(File.Exists(Path.Combine(elsewhere, Path.GetFileName(file))));
        }
        finally
        {
            Directory.Delete(folder);
        }
        // Counter-check: as an ordinary folder it is removed, without a note.
        Directory.Move(elsewhere, folder);
        Assert.Null(ReportWriter.WriteAll(run, Customer, Date, writeDrawIo: false, redaction: new RedactionInput(r)).RedactionNote);
        Assert.False(File.Exists(file));
    }

    // ---------- Devices with environment queries only ----------

    private static CollectorOutput EnvQuery(string collector, string target, string host) => new()
    {
        Collector = collector, Target = target, HostName = host,
        Data = collector == "vcenter"
            ? new JsonObject { ["vsphere"] = new JsonObject { ["about"] = new JsonObject { ["fullName"] = "VMware vCenter Server 8.0.2" } } }
            : new JsonObject { ["dc"] = new JsonObject { ["dnsHostName"] = host } },
    };

    [Fact]
    public void A_device_with_only_environment_queries_is_marked()
    {
        var vc = EnvQuery("vcenter", "192.0.2.30", "zzzqa-vc.example.invalid");
        var dc = new[] { Win("192.0.2.10", "zzzqa-dc01", "ZZZQA-SN-1"), EnvQuery("activedirectory", "192.0.2.10", "zzzqa-dc01.zzzqa.example.invalid") };
        var srv = Win("192.0.2.11", "zzzqa-srv02", "ZZZQA-SN-2");
        var adOnly = EnvQuery("activedirectory", "192.0.2.12", "zzzqa-dc02.zzzqa.example.invalid");
        var veeamWlan = new[]
        {
            new CollectorOutput { Collector = "veeam", Target = "192.0.2.13", HostName = "zzzqa-vbr", Data = new JsonObject() },
            new CollectorOutput { Collector = "wlan", Target = "192.0.2.13", HostName = "zzzqa-vbr", Data = new JsonObject() },
        };
        var targets = new[] { T("192.0.2.10"), T("192.0.2.11"), T("192.0.2.12"), T("192.0.2.13"), T("192.0.2.30"), T("192.0.2.40") };
        var choices = DocumentRedaction.DeviceChoices(null, targets, [vc, .. dc, srv, adOnly, .. veeamWlan]);
        DeviceChoice At(string address) => Assert.Single(choices, c => c.Addresses.Contains(address, StringComparison.Ordinal));

        // Only vCenter, only AD, only Veeam and Wi-Fi: environment queries, they would have stayed in the document when hidden.
        Assert.True(At("192.0.2.30").EnvironmentOnly);
        Assert.True(At("192.0.2.12").EnvironmentOnly);
        Assert.True(At("192.0.2.13").EnvironmentOnly);
        // Counter-checks: Windows server, DC with its own Windows query and AD, target without any query.
        Assert.False(At("192.0.2.11").EnvironmentOnly);
        Assert.False(At("192.0.2.10").EnvironmentOnly);
        Assert.False(At("192.0.2.40").EnvironmentOnly);

        // The marking remains even when hidden.
        var r = new CustomerRedaction { Customer = Customer };
        r.HiddenDevices.Add(new HiddenDevice { Label = "zzzqa-vc", Addresses = ["192.0.2.30"] });
        var hidden = Assert.Single(DocumentRedaction.DeviceChoices(r, [T("192.0.2.30")], [vc]));
        Assert.True(hidden.Hidden);
        Assert.True(hidden.EnvironmentOnly);
        // And indeed: when hidden, the vCenter query stays in the raw data for the document (hence the note).
        Assert.Contains(vc, DocumentRedaction.HideDevices(r, [T("192.0.2.30")], [vc]).Outputs);
    }

    [Fact]
    public void Device_note_names_environment_only_queries()
    {
        const string env = "nur Abfragen für die ganze Umgebung, sie bleiben im Dokument";
        var facts = new HiddenDevice { Label = "zzzqa-vc", Names = ["zzzqa-vc"] };
        Assert.Equal(env, new ItDoku.ViewModels.RedactionDeviceItem("zzzqa-vc", "192.0.2.30", facts, inRun: true, environmentOnly: true).Note);
        Assert.Equal("nicht in diesem Lauf; nur an der Adresse erkennbar; " + env,
            new ItDoku.ViewModels.RedactionDeviceItem("zzzqa-vc", "192.0.2.30", new HiddenDevice { Addresses = ["192.0.2.30"] }, inRun: false, environmentOnly: true).Note);
        // Counter-checks: without the marking no note (the default is false).
        Assert.Equal("", new ItDoku.ViewModels.RedactionDeviceItem("zzzqa-srv01", "192.0.2.10", facts, inRun: true).Note);
        Assert.Equal("nicht in diesem Lauf", new ItDoku.ViewModels.RedactionDeviceItem("zzzqa-srv01", "192.0.2.10", facts, inRun: false).Note);
    }
}
