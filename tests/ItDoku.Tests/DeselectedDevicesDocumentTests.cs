using ItDoku.Core.Model;
using ItDoku.Report;

namespace ItDoku.Tests;

/// <summary>Abgewählte Geräte: eigene kurze Liste unter „Abgefragte Geräte“, nicht in der Übersicht und nicht gezählt.</summary>
public sealed class DeselectedDevicesDocumentTests
{
    private static readonly DateTimeOffset Date = new(2026, 7, 14, 10, 0, 0, TimeSpan.FromHours(2));

    private static Target Queried => new() { Address = "192.0.2.10", HostName = "zzzqa-srv01.example.test", Kind = TargetKind.Windows, OpenPorts = [135, 445] };
    private static Target Skipped => new() { Address = "192.0.2.20", HostName = "zzzqa-drucker.example.test", Kind = TargetKind.Printer, OpenPorts = [9100], Excluded = true };

    [Fact]
    public void Deselected_devices_get_their_own_short_list()
    {
        var s = DocumentBuilder.DevicesSection([Skipped, Queried])!;

        Assert.Contains(s.Blocks.OfType<ParagraphBlock>(), p => p.Text.StartsWith("1 Gerät im Lauf", StringComparison.Ordinal));
        var overview = s.Blocks.OfType<TableBlock>().First();
        Assert.Equal(["192.0.2.10"], overview.Rows.Select(r => r[0]));
        Assert.DoesNotContain(overview.Rows, r => r.Any(c => c.Contains("abgewählt", StringComparison.Ordinal)));

        var sub = Assert.Single(s.Subsections);
        Assert.Equal(DocumentBuilder.SkippedTitle, sub.Title);
        var list = Assert.Single(sub.Blocks.OfType<TableBlock>());
        Assert.Equal(["Adresse", "Name", "Art"], list.Header);
        var row = Assert.Single(list.Rows);
        Assert.Equal("192.0.2.20", row[0]);
        Assert.Equal("zzzqa-drucker.example.test", row[1]);
        // Nur Adresse, Name, Art: keine offenen Ports eines bewusst nicht gelesenen Geräts.
        Assert.DoesNotContain("9100", string.Join("|", row), StringComparison.Ordinal);
        Assert.Contains(sub.Blocks.OfType<ParagraphBlock>(), p => p.IsNote && p.Text.StartsWith("1 Gerät wurde gefunden", StringComparison.Ordinal));
    }

    [Fact]
    public void Without_deselected_devices_there_is_no_extra_list()
    {
        // Gegenprobe: ohne Abgewählte kein Unterabschnitt.
        Assert.Empty(DocumentBuilder.DevicesSection([Queried])!.Subsections);
    }

    [Fact]
    public void Only_deselected_devices_still_give_the_list_without_an_empty_overview()
    {
        var s = DocumentBuilder.DevicesSection([Skipped])!;
        Assert.Equal("Kein Gerät abgefragt.", Assert.Single(s.Blocks.OfType<ParagraphBlock>()).Text);
        Assert.Empty(s.Blocks.OfType<TableBlock>());
        Assert.Single(s.Subsections);
    }

    [Fact]
    public void A_device_hidden_by_the_redaction_is_missing_from_the_list_too()
    {
        var redaction = new CustomerRedaction { HiddenDevices = [new HiddenDevice { Label = "ZZZ QA", Addresses = ["192.0.2.20"] }] };
        var doc = DocumentBuilder.Build("ZZZ QA Kunde", [], Date, [Queried, Skipped], redaction: new RedactionInput(redaction));
        var text = string.Join("|", doc.Sections.SelectMany(Flatten));
        Assert.DoesNotContain("192.0.2.20", text, StringComparison.Ordinal);
        Assert.DoesNotContain(DocumentBuilder.SkippedTitle, text, StringComparison.Ordinal);
        // Positivkontrolle: ohne Redaktion steht es darin.
        var shown = string.Join("|", DocumentBuilder.Build("ZZZ QA Kunde", [], Date, [Queried, Skipped]).Sections.SelectMany(Flatten));
        Assert.Contains("192.0.2.20", shown, StringComparison.Ordinal);
    }

    [Fact]
    public void The_redaction_list_marks_deselected_devices_and_puts_them_last()
    {
        // Der Drucker käme nach dem Namen vor dem Server: Er steht nur als Abgewählter am Ende.
        var choices = DocumentRedaction.DeviceChoices(null, [Skipped, Queried], []);
        Assert.Equal(["192.0.2.10", "192.0.2.20"], choices.Select(c => c.Addresses));
        Assert.False(choices[0].Deselected);
        Assert.True(choices[1].Deselected);
        Assert.Contains("abgewählt", new ItDoku.ViewModels.RedactionDeviceItem(choices[1].Label, choices[1].Addresses, choices[1].Facts,
            inRun: true, deselected: choices[1].Deselected).Note, StringComparison.Ordinal);
    }

    [Fact]
    public void A_deselected_address_with_the_mac_of_a_queried_device_counts_as_that_device()
    {
        // Zweite Adresse desselben Servers (gleiche MAC): ein Gerät, abgefragt, also nicht als abgewählt markiert.
        var queried = Queried;
        queried.Fingerprints[TargetFacts.Mac] = "00:00:5E:00:53:01";
        var second = new Target { Address = "192.0.2.11", Excluded = true };
        second.Fingerprints[TargetFacts.Mac] = "00:00:5E:00:53:01";
        var choice = Assert.Single(DocumentRedaction.DeviceChoices(null, [queried, second], []));
        Assert.False(choice.Deselected);
        // Gegenprobe: andere MAC, zwei Einträge, der zweite abgewählt.
        second.Fingerprints[TargetFacts.Mac] = "00:00:5E:00:53:02";
        Assert.Equal([false, true], DocumentRedaction.DeviceChoices(null, [queried, second], []).Select(c => c.Deselected));
    }

    private static IEnumerable<string> Flatten(Section s) =>
        new[] { s.Title }
            .Concat(s.Blocks.OfType<TableBlock>().SelectMany(t => t.Rows.SelectMany(r => r)))
            .Concat(s.Blocks.OfType<ParagraphBlock>().Select(p => p.Text))
            .Concat(s.Subsections.SelectMany(Flatten));
}
