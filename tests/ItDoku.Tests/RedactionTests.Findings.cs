using System.Text.Json.Nodes;
using ItDoku.Core.Model;
using ItDoku.Report;

namespace ItDoku.Tests;

/// <summary>Befunde in der Redaktion: Speicher, Kapitel „Befunde und Empfehlungen“, ausgeblendete Geräte, Wiedererkennen.</summary>
public sealed partial class RedactionTests
{
    /// <summary>Windows-Server mit eingeschaltetem SMB1 (ein Befund „Hoch“ je Gerät).</summary>
    private static CollectorOutput WinSmb1(string target, string name, string serial, DateTimeOffset? at = null)
    {
        var o = Win(target, name, serial);
        o.Data["smbServer"] = new JsonObject { ["EnableSMB1Protocol"] = true };
        return at is { } a ? new CollectorOutput { Collector = o.Collector, Target = o.Target, HostName = o.HostName, Data = o.Data, CollectedAt = a } : o;
    }

    private static FindingSuggestion Smb1Of(IReadOnlyList<FindingSuggestion> s, string name) =>
        Assert.Single(s, x => x.Rule == "smb1" && x.Text.Contains(name, StringComparison.OrdinalIgnoreCase));

    [Fact]
    public void Findings_and_thresholds_round_trip_and_invalid_thresholds_fall_back_to_the_default()
    {
        CustomerRedactions.Update(_root, Customer, r =>
        {
            r.Findings.Add(new FindingChoice { Key = "smb1|zzzqa-srv01|server", Decision = FindingDecision.Rejected });
            r.Findings.Add(new FindingChoice { Key = " ", Decision = FindingDecision.Accepted }); // ohne Schlüssel: fällt weg
            r.ManualFindings.Add(new ManualFinding { Priority = FindingPriority.Low, Text = "ZZZ QA eigener Befund", Subject = "ZZZ QA Bereich" });
            r.ManualFindings.Add(new ManualFinding { Text = "  " }); // ohne Text: fällt weg
            r.Thresholds.SnapshotDays = 14;
            r.Thresholds.FreePercent = 100; // außerhalb 1–99: gilt als Standard
        });
        var saved = CustomerRedactions.Load(_root, Customer)!;
        var choice = Assert.Single(saved.Findings);
        Assert.Equal(FindingDecision.Rejected, choice.Decision);
        // Groß-/Kleinschreibung zählt beim Wiederfinden nicht.
        Assert.Same(choice, saved.Finding("SMB1|ZZZQA-SRV01|SERVER"));
        Assert.Null(saved.Finding("smb1|zzzqa-srv02|server"));
        Assert.Equal("ZZZ QA eigener Befund", Assert.Single(saved.ManualFindings).Text);
        Assert.Equal(14, saved.Thresholds.SnapshotDays);
        Assert.Null(saved.Thresholds.FreePercent);
        Assert.Empty(saved.Thresholds.Validate());
        // Gegenprobe: ungültige Werte meldet Validate, bevor sie gespeichert werden.
        Assert.Single(new FindingThresholds { FreePercent = 100 }.Validate());
        Assert.Single(new FindingThresholds { UpsBatteryYears = 0 }.Validate());
    }

    [Fact]
    public void Accepted_and_manual_findings_form_the_chapter_rejected_and_open_ones_do_not()
    {
        IReadOnlyList<CollectorOutput> outputs =
            [WinSmb1("192.0.2.10", "zzzqa-srv01", "ZZZQA-SN-1"), WinSmb1("192.0.2.11", "zzzqa-srv02", "ZZZQA-SN-2"), WinSmb1("192.0.2.12", "zzzqa-srv03", "ZZZQA-SN-3")];
        var suggestions = DocumentBuilder.SuggestFindings(outputs, new FindingThresholds());
        var srv01 = Smb1Of(suggestions, "zzzqa-srv01");
        var srv02 = Smb1Of(suggestions, "zzzqa-srv02");
        Assert.Equal(FindingPriority.High, srv01.Priority);

        // Ohne Entscheidung: kein Kapitel (Vorschläge kommen nur nach Übernahme ins Dokument).
        var plain = DocumentBuilder.Build(Customer, outputs, Date, redaction: Input(_ => { }));
        Assert.DoesNotContain(plain.Sections, s => s.Id == DocumentBuilder.Chapters.Findings);

        var doc = DocumentBuilder.Build(Customer, outputs, Date, redaction: Input(r =>
        {
            r.Introduction = "ZZZ QA Einleitung";
            r.Findings.Add(new FindingChoice
            {
                Key = srv01.Key.ToUpperInvariant(), Decision = FindingDecision.Accepted, Priority = FindingPriority.Low,
                Recommendation = "ZZZ QA eigene Empfehlung",
            });
            r.Findings.Add(new FindingChoice { Key = srv02.Key, Decision = FindingDecision.Rejected });
            r.ManualFindings.Add(new ManualFinding { Priority = FindingPriority.High, Subject = "ZZZ QA Bereich", Text = "ZZZ QA eigener Befund", Recommendation = "ZZZ QA Rat" });
        }));
        Assert.Equal(DocumentBuilder.Chapters.Introduction, doc.Sections[0].Id);
        Assert.Equal(DocumentBuilder.Chapters.Findings, doc.Sections[1].Id);
        var html = Html(doc);
        var chapter = html[html.IndexOf("Befunde und Empfehlungen", StringComparison.Ordinal)..];
        Assert.Contains("ZZZ QA eigene Empfehlung", chapter, StringComparison.Ordinal);
        Assert.DoesNotContain(srv01.Recommendation, chapter, StringComparison.Ordinal); // eigene Empfehlung ersetzt die der Regel
        Assert.Contains("ZZZ QA Bereich: ZZZ QA eigener Befund", chapter, StringComparison.Ordinal);
        // Eigener Befund „Hoch“ vor dem übernommenen mit eigener Priorität „Niedrig“.
        Assert.True(chapter.IndexOf("ZZZ QA eigener Befund", StringComparison.Ordinal) < chapter.IndexOf(srv01.Text, StringComparison.Ordinal));
        Assert.Contains("Niedrig", chapter, StringComparison.Ordinal);
        Assert.DoesNotContain(srv02.Text, chapter, StringComparison.Ordinal); // verworfen
        Assert.DoesNotContain(Smb1Of(suggestions, "zzzqa-srv03").Text, chapter, StringComparison.Ordinal); // offen
    }

    [Fact]
    public void A_hidden_device_yields_no_suggestion_and_the_key_survives_a_new_run()
    {
        IReadOnlyList<Target> targets = [T("192.0.2.10"), T("192.0.2.11")];
        IReadOnlyList<CollectorOutput> outputs = [WinSmb1("192.0.2.10", "zzzqa-srv01", "ZZZQA-SN-1"), WinSmb1("192.0.2.11", "zzzqa-srv02", "ZZZQA-SN-2")];
        var redaction = new CustomerRedaction { Customer = Customer, HiddenDevices = [new HiddenDevice { Label = "zzzqa-srv02", Serials = ["ZZZQA-SN-2"] }] };
        var shown = DocumentRedaction.SuggestFindings(redaction, targets, outputs);
        Smb1Of(shown, "zzzqa-srv01");
        Assert.DoesNotContain(shown, s => s.Text.Contains("zzzqa-srv02", StringComparison.OrdinalIgnoreCase));
        // Gegenprobe: ohne Ausblenden liefert srv02 seinen Vorschlag.
        Smb1Of(DocumentRedaction.SuggestFindings(new CustomerRedaction { Customer = Customer }, targets, outputs), "zzzqa-srv02");

        // Ein späterer Lauf (andere Zeit, andere Adresse) ergibt denselben Schlüssel: Ein verworfener Vorschlag bleibt verworfen.
        var later = DocumentBuilder.SuggestFindings([WinSmb1("192.0.2.20", "zzzqa-srv01", "ZZZQA-SN-1", Date.AddDays(40))], new FindingThresholds());
        Assert.Equal(Smb1Of(shown, "zzzqa-srv01").Key, Smb1Of(later, "zzzqa-srv01").Key);
    }

    [Fact]
    public void A_hidden_chapter_takes_its_accepted_findings_with_it()
    {
        IReadOnlyList<CollectorOutput> outputs = [WinSmb1("192.0.2.10", "zzzqa-srv01", "ZZZQA-SN-1")];
        var smb1 = Smb1Of(DocumentBuilder.SuggestFindings(outputs, new FindingThresholds()), "zzzqa-srv01");
        Assert.Equal(DocumentBuilder.Chapters.Windows, smb1.Chapter);
        void Accept(CustomerRedaction r) => r.Findings.Add(new FindingChoice { Key = smb1.Key, Decision = FindingDecision.Accepted });

        var hidden = DocumentBuilder.Build(Customer, outputs, Date, redaction: Input(r =>
        {
            Accept(r);
            r.Chapters.Add(new ChapterRedaction { Id = DocumentBuilder.Chapters.Windows, Hidden = true });
        }));
        Assert.DoesNotContain(hidden.Sections, s => s.Id == DocumentBuilder.Chapters.Findings);
        Assert.DoesNotContain(smb1.Text, Html(hidden), StringComparison.Ordinal);
        // Gegenprobe: mit sichtbarem Kapitel steht der Befund drin.
        var shown = DocumentBuilder.Build(Customer, outputs, Date, redaction: Input(Accept));
        Assert.Contains(smb1.Text, Html(shown), StringComparison.Ordinal);
    }

    [Fact]
    public void Multiline_entries_become_one_line_in_the_table()
    {
        var doc = DocumentBuilder.Build(Customer, [Win("192.0.2.10", "zzzqa-srv01", "ZZZQA-SN-1")], Date, redaction: Input(r =>
            r.ManualFindings.Add(new ManualFinding { Subject = "ZZZ QA\nBereich", Text = "ZZZ QA erste\r\nzweite Zeile", Recommendation = "ZZZ QA\n Rat" })));
        var html = Html(doc);
        Assert.Contains("ZZZ QA Bereich: ZZZ QA erste zweite Zeile", html, StringComparison.Ordinal);
        Assert.Contains("ZZZ QA Rat", html, StringComparison.Ordinal);
    }

    [Fact]
    public void Unknown_values_and_duplicate_keys_in_the_file_are_cleaned_when_read()
    {
        var dir = RunStore.CustomerDirectory(_root, Customer);
        Directory.CreateDirectory(dir);
        File.WriteAllText(CustomerRedactions.PathIn(dir), $$"""
            { "Version": 1, "Customer": "{{Customer}}",
              "Findings": [
                { "Key": "smb1|a|server", "Decision": "Rejected" },
                { "Key": "SMB1|A|SERVER", "Decision": "Accepted" },
                { "Key": "smb1|b|server", "Decision": 7 },
                { "Key": "smb1|c|server", "Decision": "Accepted", "Priority": 9 } ],
              "ManualFindings": [ { "Text": "ZZZ QA", "Priority": 9 } ] }
            """);
        var r = CustomerRedactions.Load(_root, Customer)!;
        Assert.Equal(["smb1|a|server", "smb1|c|server"], r.Findings.Select(f => f.Key));
        Assert.Equal(FindingDecision.Rejected, r.Finding("smb1|a|server")!.Decision); // der erste zählt
        Assert.Null(r.Finding("smb1|c|server")!.Priority); // unbekannt: die der Regel
        Assert.Equal(FindingPriority.Medium, Assert.Single(r.ManualFindings).Priority);
    }
}
