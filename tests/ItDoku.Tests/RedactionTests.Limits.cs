using System.Text;
using ItDoku.Core.Model;

namespace ItDoku.Tests;

/// <summary>Grenzen der Redaktion: Prüfung je Feld, Speichern ohne Schreiben bei Überschreitung, Lesen übergroßer Dateien.</summary>
public sealed partial class RedactionTests
{
    public static TheoryData<string> Limits => new()
    {
        "einleitung", "kapitel-anzahl", "kapitel-id", "kapitel-einleitung", "kapitel-bewertung",
        "geraete-anzahl", "geraet-serien", "geraet-macs", "geraet-namen", "geraet-adressen",
        "kontakte-anzahl", "kontakt-name", "kontakt-rolle", "kontakt-telefon", "kontakt-mail", "logo",
        "entscheidungen-anzahl", "entscheidung-empfehlung",
        "eigene-anzahl", "eigener-text", "eigener-betreff", "eigene-empfehlung",
    };

    private static string Chars(int n) => new('z', n);

    private static List<string> Facts(int n) => Enumerable.Range(0, n).Select(i => "ZZZQA-" + i).ToList();

    /// <summary>Redaktion mit genau einer Grenze auf <paramref name="limit"/> + <paramref name="over"/>; alles andere klein.</summary>
    private static (CustomerRedaction Redaction, string Label) AtLimit(string which, int over)
    {
        var r = new CustomerRedaction { Customer = Customer };
        HiddenDevice Device() => r.HiddenDevices.Count > 0 ? r.HiddenDevices[0] : AddDevice();
        HiddenDevice AddDevice()
        {
            var d = new HiddenDevice { Label = "ZZZ QA Gerät" };
            r.HiddenDevices.Add(d);
            return d;
        }
        RedactionContact Contact()
        {
            var c = new RedactionContact { Side = ContactSide.Customer, Name = "ZZZ QA" };
            r.Contacts.Add(c);
            return c;
        }
        ManualFinding Manual()
        {
            var m = new ManualFinding { Text = "ZZZ QA Befund" };
            r.ManualFindings.Add(m);
            return m;
        }
        const int L = RedactionLimits.MaxLongText, S = RedactionLimits.MaxShortText, F = RedactionLimits.MaxFindingText;
        switch (which)
        {
            case "einleitung": r.Introduction = Chars(L + over); return (r, "Einleitung:");
            case "kapitel-anzahl":
                r.Chapters = Enumerable.Range(0, RedactionLimits.MaxChapters + over).Select(i => new ChapterRedaction { Id = "k" + i, Hidden = true }).ToList();
                return (r, "Kapitel:");
            case "kapitel-id": r.Chapters.Add(new ChapterRedaction { Id = Chars(S + over), Hidden = true }); return (r, "Kennung eines Kapitels:");
            case "kapitel-einleitung": r.Chapters.Add(new ChapterRedaction { Id = "windows", Introduction = Chars(L + over) }); return (r, "Einleitung eines Kapitels:");
            case "kapitel-bewertung": r.Chapters.Add(new ChapterRedaction { Id = "windows", Assessment = Chars(L + over) }); return (r, "Bewertung eines Kapitels:");
            case "geraete-anzahl":
                r.HiddenDevices = Enumerable.Range(0, RedactionLimits.MaxHiddenDevices + over).Select(i => new HiddenDevice { Label = "g" + i }).ToList();
                return (r, "Ausgeblendete Geräte:");
            case "geraet-bezeichnung": AddDevice().Label = Chars(S + over); return (r, "");
            case "geraet-serien": Device().Serials = Facts(RedactionLimits.MaxDeviceFacts + over); return (r, "Ein ausgeblendetes Gerät hat mehr als 100 Merkmale");
            case "geraet-macs": Device().Macs = Facts(RedactionLimits.MaxDeviceFacts + over); return (r, "Ein ausgeblendetes Gerät hat mehr als 100 Merkmale");
            case "geraet-namen": Device().Names = Facts(RedactionLimits.MaxDeviceFacts + over); return (r, "Ein ausgeblendetes Gerät hat mehr als 100 Merkmale");
            case "geraet-adressen": Device().Addresses = Facts(RedactionLimits.MaxDeviceFacts + over); return (r, "Ein ausgeblendetes Gerät hat mehr als 100 Merkmale");
            case "geraet-merkmal": Device().Serials = [Chars(S + over)]; return (r, "");
            case "kontakte-anzahl":
                r.Contacts = Enumerable.Range(0, RedactionLimits.MaxContacts + over).Select(i => new RedactionContact { Name = "k" + i }).ToList();
                return (r, "Ansprechpartner:");
            case "kontakt-name": Contact().Name = Chars(S + over); return (r, "Angabe eines Ansprechpartners:");
            case "kontakt-rolle": Contact().Role = Chars(S + over); return (r, "Angabe eines Ansprechpartners:");
            case "kontakt-telefon": Contact().Phone = Chars(S + over); return (r, "Angabe eines Ansprechpartners:");
            case "kontakt-mail": Contact().Email = Chars(S + over); return (r, "Angabe eines Ansprechpartners:");
            case "logo": r.Logo = Chars(S + over); return (r, "Logo:");
            case "entscheidungen-anzahl":
                r.Findings = Enumerable.Range(0, RedactionLimits.MaxFindingChoices + over).Select(i => new FindingChoice { Key = "f" + i }).ToList();
                return (r, "Entscheidungen zu Befundvorschlägen:");
            case "entscheidung-schluessel": r.Findings.Add(new FindingChoice { Key = Chars(F + over) }); return (r, "");
            case "entscheidung-empfehlung": r.Findings.Add(new FindingChoice { Key = "frei|x|c:", Recommendation = Chars(F + over) }); return (r, "Empfehlung zu einem Befundvorschlag:");
            case "eigene-anzahl":
                r.ManualFindings = Enumerable.Range(0, RedactionLimits.MaxManualFindings + over).Select(i => new ManualFinding { Text = "m" + i }).ToList();
                return (r, "Eigene Befunde:");
            case "eigener-text": Manual().Text = Chars(F + over); return (r, "Text eines eigenen Befunds:");
            case "eigener-betreff": Manual().Subject = Chars(S + over); return (r, "Betreff eines eigenen Befunds:");
            case "eigene-empfehlung": Manual().Recommendation = Chars(F + over); return (r, "Empfehlung eines eigenen Befunds:");
            default: throw new ArgumentOutOfRangeException(nameof(which));
        }
    }

    [Theory]
    [MemberData(nameof(Limits))]
    public void Each_limit_is_ok_at_the_limit_and_reported_one_above(string which)
    {
        var (atLimit, _) = AtLimit(which, 0);
        Assert.Empty(atLimit.LimitProblems());

        var (over, label) = AtLimit(which, 1);
        var problem = Assert.Single(over.LimitProblems());
        Assert.StartsWith(label, problem, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("geraet-bezeichnung")]
    [InlineData("geraet-merkmal")]
    [InlineData("entscheidung-schluessel")]
    public void Lengths_that_come_from_devices_are_not_limited(string which)
    {
        // Bezeichnung und Merkmale ausgeblendeter Geräte sowie Schlüssel von Vorschlägen stammen vom Gerät: Ein überlanger Wert
        // darf das Speichern nicht verhindern (für sie gilt nur die Größe der Datei).
        var (r, _) = AtLimit(which, 1000);
        Assert.Empty(r.LimitProblems());
    }

    [Fact]
    public void Too_long_texts_of_one_kind_are_reported_once_with_their_count()
    {
        var r = new CustomerRedaction
        {
            Contacts = Enumerable.Range(0, 5).Select(_ => new RedactionContact { Name = Chars(RedactionLimits.MaxShortText + 1) }).ToList(),
        };
        var problem = Assert.Single(r.LimitProblems());
        Assert.Contains("5-mal", problem, StringComparison.Ordinal);
        Assert.Contains(RedactionLimits.MaxShortText.ToString(System.Globalization.CultureInfo.InvariantCulture), problem, StringComparison.Ordinal);
        // Gegenprobe: eine andere Feldart ist eine eigene Meldung.
        r.Logo = Chars(RedactionLimits.MaxShortText + 1);
        Assert.Equal(2, r.LimitProblems().Count);
    }

    private string RedactionFile => CustomerRedactions.PathIn(RunStore.CustomerDirectory(_root, Customer));

    private string[] TempsIn(string dir) => Directory.Exists(dir) ? Directory.GetFiles(dir, "*.tmp") : [];

    [Fact]
    public void Update_over_a_limit_throws_and_writes_nothing()
    {
        // Ohne vorhandene Datei: keine angelegt.
        var ex = Assert.Throws<InvalidDataException>(() =>
            CustomerRedactions.Update(_root, Customer, r => r.Introduction = Chars(RedactionLimits.MaxLongText + 1)));
        Assert.Contains("Einleitung", ex.Message, StringComparison.Ordinal);
        Assert.False(File.Exists(RedactionFile));

        // Mit vorhandener Datei: bleibt Byte für Byte, keine Zwischendatei.
        CustomerRedactions.Update(_root, Customer, r => r.Introduction = "ZZZ QA vorher");
        var before = File.ReadAllBytes(RedactionFile);
        Assert.Throws<InvalidDataException>(() =>
            CustomerRedactions.Update(_root, Customer, r => r.ManualFindings.Add(new ManualFinding { Text = Chars(RedactionLimits.MaxFindingText + 1) })));
        Assert.Equal(before, File.ReadAllBytes(RedactionFile));
        Assert.Empty(TempsIn(Path.GetDirectoryName(RedactionFile)!));
        Assert.Equal("ZZZ QA vorher", CustomerRedactions.Load(_root, Customer)!.Introduction);
    }

    [Fact]
    public void Update_at_the_limit_saves()
    {
        CustomerRedactions.Update(_root, Customer, r =>
        {
            r.Introduction = Chars(RedactionLimits.MaxLongText);
            r.ManualFindings.Add(new ManualFinding { Text = Chars(RedactionLimits.MaxFindingText) });
        });
        var loaded = CustomerRedactions.Load(_root, Customer)!;
        Assert.Equal(RedactionLimits.MaxLongText, loaded.Introduction!.Length);
        Assert.Equal(RedactionLimits.MaxFindingText, loaded.ManualFindings.Single().Text.Length);
    }

    /// <summary>Gültige Redaktion, mit Leerraum genau auf <paramref name="size"/> Bytes aufgefüllt.</summary>
    private void WriteRedactionOfSize(int size)
    {
        var json = Encoding.UTF8.GetBytes(new CustomerRedaction { Customer = Customer, Introduction = "ZZZ QA groß" }.ToJson());
        var bytes = new byte[size];
        json.CopyTo(bytes, 0);
        bytes.AsSpan(json.Length).Fill((byte)' ');
        Directory.CreateDirectory(Path.GetDirectoryName(RedactionFile)!);
        File.WriteAllBytes(RedactionFile, bytes);
    }

    [Fact]
    public void A_file_of_exactly_the_maximum_size_is_read()
    {
        WriteRedactionOfSize(RedactionLimits.MaxFileBytes);
        Assert.Equal("ZZZ QA groß", CustomerRedactions.Load(_root, Customer)!.Introduction);
    }

    [Fact]
    public void A_file_above_the_maximum_size_is_not_read_and_not_overwritten()
    {
        WriteRedactionOfSize(RedactionLimits.MaxFileBytes + 1);
        var before = File.ReadAllBytes(RedactionFile);
        var ex = Assert.Throws<IOException>(() => CustomerRedactions.Load(_root, Customer));
        Assert.Contains("größer als 8 MB", ex.Message, StringComparison.Ordinal);
        Assert.Throws<IOException>(() => CustomerRedactions.Update(_root, Customer, r => r.Introduction = "ZZZ QA neu"));
        Assert.Equal(before, File.ReadAllBytes(RedactionFile));
        Assert.Empty(TempsIn(Path.GetDirectoryName(RedactionFile)!));
    }

    [Fact]
    public void A_file_with_too_long_text_is_not_read_and_not_overwritten()
    {
        // Von Hand verlängert: Die Datei bleibt, statt beim nächsten Speichern still gekürzt zu werden.
        Directory.CreateDirectory(Path.GetDirectoryName(RedactionFile)!);
        File.WriteAllText(RedactionFile, new CustomerRedaction { Customer = Customer, Introduction = Chars(RedactionLimits.MaxLongText + 1) }.ToJson());
        var before = File.ReadAllBytes(RedactionFile);
        var ex = Assert.Throws<IOException>(() => CustomerRedactions.Load(_root, Customer));
        Assert.Contains("überschreitet Grenzen", ex.Message, StringComparison.Ordinal);
        Assert.Contains("Einleitung", ex.Message, StringComparison.Ordinal);
        Assert.Throws<IOException>(() => CustomerRedactions.Update(_root, Customer, r => r.Introduction = "ZZZ QA neu"));
        Assert.Equal(before, File.ReadAllBytes(RedactionFile));

        // Gegenprobe: genau an der Grenze wird gelesen.
        File.WriteAllText(RedactionFile, new CustomerRedaction { Customer = Customer, Introduction = Chars(RedactionLimits.MaxLongText) }.ToJson());
        Assert.Equal(RedactionLimits.MaxLongText, CustomerRedactions.Load(_root, Customer)!.Introduction!.Length);
    }

    [Fact]
    public void A_file_with_utf8_bom_is_read()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(RedactionFile)!);
        var json = new CustomerRedaction { Customer = Customer, Introduction = "ZZZ QA Prüfung äöü ß" }.ToJson();
        File.WriteAllBytes(RedactionFile, [.. Encoding.UTF8.GetPreamble(), .. Encoding.UTF8.GetBytes(json)]);
        Assert.Equal(0xEF, File.ReadAllBytes(RedactionFile)[0]);
        Assert.Equal("ZZZ QA Prüfung äöü ß", CustomerRedactions.Load(_root, Customer)!.Introduction);
        // Gegenprobe ohne BOM: gleiches Ergebnis.
        File.WriteAllBytes(RedactionFile, Encoding.UTF8.GetBytes(json));
        Assert.Equal("ZZZ QA Prüfung äöü ß", CustomerRedactions.Load(_root, Customer)!.Introduction);
    }

    [Fact]
    public void Update_that_would_exceed_the_file_size_throws_and_keeps_the_file()
    {
        CustomerRedactions.Update(_root, Customer, r => r.Introduction = "ZZZ QA vorher");
        var before = File.ReadAllBytes(RedactionFile);
        // Jede Angabe für sich in den Grenzen, zusammen aber weit über 8 MB.
        var ex = Assert.Throws<InvalidDataException>(() => CustomerRedactions.Update(_root, Customer, r =>
            r.Findings = Enumerable.Range(0, RedactionLimits.MaxFindingChoices)
                .Select(i => new FindingChoice { Key = "frei|zzzqa-" + i + "|c:", Recommendation = Chars(RedactionLimits.MaxFindingText) }).ToList()));
        Assert.Contains("8 MB", ex.Message, StringComparison.Ordinal);
        Assert.Equal(before, File.ReadAllBytes(RedactionFile));
        Assert.Empty(TempsIn(Path.GetDirectoryName(RedactionFile)!));

        // Gegenprobe: dieselbe Zahl Entscheidungen mit kurzer Empfehlung passt.
        CustomerRedactions.Update(_root, Customer, r =>
            r.Findings = Enumerable.Range(0, RedactionLimits.MaxFindingChoices)
                .Select(i => new FindingChoice { Key = "frei|zzzqa-" + i + "|c:", Recommendation = "ZZZ QA" }).ToList());
        Assert.Equal(RedactionLimits.MaxFindingChoices, CustomerRedactions.Load(_root, Customer)!.Findings.Count);
    }

    public static TheoryData<string> Encodings => new() { "utf-16le", "utf-16be", "utf-32le" };

    [Theory]
    [MemberData(nameof(Encodings))]
    public void A_file_with_a_utf16_or_utf32_bom_is_read(string name)
    {
        var encoding = name switch
        {
            "utf-16le" => (Encoding)new UnicodeEncoding(bigEndian: false, byteOrderMark: true),
            "utf-16be" => new UnicodeEncoding(bigEndian: true, byteOrderMark: true),
            _ => new UTF32Encoding(bigEndian: false, byteOrderMark: true),
        };
        Directory.CreateDirectory(Path.GetDirectoryName(RedactionFile)!);
        var json = new CustomerRedaction { Customer = Customer, Introduction = "ZZZ QA Prüfung äöü ß" }.ToJson();
        File.WriteAllBytes(RedactionFile, [.. encoding.GetPreamble(), .. encoding.GetBytes(json)]);
        Assert.Equal("ZZZ QA Prüfung äöü ß", CustomerRedactions.Load(_root, Customer)!.Introduction);
    }
}
