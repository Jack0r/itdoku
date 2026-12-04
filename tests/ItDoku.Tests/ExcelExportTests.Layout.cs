using System.Xml;
using ItDoku.Report;

namespace ItDoku.Tests;

/// <summary>Excel-Layout: Zusammenführen, Spalte „Abschnitt“, Eigenschaften breit, Blattnamen, Zellgrenzen.</summary>
public sealed partial class ExcelExportTests
{
    private static readonly string[] CertHeader = ["Name", "Ablauf"];

    private static DocumentModel Doc(params Section[] chapters)
    {
        var doc = new DocumentModel { Title = "ZZZ QA Dokumentation", Customer = "ZZZ QA Kunde", Date = new DateTimeOffset(2026, 3, 15, 10, 0, 0, TimeSpan.FromHours(1)) };
        doc.Sections.AddRange(chapters);
        return doc;
    }

    private static Section Chapter(string title, string id)
    {
        var s = new Section(title) { Id = id };
        s.Paragraph("ZZZ QA Absatz, fehlt in Excel");
        return s;
    }

    /// <summary>Gerät mit Unterabschnitt „Zertifikate“ (Ort = Gerät, Thema = Zertifikate).</summary>
    private static void Certificates(Section chapter, string device, params string[] names) =>
        chapter.Sub(device).Sub("Zertifikate").Table(CertHeader, names.Select(n => (IReadOnlyList<string>)[n, "15.03.2027"]));

    private static ExcelSheet SheetWith(ExcelWorkbook book, string value) =>
        Assert.Single(book.Sheets, s => s.Rows.Any(r => r.Contains(value)));

    [Fact]
    public void Same_topic_tables_of_several_devices_are_merged_with_a_section_column()
    {
        var windows = Chapter("Windows", "windows");
        Certificates(windows, "zzzqa-srv01", "ZZZ QA Zert A", "ZZZ QA Zert B");
        Certificates(windows, "zzzqa-srv02", "ZZZ QA Zert C");
        var book = ExcelLayout.Build(Doc(windows));

        var sheet = Assert.Single(book.Sheets);
        Assert.Equal("Zertifikate", sheet.Name);
        Assert.Equal("Windows", sheet.Chapter);
        Assert.Equal([ExcelLayout.SectionColumn, "Name", "Ablauf"], sheet.Header);
        Assert.Equal(["zzzqa-srv01", "zzzqa-srv01", "zzzqa-srv02"], sheet.Rows.Select(r => r[0]));
        Assert.Equal(["ZZZ QA Zert A", "ZZZ QA Zert B", "ZZZ QA Zert C"], sheet.Rows.Select(r => r[1]));
        // Die Spalte „Abschnitt“ ist Text, das Ablaufdatum ein Datum.
        Assert.Equal([ExcelColumnKind.Text, ExcelColumnKind.Text, ExcelColumnKind.Date], sheet.Kinds);
        Assert.Equal(0, sheet.Truncated);
    }

    [Fact]
    public void Same_header_in_another_chapter_or_with_another_caption_gets_its_own_sheet()
    {
        var windows = Chapter("Windows", "windows");
        Certificates(windows, "zzzqa-srv01", "ZZZ QA Zert Win");
        var linux = Chapter("Linux", "linux");
        Certificates(linux, "zzzqa-lx01", "ZZZ QA Zert Linux");
        // Gleiche Kopfzeile, gleiches Kapitel, aber andere Beschriftung: eigenes Blatt.
        windows.Sub("zzzqa-srv01").Sub("Zertifikate").Table(CertHeader, [["ZZZ QA Zert Caption", "15.03.2027"]], "Abgelaufen");
        var book = ExcelLayout.Build(Doc(windows, linux));

        var win = SheetWith(book, "ZZZ QA Zert Win");
        var lin = SheetWith(book, "ZZZ QA Zert Linux");
        var cap = SheetWith(book, "ZZZ QA Zert Caption");
        Assert.Equal(3, new[] { win, lin, cap }.Distinct().Count());
        Assert.Equal("Windows", win.Chapter);
        Assert.Equal("Linux", lin.Chapter);
        // Gleicher Wunschname: der zweite bekommt einen Zähler.
        Assert.Equal("Zertifikate", win.Name);
        Assert.Equal("Abgelaufen", cap.Name);
        Assert.Equal("Zertifikate (2)", lin.Name);
        Assert.Equal(3, book.Sheets.Select(s => s.Name).Distinct(StringComparer.OrdinalIgnoreCase).Count());
    }

    [Fact]
    public void A_single_place_has_no_section_column()
    {
        var windows = Chapter("Windows", "windows");
        Certificates(windows, "zzzqa-srv01", "ZZZ QA Zert A", "ZZZ QA Zert B");
        var sheet = Assert.Single(ExcelLayout.Build(Doc(windows)).Sheets);
        Assert.Equal(CertHeader, sheet.Header);
        Assert.DoesNotContain(ExcelLayout.SectionColumn, sheet.Header);
        Assert.All(sheet.Rows, r => Assert.Equal(2, r.Count));
        // Der Ort steht dann im Titel (für das Inhaltsblatt).
        Assert.Equal("zzzqa-srv01 › Zertifikate", sheet.Title);
    }

    [Fact]
    public void Key_value_tables_become_one_wide_row_per_place_with_the_union_of_keys()
    {
        var windows = Chapter("Windows", "windows");
        windows.Sub("zzzqa-srv01").KeyValues(("Betriebssystem", "ZZZ QA OS 1"), ("Modell", "ZZZ QA Modell 1"));
        windows.Sub("zzzqa-srv02").KeyValues(("Betriebssystem", "ZZZ QA OS 2"), ("Arbeitsspeicher", "16 GB"));
        var sheet = Assert.Single(ExcelLayout.Build(Doc(windows)).Sheets);

        // Spalten in Reihenfolge des ersten Auftretens; fehlende Werte leer.
        Assert.Equal([ExcelLayout.SectionColumn, "Betriebssystem", "Modell", "Arbeitsspeicher"], sheet.Header);
        Assert.Equal(2, sheet.Rows.Count);
        Assert.Equal(["zzzqa-srv01", "ZZZ QA OS 1", "ZZZ QA Modell 1", ""], sheet.Rows[0]);
        Assert.Equal(["zzzqa-srv02", "ZZZ QA OS 2", "", "16 GB"], sheet.Rows[1]);
        // Eigenschaften je Gerät ohne Thema: eigener Zusatz, sonst hieße das Blatt wie das Kapitel.
        Assert.Equal("Windows – Details", sheet.Name);
        Assert.Equal("Windows – Details je Abschnitt", sheet.Title);
    }

    [Fact]
    public void A_second_key_value_table_of_a_place_extends_its_row_unless_a_key_repeats()
    {
        var windows = Chapter("Windows", "windows");
        var srv01 = windows.Sub("zzzqa-srv01");
        srv01.KeyValues(("Betriebssystem", "ZZZ QA OS 1"));
        srv01.KeyValues(("Prozessoren", "8"));
        windows.Sub("zzzqa-srv02").KeyValues(("Betriebssystem", "ZZZ QA OS 2"));
        var merged = Assert.Single(ExcelLayout.Build(Doc(windows)).Sheets);
        Assert.Equal(2, merged.Rows.Count);
        Assert.Equal(["zzzqa-srv01", "ZZZ QA OS 1", "8"], merged.Rows[0]);

        // Gegenprobe: wiederholt die zweite Tabelle einen Schlüssel, beginnt eine neue Zeile desselben Orts.
        var again = Chapter("Windows", "windows");
        var a1 = again.Sub("zzzqa-srv01");
        a1.KeyValues(("Betriebssystem", "ZZZ QA OS 1"));
        a1.KeyValues(("Betriebssystem", "ZZZ QA OS 1b"), ("Prozessoren", "8"));
        again.Sub("zzzqa-srv02").KeyValues(("Betriebssystem", "ZZZ QA OS 2"));
        var split = Assert.Single(ExcelLayout.Build(Doc(again)).Sheets);
        Assert.Equal(3, split.Rows.Count);
        Assert.Equal(["zzzqa-srv01", "ZZZ QA OS 1", ""], split.Rows[0]);
        Assert.Equal(["zzzqa-srv01", "ZZZ QA OS 1b", "8"], split.Rows[1]);
        Assert.Equal(["zzzqa-srv02", "ZZZ QA OS 2", ""], split.Rows[2]);
    }

    [Fact]
    public void Key_values_of_a_single_place_are_named_after_the_place()
    {
        var ad = Chapter("Active Directory", "active-directory");
        ad.Sub("Domäne").KeyValues(("Name", "zzzqa.example.test"), ("Funktionsebene", "2016"));
        var sheet = Assert.Single(ExcelLayout.Build(Doc(ad)).Sheets);
        Assert.Equal("Domäne", sheet.Name);
        Assert.Equal(["Name", "Funktionsebene"], sheet.Header);
        Assert.Equal(["zzzqa.example.test", "2016"], Assert.Single(sheet.Rows));
    }

    [Fact]
    public void Sheet_names_prefer_a_short_caption_then_topic_then_place_then_chapter()
    {
        var chapter = Chapter("ZZZ QA Kapitel", "zzzqa");
        var shortCaption = new string('K', 40);
        var longCaption = new string('L', 41);
        chapter.Sub("zzzqa-srv01").Sub("ZZZ QA Thema").Table(["A"], [["kurz"]], shortCaption);
        chapter.Sub("zzzqa-srv01").Sub("ZZZ QA Thema 2").Table(["A"], [["lang"]], longCaption);
        chapter.Sub("ZZZ QA Ort").Table(["B"], [["ort"]]);
        chapter.Table(["C"], [["kapitel"]]);
        var book = ExcelLayout.Build(Doc(chapter));

        Assert.Equal(shortCaption[..ExcelLayout.MaxSheetName], SheetWith(book, "kurz").Name);
        // Längere Beschriftungen sind Sätze: dann das Thema; der volle Text bleibt im Titel.
        Assert.Equal("ZZZ QA Thema 2", SheetWith(book, "lang").Name);
        Assert.EndsWith(longCaption, SheetWith(book, "lang").Title, StringComparison.Ordinal);
        Assert.Equal("ZZZ QA Ort", SheetWith(book, "ort").Name);
        Assert.Equal("ZZZ QA Kapitel", SheetWith(book, "kapitel").Name);
    }

    [Fact]
    public void Reserved_sheet_names_are_never_used_for_tables()
    {
        var inhalt = Chapter("Inhalt", "zzzqa-inhalt");
        inhalt.Table(["A"], [["eins"]]);
        var history = Chapter("history", "zzzqa-history");
        history.Table(["A"], [["zwei"]]);
        var book = ExcelLayout.Build(Doc(inhalt, history));
        Assert.Equal("Inhalt (2)", SheetWith(book, "eins").Name);
        Assert.Equal("history (2)", SheetWith(book, "zwei").Name);

        // Gegenprobe: ein anderer Name bleibt unverändert.
        var other = Chapter("ZZZ QA Inhalte", "zzzqa");
        other.Table(["A"], [["drei"]]);
        Assert.Equal("ZZZ QA Inhalte", Assert.Single(ExcelLayout.Build(Doc(other)).Sheets).Name);
    }

    [Fact]
    public void Tables_without_rows_produce_no_sheet()
    {
        var chapter = Chapter("ZZZ QA Kapitel", "zzzqa");
        chapter.Blocks.Add(new TableBlock(["A"], []));
        chapter.Blocks.Add(new TableBlock(null, [], IsKeyValue: true));
        Assert.Empty(ExcelLayout.Build(Doc(chapter)).Sheets);
        // Gegenprobe: mit einer Zeile ein Blatt.
        chapter.Table(["A"], [["x"]]);
        Assert.Single(ExcelLayout.Build(Doc(chapter)).Sheets);
    }

    // ---------- Blattnamen ----------

    private static bool ValidSheetName(string name)
    {
        try
        {
            XmlConvert.VerifyXmlChars(name);
        }
        catch (XmlException)
        {
            return false;
        }
        return name.Length is > 0 and <= ExcelLayout.MaxSheetName
               && name.IndexOfAny(['[', ']', ':', '*', '?', '/', '\\']) < 0
               && !name.Any(char.IsControl)
               && name[0] != '\'' && name[^1] != '\'';
    }

    [Fact]
    public void Sheet_name_check_rejects_what_excel_rejects()
    {
        // Gegenprobe des Prüfers selbst: sonst bewiese ein grüner Namenstest nichts.
        Assert.True(ValidSheetName("ZZZ QA Zertifikate"));
        Assert.False(ValidSheetName(new string('A', 32)));
        Assert.False(ValidSheetName("a/b"));
        Assert.False(ValidSheetName("'a"));
        Assert.False(ValidSheetName("a'"));
        Assert.False(ValidSheetName("a\uD800"));
        Assert.False(ValidSheetName("a￾"));
        Assert.False(ValidSheetName(""));
    }

    [Theory]
    [InlineData("a[b]c:d*e?f/g\\h", "a-b-c-d-e-f-g-h")]
    [InlineData("a\tb\u0001c", "a-b-c")]
    [InlineData("'ZZZ QA'", "ZZZ QA")]
    [InlineData("  ZZZ QA  ", "ZZZ QA")]
    [InlineData("", "Tabelle")]
    [InlineData("'''", "Tabelle")]
    [InlineData("O'Neil", "O'Neil")]
    [InlineData("a_x0041_x003A_b", "a-x0041-x003A_b")] // überlappende Codes: jeder neutralisiert (sonst läse Excel „:“)
    [InlineData("_x0027_ZZZ", "-x0027_ZZZ")]
    public void UniqueName_cleans_forbidden_characters_and_edges(string wanted, string expected)
    {
        var name = ExcelLayout.UniqueName(wanted, []);
        Assert.Equal(expected, name);
        Assert.True(ValidSheetName(name), name);
    }

    [Fact]
    public void UniqueName_cuts_to_31_characters_and_keeps_the_suffix()
    {
        var wanted = "ZZZ QA " + new string('x', 40);
        var name = ExcelLayout.UniqueName(wanted, []);
        Assert.Equal(ExcelLayout.MaxSheetName, name.Length);
        Assert.Equal(wanted[..ExcelLayout.MaxSheetName], name);

        var details = ExcelLayout.UniqueName(wanted, [], " – Details");
        Assert.True(details.Length <= ExcelLayout.MaxSheetName, details);
        Assert.EndsWith(" – Details", details, StringComparison.Ordinal);

        // Gegenprobe: genau 31 Zeichen bleiben ganz.
        var exact = new string('y', ExcelLayout.MaxSheetName);
        Assert.Equal(exact, ExcelLayout.UniqueName(exact, []));
    }

    [Fact]
    public void UniqueName_counts_duplicates_case_insensitively_within_the_length_limit()
    {
        var used = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        Assert.Equal("Zertifikate", ExcelLayout.UniqueName("Zertifikate", used));
        Assert.Equal("ZERTIFIKATE (2)", ExcelLayout.UniqueName("ZERTIFIKATE", used));
        Assert.Equal("zertifikate (3)", ExcelLayout.UniqueName("zertifikate", used));

        var longName = new string('z', 40);
        var first = ExcelLayout.UniqueName(longName, used);
        var second = ExcelLayout.UniqueName(longName.ToUpperInvariant(), used);
        Assert.Equal(ExcelLayout.MaxSheetName, first.Length);
        Assert.Equal(ExcelLayout.MaxSheetName, second.Length);
        Assert.EndsWith(" (2)", second, StringComparison.Ordinal);
        Assert.NotEqual(first, second, StringComparer.OrdinalIgnoreCase);
    }

    [Fact]
    public void UniqueName_drops_an_apostrophe_left_at_the_end_by_cutting()
    {
        // Nach dem Kürzen auf 31 Zeichen stünde der Apostroph am Ende.
        var wanted = new string('A', 30) + "'B und mehr";
        var name = ExcelLayout.UniqueName(wanted, []);
        Assert.Equal(new string('A', 30), name);
        Assert.True(ValidSheetName(name), name);
        // Gegenprobe: im Innern bleibt er.
        Assert.Equal("A'B", ExcelLayout.UniqueName("A'B", []));
    }

    [Theory]
    [InlineData("' 'ZZZ QA")]
    [InlineData("ZZZ QA' '")]
    [InlineData("' ' 'ZZZ QA' ' '")]
    public void UniqueName_never_leaves_an_apostrophe_at_the_edge_behind_spaces(string wanted)
    {
        var name = ExcelLayout.UniqueName(wanted, []);
        Assert.True(ValidSheetName(name), $"„{name}“");
    }

    [Fact]
    public void UniqueName_does_not_split_a_surrogate_pair_when_cutting()
    {
        // Emoji auf Stelle 31/32: der Schnitt bei 31 läge mitten im Zeichenpaar.
        var wanted = OddTitle("emoji-cut");
        var name = ExcelLayout.UniqueName(wanted, []);
        Assert.True(ValidSheetName(name), string.Join(" ", name.Select(c => ((int)c).ToString("X4"))));
        // Gegenprobe: ein ganz passendes Emoji bleibt erhalten.
        Assert.Equal("ZZZ QA \U0001F600", ExcelLayout.UniqueName("ZZZ QA \U0001F600", []));
    }

    /// <summary>
    /// Titel mit Zeichen, die XML nicht erlaubt. Über einen Schlüssel statt als Theorie-Wert: xUnit überträgt einzelne
    /// Surrogate in Theorie-Daten nicht unverändert (sie kämen als U+FFFD an, und der Test prüfte nichts).
    /// </summary>
    private static string OddTitle(string key) => key switch
    {
        "high" => "ZZZ QA " + (char)0xD800 + " Gerät",
        "low" => "ZZZ QA " + (char)0xDC00 + " Gerät",
        "fffe" => "ZZZ QA " + (char)0xFFFE + " Gerät",
        "ffff" => "ZZZ QA " + (char)0xFFFF + " Gerät",
        "emoji-cut" => new string('A', 30) + char.ConvertFromUtf32(0x1F600),
        _ => throw new ArgumentOutOfRangeException(nameof(key)),
    };

    [Theory]
    [InlineData("high")]
    [InlineData("low")]
    [InlineData("fffe")]
    [InlineData("ffff")]
    public void UniqueName_removes_characters_xml_cannot_hold(string key)
    {
        var wanted = OddTitle(key);
        Assert.False(ValidSheetName(wanted)); // Gegenprobe: der Wunschname selbst ist ungültig
        var name = ExcelLayout.UniqueName(wanted, []);
        Assert.True(ValidSheetName(name), string.Join(" ", name.Select(c => ((int)c).ToString("X4"))));
    }

    // ---------- Zellgrenzen ----------

    [Fact]
    public void Cells_are_cut_only_above_the_excel_limit_and_marked()
    {
        var exact = new string('x', ExcelLayout.MaxCellLength);
        Assert.Same(exact, ExcelLayout.Cell(exact));
        var over = new string('x', ExcelLayout.MaxCellLength + 1);
        var cut = ExcelLayout.Cell(over);
        Assert.Equal(ExcelLayout.MaxCellLength, cut.Length);
        Assert.EndsWith(ExcelLayout.TruncatedMark, cut, StringComparison.Ordinal);
        Assert.Equal("", ExcelLayout.Cell(null));

        // Über Build: Kopf und Zellen gekürzt.
        var chapter = Chapter("ZZZ QA Kapitel", "zzzqa");
        chapter.Table(["A"], [[over]]);
        var sheet = Assert.Single(ExcelLayout.Build(Doc(chapter)).Sheets);
        Assert.Equal(cut, sheet.Rows[0][0]);
    }

    [Fact]
    public void Rows_above_the_sheet_limit_are_counted_as_truncated()
    {
        IReadOnlyList<string> row = ["x"];
        var chapter = Chapter("ZZZ QA Kapitel", "zzzqa");
        // Eine Zeileninstanz für alle Zeilen: sonst bräuchte der Test Gigabytes.
        chapter.Blocks.Add(new TableBlock(["A"], Enumerable.Repeat(row, ExcelLayout.MaxRows + 2).ToList()));
        var sheet = Assert.Single(ExcelLayout.Build(Doc(chapter)).Sheets);
        Assert.Equal(ExcelLayout.MaxRows, sheet.Rows.Count);
        Assert.Equal(2, sheet.Truncated);

        // Gegenprobe: genau an der Grenze fehlt nichts.
        var fits = Chapter("ZZZ QA Kapitel", "zzzqa");
        fits.Blocks.Add(new TableBlock(["A"], Enumerable.Repeat(row, ExcelLayout.MaxRows).ToList()));
        var full = Assert.Single(ExcelLayout.Build(Doc(fits)).Sheets);
        Assert.Equal(ExcelLayout.MaxRows, full.Rows.Count);
        Assert.Equal(0, full.Truncated);
    }
}
