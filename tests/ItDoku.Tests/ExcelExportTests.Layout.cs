using System.Xml;
using ItDoku.Report;

namespace ItDoku.Tests;

/// <summary>Excel layout: merging, column "Section", properties in wide form, sheet names, cell limits.</summary>
public sealed partial class ExcelExportTests
{
    private static readonly string[] CertHeader = ["Name", "Expiry"];

    private static DocumentModel Doc(params Section[] chapters)
    {
        var doc = new DocumentModel { Title = "ZZZ QA Documentation", Customer = "ZZZ QA Customer", Date = new DateTimeOffset(2026, 3, 15, 10, 0, 0, TimeSpan.FromHours(1)) };
        doc.Sections.AddRange(chapters);
        return doc;
    }

    private static Section Chapter(string title, string id)
    {
        var s = new Section(title) { Id = id };
        s.Paragraph("ZZZ QA paragraph, missing in Excel");
        return s;
    }

    /// <summary>Device with subsection "Certificates" (location = device, topic = certificates).</summary>
    private static void Certificates(Section chapter, string device, params string[] names) =>
        chapter.Sub(device).Sub("Certificates").Table(CertHeader, names.Select(n => (IReadOnlyList<string>)[n, "2027-03-15"]));

    private static ExcelSheet SheetWith(ExcelWorkbook book, string value) =>
        Assert.Single(book.Sheets, s => s.Rows.Any(r => r.Contains(value)));

    [Fact]
    public void Same_topic_tables_of_several_devices_are_merged_with_a_section_column()
    {
        var windows = Chapter("Windows", "windows");
        Certificates(windows, "zzzqa-srv01", "ZZZ QA Cert A", "ZZZ QA Cert B");
        Certificates(windows, "zzzqa-srv02", "ZZZ QA Cert C");
        var book = ExcelLayout.Build(Doc(windows));

        var sheet = Assert.Single(book.Sheets);
        Assert.Equal("Certificates", sheet.Name);
        Assert.Equal("Windows", sheet.Chapter);
        Assert.Equal([ExcelLayout.SectionColumn, "Name", "Expiry"], sheet.Header);
        Assert.Equal(["zzzqa-srv01", "zzzqa-srv01", "zzzqa-srv02"], sheet.Rows.Select(r => r[0]));
        Assert.Equal(["ZZZ QA Cert A", "ZZZ QA Cert B", "ZZZ QA Cert C"], sheet.Rows.Select(r => r[1]));
        // The "Section" column is text, the expiry date a date.
        Assert.Equal([ExcelColumnKind.Text, ExcelColumnKind.Text, ExcelColumnKind.Date], sheet.Kinds);
        Assert.Equal(0, sheet.Truncated);
    }

    [Fact]
    public void Same_header_in_another_chapter_or_with_another_caption_gets_its_own_sheet()
    {
        var windows = Chapter("Windows", "windows");
        Certificates(windows, "zzzqa-srv01", "ZZZ QA Cert Win");
        var linux = Chapter("Linux", "linux");
        Certificates(linux, "zzzqa-lx01", "ZZZ QA Cert Linux");
        // Same header row, same chapter, but a different caption: separate sheet.
        windows.Sub("zzzqa-srv01").Sub("Certificates").Table(CertHeader, [["ZZZ QA Cert Caption", "2027-03-15"]], "Expired");
        var book = ExcelLayout.Build(Doc(windows, linux));

        var win = SheetWith(book, "ZZZ QA Cert Win");
        var lin = SheetWith(book, "ZZZ QA Cert Linux");
        var cap = SheetWith(book, "ZZZ QA Cert Caption");
        Assert.Equal(3, new[] { win, lin, cap }.Distinct().Count());
        Assert.Equal("Windows", win.Chapter);
        Assert.Equal("Linux", lin.Chapter);
        // Same desired name: the second one gets a counter.
        Assert.Equal("Certificates", win.Name);
        Assert.Equal("Expired", cap.Name);
        Assert.Equal("Certificates (2)", lin.Name);
        Assert.Equal(3, book.Sheets.Select(s => s.Name).Distinct(StringComparer.OrdinalIgnoreCase).Count());
    }

    [Fact]
    public void A_single_place_has_no_section_column()
    {
        var windows = Chapter("Windows", "windows");
        Certificates(windows, "zzzqa-srv01", "ZZZ QA Cert A", "ZZZ QA Cert B");
        var sheet = Assert.Single(ExcelLayout.Build(Doc(windows)).Sheets);
        Assert.Equal(CertHeader, sheet.Header);
        Assert.DoesNotContain(ExcelLayout.SectionColumn, sheet.Header);
        Assert.All(sheet.Rows, r => Assert.Equal(2, r.Count));
        // The location is then in the title (for the contents sheet).
        Assert.Equal("zzzqa-srv01 › Certificates", sheet.Title);
    }

    [Fact]
    public void Key_value_tables_become_one_wide_row_per_place_with_the_union_of_keys()
    {
        var windows = Chapter("Windows", "windows");
        windows.Sub("zzzqa-srv01").KeyValues(("Operating system", "ZZZ QA OS 1"), ("Model", "ZZZ QA Model 1"));
        windows.Sub("zzzqa-srv02").KeyValues(("Operating system", "ZZZ QA OS 2"), ("Memory", "16 GB"));
        var sheet = Assert.Single(ExcelLayout.Build(Doc(windows)).Sheets);

        // Columns in order of first appearance; missing values empty.
        Assert.Equal([ExcelLayout.SectionColumn, "Operating system", "Model", "Memory"], sheet.Header);
        Assert.Equal(2, sheet.Rows.Count);
        Assert.Equal(["zzzqa-srv01", "ZZZ QA OS 1", "ZZZ QA Model 1", ""], sheet.Rows[0]);
        Assert.Equal(["zzzqa-srv02", "ZZZ QA OS 2", "", "16 GB"], sheet.Rows[1]);
        // Properties per device without a topic: own suffix, otherwise the sheet would be named like the chapter.
        Assert.Equal("Windows – Details", sheet.Name);
        Assert.Equal("Windows – details per section", sheet.Title);
    }

    [Fact]
    public void A_second_key_value_table_of_a_place_extends_its_row_unless_a_key_repeats()
    {
        var windows = Chapter("Windows", "windows");
        var srv01 = windows.Sub("zzzqa-srv01");
        srv01.KeyValues(("Operating system", "ZZZ QA OS 1"));
        srv01.KeyValues(("Processors", "8"));
        windows.Sub("zzzqa-srv02").KeyValues(("Operating system", "ZZZ QA OS 2"));
        var merged = Assert.Single(ExcelLayout.Build(Doc(windows)).Sheets);
        Assert.Equal(2, merged.Rows.Count);
        Assert.Equal(["zzzqa-srv01", "ZZZ QA OS 1", "8"], merged.Rows[0]);

        // Counter-check: if the second table repeats a key, a new row for the same location begins.
        var again = Chapter("Windows", "windows");
        var a1 = again.Sub("zzzqa-srv01");
        a1.KeyValues(("Operating system", "ZZZ QA OS 1"));
        a1.KeyValues(("Operating system", "ZZZ QA OS 1b"), ("Processors", "8"));
        again.Sub("zzzqa-srv02").KeyValues(("Operating system", "ZZZ QA OS 2"));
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
        ad.Sub("Domain").KeyValues(("Name", "zzzqa.example.test"), ("Functional level", "2016"));
        var sheet = Assert.Single(ExcelLayout.Build(Doc(ad)).Sheets);
        Assert.Equal("Domain", sheet.Name);
        Assert.Equal(["Name", "Functional level"], sheet.Header);
        Assert.Equal(["zzzqa.example.test", "2016"], Assert.Single(sheet.Rows));
    }

    [Fact]
    public void Sheet_names_prefer_a_short_caption_then_topic_then_place_then_chapter()
    {
        var chapter = Chapter("ZZZ QA Chapter", "zzzqa");
        var shortCaption = new string('K', 40);
        var longCaption = new string('L', 41);
        chapter.Sub("zzzqa-srv01").Sub("ZZZ QA Topic").Table(["A"], [["short"]], shortCaption);
        chapter.Sub("zzzqa-srv01").Sub("ZZZ QA Topic 2").Table(["A"], [["long"]], longCaption);
        chapter.Sub("ZZZ QA Place").Table(["B"], [["place"]]);
        chapter.Table(["C"], [["chapter"]]);
        var book = ExcelLayout.Build(Doc(chapter));

        Assert.Equal(shortCaption[..ExcelLayout.MaxSheetName], SheetWith(book, "short").Name);
        // Longer captions are sentences: then the topic; the full text stays in the title.
        Assert.Equal("ZZZ QA Topic 2", SheetWith(book, "long").Name);
        Assert.EndsWith(longCaption, SheetWith(book, "long").Title, StringComparison.Ordinal);
        Assert.Equal("ZZZ QA Place", SheetWith(book, "place").Name);
        Assert.Equal("ZZZ QA Chapter", SheetWith(book, "chapter").Name);
    }

    [Fact]
    public void Reserved_sheet_names_are_never_used_for_tables()
    {
        var contents = Chapter("Content", "zzzqa-content");
        contents.Table(["A"], [["one"]]);
        var history = Chapter("history", "zzzqa-history");
        history.Table(["A"], [["two"]]);
        var book = ExcelLayout.Build(Doc(contents, history));
        Assert.Equal("Content (2)", SheetWith(book, "one").Name);
        Assert.Equal("history (2)", SheetWith(book, "two").Name);

        // Counter-check: a different name remains unchanged.
        var other = Chapter("ZZZ QA Contents", "zzzqa");
        other.Table(["A"], [["three"]]);
        Assert.Equal("ZZZ QA Contents", Assert.Single(ExcelLayout.Build(Doc(other)).Sheets).Name);
    }

    [Fact]
    public void Tables_without_rows_produce_no_sheet()
    {
        var chapter = Chapter("ZZZ QA Chapter", "zzzqa");
        chapter.Blocks.Add(new TableBlock(["A"], []));
        chapter.Blocks.Add(new TableBlock(null, [], IsKeyValue: true));
        Assert.Empty(ExcelLayout.Build(Doc(chapter)).Sheets);
        // Counter-check: with one row, a sheet.
        chapter.Table(["A"], [["x"]]);
        Assert.Single(ExcelLayout.Build(Doc(chapter)).Sheets);
    }

    // ---------- Sheet names ----------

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
        // Counter-check of the checker itself: otherwise a green name test would prove nothing.
        Assert.True(ValidSheetName("ZZZ QA Certificates"));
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
    [InlineData("", "Table")]
    [InlineData("'''", "Table")]
    [InlineData("O'Neil", "O'Neil")]
    [InlineData("a_x0041_x003A_b", "a-x0041-x003A_b")] // overlapping codes: each one neutralized (otherwise Excel would read ":")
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

        // Counter-check: exactly 31 characters stay whole.
        var exact = new string('y', ExcelLayout.MaxSheetName);
        Assert.Equal(exact, ExcelLayout.UniqueName(exact, []));
    }

    [Fact]
    public void UniqueName_counts_duplicates_case_insensitively_within_the_length_limit()
    {
        var used = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        Assert.Equal("Certificates", ExcelLayout.UniqueName("Certificates", used));
        Assert.Equal("CERTIFICATES (2)", ExcelLayout.UniqueName("CERTIFICATES", used));
        Assert.Equal("certificates (3)", ExcelLayout.UniqueName("certificates", used));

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
        // After truncating to 31 characters the apostrophe would be at the end.
        var wanted = new string('A', 30) + "'B and more";
        var name = ExcelLayout.UniqueName(wanted, []);
        Assert.Equal(new string('A', 30), name);
        Assert.True(ValidSheetName(name), name);
        // Counter-check: inside it is kept.
        Assert.Equal("A'B", ExcelLayout.UniqueName("A'B", []));
    }

    [Theory]
    [InlineData("' 'ZZZ QA")]
    [InlineData("ZZZ QA' '")]
    [InlineData("' ' 'ZZZ QA' ' '")]
    public void UniqueName_never_leaves_an_apostrophe_at_the_edge_behind_spaces(string wanted)
    {
        var name = ExcelLayout.UniqueName(wanted, []);
        Assert.True(ValidSheetName(name), $"\"{name}\"");
    }

    [Fact]
    public void UniqueName_does_not_split_a_surrogate_pair_when_cutting()
    {
        // Emoji at position 31/32: the cut at 31 would fall in the middle of the surrogate pair.
        var wanted = OddTitle("emoji-cut");
        var name = ExcelLayout.UniqueName(wanted, []);
        Assert.True(ValidSheetName(name), string.Join(" ", name.Select(c => ((int)c).ToString("X4"))));
        // Counter-check: an emoji that fits completely is kept.
        Assert.Equal("ZZZ QA \U0001F600", ExcelLayout.UniqueName("ZZZ QA \U0001F600", []));
    }

    /// <summary>
    /// Titles with characters XML does not allow. Via a key instead of a theory value: xUnit does not transfer lone surrogates
    /// in theory data unchanged (they would arrive as U+FFFD, and the test would check nothing).
    /// </summary>
    private static string OddTitle(string key) => key switch
    {
        "high" => "ZZZ QA " + (char)0xD800 + " Device",
        "low" => "ZZZ QA " + (char)0xDC00 + " Device",
        "fffe" => "ZZZ QA " + (char)0xFFFE + " Device",
        "ffff" => "ZZZ QA " + (char)0xFFFF + " Device",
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
        Assert.False(ValidSheetName(wanted)); // Counter-check: the desired name itself is invalid
        var name = ExcelLayout.UniqueName(wanted, []);
        Assert.True(ValidSheetName(name), string.Join(" ", name.Select(c => ((int)c).ToString("X4"))));
    }

    // ---------- Cell limits ----------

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

        // Via Build: header and cells truncated.
        var chapter = Chapter("ZZZ QA Chapter", "zzzqa");
        chapter.Table(["A"], [[over]]);
        var sheet = Assert.Single(ExcelLayout.Build(Doc(chapter)).Sheets);
        Assert.Equal(cut, sheet.Rows[0][0]);
    }

    [Fact]
    public void Rows_above_the_sheet_limit_are_counted_as_truncated()
    {
        IReadOnlyList<string> row = ["x"];
        var chapter = Chapter("ZZZ QA Chapter", "zzzqa");
        // One row instance for all rows: otherwise the test would need gigabytes.
        chapter.Blocks.Add(new TableBlock(["A"], Enumerable.Repeat(row, ExcelLayout.MaxRows + 2).ToList()));
        var sheet = Assert.Single(ExcelLayout.Build(Doc(chapter)).Sheets);
        Assert.Equal(ExcelLayout.MaxRows, sheet.Rows.Count);
        Assert.Equal(2, sheet.Truncated);

        // Counter-check: exactly at the limit nothing is missing.
        var fits = Chapter("ZZZ QA Chapter", "zzzqa");
        fits.Blocks.Add(new TableBlock(["A"], Enumerable.Repeat(row, ExcelLayout.MaxRows).ToList()));
        var full = Assert.Single(ExcelLayout.Build(Doc(fits)).Sheets);
        Assert.Equal(ExcelLayout.MaxRows, full.Rows.Count);
        Assert.Equal(0, full.Truncated);
    }
}
