using System.Globalization;
using ItDoku.Report;

namespace ItDoku.Tests;

/// <summary>Excel column kinds: number and date only if every value fits unambiguously; identifiers stay text.</summary>
public sealed partial class ExcelExportTests
{
    private static ExcelColumnKind KindOfColumn(string header, params string[] values) =>
        Assert.Single(ExcelLayout.Kinds([header], values.Select(v => (IReadOnlyList<string>)[v]).ToList(), withPlace: false));

    [Theory]
    [InlineData("00123")] // leading zero would be lost
    [InlineData("01")]
    [InlineData("1.10")] // version, not a decimal number (trailing zero)
    [InlineData("1,234")] // thousands separator comma
    [InlineData("10.0.0.1")]
    [InlineData("10.0.17763")]
    [InlineData("12345678901234567890")] // 20-digit serial number
    [InlineData("1234567890123456")] // 16 digits: more than Excel holds exactly
    [InlineData("123456789012")] // 12 digits: Excel would show 1.23457E+11
    [InlineData("3.1234")] // more than 3 decimal places
    [InlineData("12 GB")]
    [InlineData("45%")]
    [InlineData("+5")]
    [InlineData("1e5")]
    [InlineData("1.")]
    [InlineData(".5")]
    [InlineData(" 4")]
    [InlineData("2026-02-31")]
    [InlineData("2027-02-29")]
    [InlineData("1900-01-01")]
    [InlineData("1900-12-31")]
    [InlineData("2026-3-1")]
    [InlineData("15.03.2026")] // German date in an English run
    [InlineData("2026-03-15 24:00")]
    [InlineData("2026-03-15 10:00:00")]
    [InlineData("26-03-15")]
    public void Values_that_only_look_like_numbers_or_dates_stay_text(string value)
    {
        Assert.Equal(ExcelColumnKind.Text, ExcelLayout.KindOf(value));
        Assert.Equal(ExcelColumnKind.Text, KindOfColumn("Count", value));
        Assert.Null(ExcelLayout.NumberValue(value, ExcelColumnKind.Number));
        Assert.Null(ExcelLayout.NumberValue(value, ExcelColumnKind.Date));
        Assert.Null(ExcelLayout.NumberValue(value, ExcelColumnKind.DateTime));
    }

    [Theory]
    [InlineData("0", "0")]
    [InlineData("4", "4")]
    [InlineData("-12", "-12")]
    [InlineData("3.5", "3.5")]
    [InlineData("-0.25", "-0.25")]
    [InlineData("12345678901", "12345678901")] // 11 digits: still a number (Excel shows it in full)
    [InlineData("1.123", "1.123")]
    public void Plain_numbers_become_invariant_numbers(string value, string invariant)
    {
        Assert.Equal(ExcelColumnKind.Number, ExcelLayout.KindOf(value));
        Assert.Equal(invariant, ExcelLayout.NumberValue(value, ExcelColumnKind.Number));
        // Counter-check: the same number in a text or date column stays text.
        Assert.Null(ExcelLayout.NumberValue(value, ExcelColumnKind.Text));
        Assert.Null(ExcelLayout.NumberValue(value, ExcelColumnKind.Date));
    }

    [Fact]
    public void A_column_of_plain_numbers_is_a_number_column()
    {
        Assert.Equal(ExcelColumnKind.Number, KindOfColumn("Count", "4", "-12", "3.5"));
        Assert.Equal("3.5", ExcelLayout.NumberValue("3.5", ExcelColumnKind.Number));
        // Independent of the machine's culture: written invariant.
        var before = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = new CultureInfo("de-DE");
            Assert.Equal("3.5", ExcelLayout.NumberValue("3.5", ExcelColumnKind.Number));
            // German runs write a decimal comma; Excel still gets the invariant number.
            using var german = ItDoku.Core.Texts.Use(ItDoku.Core.Language.German);
            Assert.Equal("3.5", ExcelLayout.NumberValue("3,5", ExcelColumnKind.Number));
        }
        finally
        {
            CultureInfo.CurrentCulture = before;
        }
    }

    [Fact]
    public void Dates_and_date_times_become_excel_dates()
    {
        Assert.Equal(ExcelColumnKind.Date, KindOfColumn("Expiry", "2026-03-15", "2028-02-29", "1901-01-01"));
        var date = ExcelLayout.NumberValue("2026-03-15", ExcelColumnKind.Date)!;
        Assert.Equal(new DateTime(2026, 3, 15), DateTime.FromOADate(double.Parse(date, CultureInfo.InvariantCulture)));

        Assert.Equal(ExcelColumnKind.DateTime, KindOfColumn("Last logon", "2026-03-15 10:00", "2027-01-01 23:59"));
        var dateTime = ExcelLayout.NumberValue("2026-03-15 10:00", ExcelColumnKind.DateTime)!;
        Assert.Equal(new DateTime(2026, 3, 15, 10, 0, 0), DateTime.FromOADate(double.Parse(dateTime, CultureInfo.InvariantCulture)));

        // A date is not a value in a date-with-time column (and vice versa).
        Assert.Null(ExcelLayout.NumberValue("2026-03-15", ExcelColumnKind.DateTime));
        Assert.Null(ExcelLayout.NumberValue("2026-03-15 10:00", ExcelColumnKind.Date));
    }

    [Theory]
    [InlineData("4", "2026-03-15")]
    [InlineData("2026-03-15", "2026-03-15 10:00")]
    [InlineData("4", "12 GB")]
    [InlineData("4", "00123")]
    [InlineData("2026-03-15", "ZZZ QA")]
    public void A_single_exception_makes_the_whole_column_text(string first, string second) =>
        Assert.Equal(ExcelColumnKind.Text, KindOfColumn("Count", first, first, second));

    [Fact]
    public void Empty_cells_do_not_decide_the_kind()
    {
        Assert.Equal(ExcelColumnKind.Number, KindOfColumn("Count", "4", "", "5"));
        Assert.Equal(ExcelColumnKind.Text, KindOfColumn("Count", "", ""));
    }

    [Theory]
    [InlineData("Serial number")]
    [InlineData("Serial")]
    [InlineData("Build")]
    [InlineData("VLAN-ID")]
    [InlineData("ID")]
    [InlineData("IP")]
    [InlineData("LUN")]
    [InlineData("Firmware")]
    [InlineData("Version")]
    [InlineData("Phone")]
    [InlineData("Service tag")]
    [InlineData("Patch")]
    [InlineData("Asset tag")]
    [InlineData("MAC address")]
    [InlineData("Identifier")]
    public void Identifier_columns_stay_text_even_with_plain_numbers(string header)
    {
        Assert.Equal(ExcelColumnKind.Text, KindOfColumn(header, "4", "12", "4711"));
        // Date values also stay text in identifier columns.
        Assert.Equal(ExcelColumnKind.Text, KindOfColumn(header, "2026-03-15"));
    }

    [Theory]
    [InlineData("Count")]
    [InlineData("Video")] // contains "id", but not as a word
    [InlineData("Capacity (GB)")]
    [InlineData("Port")]
    public void Other_headers_with_plain_numbers_are_number_columns(string header) =>
        Assert.Equal(ExcelColumnKind.Number, KindOfColumn(header, "4", "12", "4711"));

    [Fact]
    public void The_section_column_is_always_text()
    {
        var rows = new List<IReadOnlyList<string>> { new[] { "4", "5" }, new[] { "6", "7" } };
        Assert.Equal([ExcelColumnKind.Text, ExcelColumnKind.Number], ExcelLayout.Kinds([ExcelLayout.SectionColumn, "Count"], rows, withPlace: true));
        // Counter-check: without a location column the first column is a number.
        Assert.Equal([ExcelColumnKind.Number, ExcelColumnKind.Number], ExcelLayout.Kinds(["Value", "Count"], rows, withPlace: false));
    }

    [Fact]
    public void Build_sets_the_kinds_of_merged_sheets()
    {
        var chapter = Chapter("ZZZ QA Chapter", "zzzqa");
        chapter.Sub("zzzqa-srv01").Sub("Disks").Table(["Name", "Serial number", "Size (GB)", "Checked"], [["C", "0012345", "100", "2026-03-15"]]);
        chapter.Sub("zzzqa-srv02").Sub("Disks").Table(["Name", "Serial number", "Size (GB)", "Checked"], [["D", "4711", "99.5", "2026-03-16"]]);
        var sheet = Assert.Single(ExcelLayout.Build(Doc(chapter)).Sheets);
        Assert.Equal([ExcelColumnKind.Text, ExcelColumnKind.Text, ExcelColumnKind.Text, ExcelColumnKind.Number, ExcelColumnKind.Date], sheet.Kinds);
    }
}
