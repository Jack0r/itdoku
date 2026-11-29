using ItDoku.Collectors.Snmp;

namespace ItDoku.Tests;

public sealed class UpsValuesTests
{
    [Theory]
    [InlineData("03/15/21", 2021, 3, 15)] // APC: mm/dd/yy
    [InlineData("3/5/21", 2021, 3, 5)]
    [InlineData("12/31/2019", 2019, 12, 31)] // Eaton: mm/dd/yyyy
    [InlineData("2022-06-01", 2022, 6, 1)]
    [InlineData(" 2022/06/01 ", 2022, 6, 1)]
    public void Dates_in_vendor_formats_are_read(string text, int year, int month, int day) =>
        Assert.Equal(new DateOnly(year, month, day), UpsValues.ParseDate(text));

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("unknown")]
    [InlineData("15.03.2021")] // Tag zuerst: nicht eindeutig je Hersteller, lieber kein Alter
    [InlineData("31/12/2019")] // dd/mm ergibt keinen gültigen Monat
    [InlineData("01/01/00")] // Platzhalter
    [InlineData("01/01/1970")]
    [InlineData("13/01/21")]
    public void Unreadable_or_placeholder_dates_give_no_date(string? text) => Assert.Null(UpsValues.ParseDate(text));

    [Fact]
    public void Age_is_counted_against_the_given_day()
    {
        var today = new DateOnly(2026, 11, 29);
        Assert.Equal(365, UpsValues.AgeDays(new DateOnly(2025, 11, 29), today));
        Assert.Equal(0, UpsValues.AgeDays(today, today));
        // Datum in der Zukunft: Uhr der USV falsch, kein Alter.
        Assert.Null(UpsValues.AgeDays(today.AddDays(1), today));
    }
}
