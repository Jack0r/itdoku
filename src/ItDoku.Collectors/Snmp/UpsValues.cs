using System.Globalization;

namespace ItDoku.Collectors.Snmp;

/// <summary>Pure helpers for UPS values (without network, testable).</summary>
internal static class UpsValues
{
    // APC and Eaton write dates as text, according to the MIB "mm/dd/yy" or "mm/dd/yyyy"; some cards deliver ISO. Deliberately
    // no "dd.mm." or "dd/mm". A dd/mm text with a day above 12 is therefore rejected; up to day 12 it is read as mm/dd (the
    // error is then under a year). The MIBs prescribe mm/dd.
    private static readonly string[] Formats = ["MM/dd/yy", "M/d/yy", "MM/dd/yyyy", "M/d/yyyy", "yyyy-MM-dd", "yyyy/MM/dd"];

    /// <summary>Date from a UPS text; null if it cannot be read unambiguously (then the document shows the raw value).</summary>
    internal static DateOnly? ParseDate(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        var t = text.Trim();
        if (!DateOnly.TryParseExact(t, Formats, CultureInfo.InvariantCulture, DateTimeStyles.None, out var date)) return null;
        // Placeholders of some cards ("01/01/00", "01/01/1970") are not a date. Dates in the future remain a date; whether
        // they count is decided by the caller as of the reference date.
        return date.Year < 1990 || date == new DateOnly(2000, 1, 1) ? null : date;
    }

    /// <summary>Age in days on the reference date; null for dates after the reference date (UPS clock wrong).</summary>
    internal static int? AgeDays(DateOnly date, DateOnly today) =>
        date > today ? null : today.DayNumber - date.DayNumber;
}
