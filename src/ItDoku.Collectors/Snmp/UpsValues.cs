using System.Globalization;

namespace ItDoku.Collectors.Snmp;

/// <summary>Reine Hilfen für USV-Werte (ohne Netzwerk, testbar).</summary>
internal static class UpsValues
{
    // APC und Eaton schreiben Daten als Text, laut MIB „mm/dd/yy“ bzw. „mm/dd/yyyy“; manche Karten liefern ISO.
    // Bewusst kein „dd.mm.“ oder „dd/mm“. Ein Text in dd/mm mit Tag über 12 wird damit abgelehnt; bis Tag 12 wird er
    // als mm/dd gelesen (Fehler dann unter einem Jahr). Die MIBs schreiben mm/dd vor.
    private static readonly string[] Formats = ["MM/dd/yy", "M/d/yy", "MM/dd/yyyy", "M/d/yyyy", "yyyy-MM-dd", "yyyy/MM/dd"];

    /// <summary>Datum aus einem USV-Text; null, wenn es sich nicht eindeutig lesen lässt (dann zeigt das Dokument den Rohwert).</summary>
    internal static DateOnly? ParseDate(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        var t = text.Trim();
        if (!DateOnly.TryParseExact(t, Formats, CultureInfo.InvariantCulture, DateTimeStyles.None, out var date)) return null;
        // Platzhalter mancher Karten („01/01/00“, „01/01/1970“) sind kein Datum. Daten in der Zukunft bleiben ein
        // Datum; ob sie zählen, entscheidet der Aufrufer am Stichtag.
        return date.Year < 1990 || date == new DateOnly(2000, 1, 1) ? null : date;
    }

    /// <summary>Alter in Tagen am Stichtag; null bei Daten nach dem Stichtag (Uhr der USV falsch).</summary>
    internal static int? AgeDays(DateOnly date, DateOnly today) =>
        date > today ? null : today.DayNumber - date.DayNumber;
}
