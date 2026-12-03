using System.Globalization;
using System.Text.Json.Nodes;

namespace ItDoku.Report;

/// <summary>
/// Lesehilfen für Rohdaten (JSON) und deutsche Formatierung. Rohdaten stammen von Geräten und aus Dateien im Laufordner: Ein
/// unerwarteter Typ (Liste statt Objekt, Text statt Zahl) oder ein Wert außerhalb des Bereichs ergibt hier „fehlt“, nie eine Ausnahme.
/// </summary>
internal static class Fmt
{
    public static readonly CultureInfo De = CultureInfo.GetCultureInfo("de-DE");

    /// <summary>
    /// Teilobjekt; null, wenn es fehlt oder kein Objekt ist. Für Stellen, die aus „vorhanden“ auf einen Zustand schließen
    /// (z. B. „SMB1 aus“): Ein Array oder Wert dort ist beschädigt und soll „nicht ermittelt“ ergeben, nicht „aus“.
    /// </summary>
    public static JsonObject? Obj(JsonNode? node, string key) => Field(node, key) as JsonObject;

    /// <summary>Feld eines Objekts; null, wenn der Knoten kein Objekt ist (der Indexer von JsonNode würfe dann).</summary>
    public static JsonNode? Field(JsonNode? node, string key) => node is JsonObject o && o.TryGetPropertyValue(key, out var v) ? v : null;

    public static string? Str(JsonNode? node, string key) => Field(node, key) is JsonValue v ? v.ToString() : null;

    public static decimal? Num(JsonNode? node, string key)
    {
        if (Field(node, key) is not JsonValue v) return null;
        if (v.TryGetValue<decimal>(out var d)) return d;
        // double außerhalb des decimal-Bereichs (oder NaN/Unendlich) ließe die Umwandlung werfen.
        if (v.TryGetValue<double>(out var dbl)) return double.IsFinite(dbl) && Math.Abs(dbl) < 7.9e28 ? (decimal)dbl : null;
        return decimal.TryParse(v.ToString(), NumberStyles.Any, CultureInfo.InvariantCulture, out var p) ? p : null;
    }

    /// <summary>Ganze Zahl im int-Bereich (z. B. Port- oder Schnittstellennummer); sonst null.</summary>
    public static int? Int(JsonNode? node, string key) =>
        Num(node, key) is { } d && d == decimal.Truncate(d) && d is >= int.MinValue and <= int.MaxValue ? (int)d : null;

    public static bool? Bool(JsonNode? node, string key) =>
        Field(node, key) is JsonValue v && v.TryGetValue<bool>(out var b) ? b : null;

    public static DateTimeOffset? Date(JsonNode? node, string key)
    {
        if (Field(node, key) is not JsonValue v) return null;
        if (v.TryGetValue<DateTimeOffset>(out var d)) return d;
        return DateTimeOffset.TryParse(v.ToString(), CultureInfo.InvariantCulture, DateTimeStyles.None, out var p) ? p : null;
    }

    public static IEnumerable<JsonNode> Rows(JsonNode? node, string key) =>
        Field(node, key) is JsonArray a ? a.Where(x => x is not null).Cast<JsonNode>() : [];

    public static string Join(JsonNode? node, string key, string separator = ", ") =>
        Field(node, key) is JsonArray a ? string.Join(separator, a.Where(x => x is not null).Select(x => x!.ToString())) : Str(node, key) ?? "";

    public static string Bytes(decimal? bytes)
    {
        if (bytes is null) return "";
        string[] units = ["B", "KB", "MB", "GB", "TB", "PB"];
        var v = bytes.Value;
        var i = 0;
        while (v >= 1024 && i < units.Length - 1)
        {
            v /= 1024;
            i++;
        }
        return v.ToString(i == 0 ? "0" : "0.#", De) + " " + units[i];
    }

    public static string DateText(DateTimeOffset? d) => d is { } v ? Local(v).ToString("dd.MM.yyyy", De) : "";

    public static string DateTimeText(DateTimeOffset? d) => d is { } v ? Local(v).ToString("dd.MM.yyyy HH:mm", De) : "";

    /// <summary>Ortszeit; an den Rändern des Wertebereichs (Jahr 1 bzw. 9999) bleibt der Wert, wie er ist, statt zu werfen.</summary>
    private static DateTimeOffset Local(DateTimeOffset d)
    {
        try
        {
            return d.ToLocalTime();
        }
        catch (ArgumentOutOfRangeException)
        {
            return d;
        }
    }

    public static string Percent(decimal? part, decimal? whole)
    {
        if (part is null || whole is null or 0) return "";
        try
        {
            return (part.Value / whole.Value).ToString("0 %", De);
        }
        catch (OverflowException)
        {
            return "";
        }
    }

    public static string YesNo(bool? b) => b switch { true => "ja", false => "nein", _ => "" };

    /// <summary>Ausnahmen, die unerwartete Rohdaten auslösen können (falscher Knotentyp, Format, Überlauf), nicht Programmfehler.</summary>
    public static bool IsDataProblem(Exception ex) =>
        ex is InvalidOperationException or FormatException or OverflowException or InvalidCastException or ArgumentException or KeyNotFoundException
        && ex is not ObjectDisposedException;
}
