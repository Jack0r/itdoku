using System.Globalization;
using System.Text.Json.Nodes;

namespace ItDoku.Report;

/// <summary>
/// Read helpers for raw data (JSON) and German formatting. Raw data comes from devices and from files in the run folder: an
/// unexpected type (list instead of object, text instead of number) or an out-of-range value yields "missing" here, never an
/// exception.
/// </summary>
internal static class Fmt
{
    /// <summary>
    /// Sub-object; null if it is missing or not an object. For places that infer a state from "present" (e.g. "SMB1 off"): an
    /// array or value there is damaged and should yield "not determined", not "off".
    /// </summary>
    public static JsonObject? Obj(JsonNode? node, string key) => Field(node, key) as JsonObject;

    /// <summary>Field of an object; null if the node is not an object (the JsonNode indexer would throw then).</summary>
    public static JsonNode? Field(JsonNode? node, string key) => node is JsonObject o && o.TryGetPropertyValue(key, out var v) ? v : null;

    public static string? Str(JsonNode? node, string key) => Field(node, key) is JsonValue v ? v.ToString() : null;

    public static decimal? Num(JsonNode? node, string key)
    {
        if (Field(node, key) is not JsonValue v) return null;
        if (v.TryGetValue<decimal>(out var d)) return d;
        // A double outside the decimal range (or NaN/infinity) would make the conversion throw.
        if (v.TryGetValue<double>(out var dbl)) return double.IsFinite(dbl) && Math.Abs(dbl) < 7.9e28 ? (decimal)dbl : null;
        return decimal.TryParse(v.ToString(), NumberStyles.Any, CultureInfo.InvariantCulture, out var p) ? p : null;
    }

    /// <summary>Integer within the int range (e.g. port or interface number); otherwise null.</summary>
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
        return v.ToString(i == 0 ? "0" : "0.#", Texts.Culture) + " " + units[i];
    }

    public static string DateText(DateTimeOffset? d) => d is { } v ? Local(v).ToString(Texts.DateFormat, Texts.Culture) : "";

    public static string DateTimeText(DateTimeOffset? d) => d is { } v ? Local(v).ToString(Texts.DateTimeFormat, Texts.Culture) : "";

    /// <summary>Local time; at the edges of the value range (year 1 or 9999) the value stays as it is instead of
    /// throwing.</summary>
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
            return (part.Value / whole.Value).ToString(Texts.Current == Language.German ? "0 %" : "0%", Texts.Culture);
        }
        catch (OverflowException)
        {
            return "";
        }
    }

    public static string YesNo(bool? b) => b switch { true => Tr("yes"), false => Tr("no"), _ => "" };

    /// <summary>Exceptions that unexpected raw data can trigger (wrong node type, format, overflow), not program
    /// errors.</summary>
    public static bool IsDataProblem(Exception ex) =>
        ex is InvalidOperationException or FormatException or OverflowException or InvalidCastException or ArgumentException or KeyNotFoundException
        && ex is not ObjectDisposedException;
}
