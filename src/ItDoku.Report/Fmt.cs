using System.Globalization;
using System.Text.Json.Nodes;

namespace ItDoku.Report;

/// <summary>Lesehilfen für Rohdaten (JSON) und deutsche Formatierung.</summary>
internal static class Fmt
{
    public static readonly CultureInfo De = CultureInfo.GetCultureInfo("de-DE");

    public static string? Str(JsonNode? node, string key) => node?[key] is JsonValue v ? v.ToString() : null;

    public static decimal? Num(JsonNode? node, string key)
    {
        if (node?[key] is not JsonValue v) return null;
        if (v.TryGetValue<decimal>(out var d)) return d;
        if (v.TryGetValue<double>(out var dbl)) return (decimal)dbl;
        return decimal.TryParse(v.ToString(), NumberStyles.Any, CultureInfo.InvariantCulture, out var p) ? p : null;
    }

    public static bool? Bool(JsonNode? node, string key) =>
        node?[key] is JsonValue v && v.TryGetValue<bool>(out var b) ? b : null;

    public static DateTimeOffset? Date(JsonNode? node, string key)
    {
        if (node?[key] is not JsonValue v) return null;
        if (v.TryGetValue<DateTimeOffset>(out var d)) return d;
        return DateTimeOffset.TryParse(v.ToString(), CultureInfo.InvariantCulture, DateTimeStyles.None, out var p) ? p : null;
    }

    public static IEnumerable<JsonNode> Rows(JsonNode? node, string key) =>
        node?[key] is JsonArray a ? a.Where(x => x is not null).Cast<JsonNode>() : [];

    public static string Join(JsonNode? node, string key, string separator = ", ") =>
        node?[key] is JsonArray a ? string.Join(separator, a.Where(x => x is not null).Select(x => x!.ToString())) : Str(node, key) ?? "";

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

    public static string DateText(DateTimeOffset? d) => d?.ToLocalTime().ToString("dd.MM.yyyy", De) ?? "";

    public static string DateTimeText(DateTimeOffset? d) => d?.ToLocalTime().ToString("dd.MM.yyyy HH:mm", De) ?? "";

    public static string Percent(decimal? part, decimal? whole) =>
        part is null || whole is null or 0 ? "" : (part.Value / whole.Value).ToString("0 %", De);

    public static string YesNo(bool? b) => b switch { true => "ja", false => "nein", _ => "" };
}
