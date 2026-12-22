using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace ItDoku.Collectors.Wlan;

/// <summary>Read helpers for the controllers' JSON responses: only values of the expected kind, otherwise null (never an
/// exception).</summary>
internal static class WlanJson
{
    public static JsonElement? Prop(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind is not (JsonValueKind.Null or JsonValueKind.Undefined) ? v : null;

    public static string? Clean(string? text) => NetCli.NetCliParser.Text(text);

    public static string? Text(JsonElement e, string name) => Prop(e, name) is { ValueKind: JsonValueKind.String } v ? v.GetString() : null;

    public static string? Text(JsonNode? o, string name) => o?[name] is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;

    /// <summary>Text of a field in a part that may be missing (null if the part or the field is missing).</summary>
    public static string? Text(JsonElement? e, string name) => e is { } x ? Text(x, name) : null;

    public static bool? Bool(JsonElement e, string name) => Prop(e, name) switch
    {
        { ValueKind: JsonValueKind.True } => true,
        { ValueKind: JsonValueKind.False } => false,
        _ => null,
    };

    public static long? Number(JsonElement? e, string name) => e is { } x ? Number(x, name) : null;

    public static long? Number(JsonElement e, string name) => Prop(e, name) switch
    {
        { ValueKind: JsonValueKind.Number } n when n.TryGetInt64(out var l) => l,
        { ValueKind: JsonValueKind.String } s when long.TryParse(s.GetString(), NumberStyles.None, CultureInfo.InvariantCulture, out var l) => l,
        _ => null,
    };
}
