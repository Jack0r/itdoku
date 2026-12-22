using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using ItDoku.Core;
using ItDoku.Collectors.Snmp;
using ItDoku.Collectors.StorageCli;

namespace ItDoku.Collectors.StorageApi;

/// <summary>
/// JSON helpers of the storage API readers: only named fields, texts truncated and without control characters, free text
/// redacted as with the storage CLIs. Shared across all vendors so that truncation, redaction and size values are the same
/// everywhere.
/// </summary>
internal static class StorageJson
{
    internal static readonly CultureInfo Inv = CultureInfo.InvariantCulture;

    /// <summary>Maximum length of a text taken over (comments, events).</summary>
    internal const int MaxText = 500;

    /// <summary>Value under a dot path ("space.block_storage.size") through objects; null if a part is missing.</summary>
    internal static JsonElement? At(JsonElement e, string path)
    {
        foreach (var part in path.Split('.'))
        {
            if (e.ValueKind != JsonValueKind.Object || !e.TryGetProperty(part, out e)) return null;
        }
        return e;
    }

    /// <summary>Text, number or boolean as text (truncated); never objects and lists.</summary>
    internal static string? Text(JsonElement e, string path) => At(e, path) is { } v ? v.ValueKind switch
    {
        JsonValueKind.String => Clean(v.GetString()),
        JsonValueKind.Number => v.GetRawText(),
        JsonValueKind.True => "true",
        JsonValueKind.False => "false",
        _ => null,
    } : null;

    /// <summary>Free text redacted like the firewall comments (including "Kennwort Sommer2024" without a separator); redaction
    /// happens before truncation so that no half secret remains.</summary>
    internal static string? Redacted(JsonElement e, string path) =>
        At(e, path) is { ValueKind: JsonValueKind.String } v && v.GetString() is { } raw && !string.IsNullOrWhiteSpace(raw)
            ? Clean(Firewall.FirewallData.RedactFree(raw))
            : null;

    internal static long? Long(JsonElement e, string path) => At(e, path) is { ValueKind: JsonValueKind.Number } v && v.TryGetInt64(out var n) ? n : null;

    internal static bool? Bool(JsonElement e, string path) => At(e, path)?.ValueKind switch
    {
        JsonValueKind.True => true,
        JsonValueKind.False => false,
        _ => null,
    };

    internal static IEnumerable<JsonElement> Items(JsonElement e, string path) =>
        At(e, path) is { ValueKind: JsonValueKind.Array } a ? a.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.Object) : [];

    /// <summary>One field from every entry of a list, joined.</summary>
    internal static string? Names(JsonElement e, string path, string field) =>
        string.Join(", ", Items(e, path).Select(x => Text(x, field)).Where(x => x is not null)) is { Length: > 0 } s ? s : null;

    /// <summary>List of simple values ("dns_domains", "services"), joined.</summary>
    internal static string? Strings(JsonElement e, string path) =>
        At(e, path) is { ValueKind: JsonValueKind.Array } a
        && string.Join(", ", a.EnumerateArray().Where(x => x.ValueKind is JsonValueKind.String or JsonValueKind.Number)
            .Select(x => x.ValueKind == JsonValueKind.String ? Clean(x.GetString()) : x.GetRawText()).Where(x => x is not null)) is { Length: > 0 } s
            ? s
            : null;

    internal static string? Clean(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        var t = new string(text.Trim().Select(ch => char.IsControl(ch) ? ' ' : ch).ToArray());
        return TextLimit.Shorten(t, MaxText);
    }

    internal static string? Size(long? bytes) => bytes is >= 0 ? ProfileReader.Bytes(bytes.Value) : null;

    internal static string? Percent(long? used, long? size) =>
        used is >= 0 && size is > 0 ? ((decimal)used.Value * 100 / size.Value).ToString("0", Texts.Culture) + " %" : null;

    internal static string? Uptime(long? seconds) => seconds is >= 0
        ? (seconds.Value / 86400) is var days && days == 1 ? Tr("1 day") : Tr($"{days.ToString(Inv)} days")
        : null;

    internal static string? Join(string separator, params string?[] parts) =>
        string.Join(separator, parts.Where(p => p is not null)) is { Length: > 0 } s ? s : null;

    internal static string? JoinDistinct(IEnumerable<string?> values) =>
        string.Join(", ", values.Where(v => v is not null).Distinct(StringComparer.OrdinalIgnoreCase)) is { Length: > 0 } s ? s : null;

    internal static JsonObject Row(params (string Key, string? Value)[] fields)
    {
        var row = new JsonObject();
        foreach (var (key, value) in fields)
            if (value is not null) row[key] = value;
        return row;
    }

    internal static void Add(JsonObject data, string key, JsonObject row)
    {
        var list = data[key]!.AsArray();
        if (row.Count > 0 && list.Count < StorageCliParser.MaxRows) list.Add(row);
    }

    internal static void SetText(JsonObject o, string key, string? value)
    {
        if (value is not null) o[key] = value;
    }

    internal static string? Str(JsonNode? node, string key) => node?[key] is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;
}
