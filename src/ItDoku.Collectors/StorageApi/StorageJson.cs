using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using ItDoku.Core;
using ItDoku.Collectors.Snmp;
using ItDoku.Collectors.StorageCli;

namespace ItDoku.Collectors.StorageApi;

/// <summary>
/// JSON-Hilfen der Speicher-API-Leser: nur benannte Felder, Texte gekürzt und ohne Steuerzeichen, Freitexte geschwärzt wie
/// bei den Speicher-CLIs. Gemeinsam für alle Hersteller, damit Kürzen, Schwärzen und Größenangaben überall gleich sind.
/// </summary>
internal static class StorageJson
{
    internal static readonly CultureInfo Inv = CultureInfo.InvariantCulture;

    /// <summary>Höchstlänge eines übernommenen Textes (Kommentare, Ereignisse).</summary>
    internal const int MaxText = 500;

    /// <summary>Wert unter einem Punkt-Pfad („space.block_storage.size“) durch Objekte hindurch; null, wenn ein Teil fehlt.</summary>
    internal static JsonElement? At(JsonElement e, string path)
    {
        foreach (var part in path.Split('.'))
        {
            if (e.ValueKind != JsonValueKind.Object || !e.TryGetProperty(part, out e)) return null;
        }
        return e;
    }

    /// <summary>Text, Zahl oder Wahrheitswert als Text (gekürzt); Objekte und Listen nie.</summary>
    internal static string? Text(JsonElement e, string path) => At(e, path) is { } v ? v.ValueKind switch
    {
        JsonValueKind.String => Clean(v.GetString()),
        JsonValueKind.Number => v.GetRawText(),
        JsonValueKind.True => "true",
        JsonValueKind.False => "false",
        _ => null,
    } : null;

    /// <summary>Freitext geschwärzt wie die Kommentare der Firewalls (auch „Kennwort Sommer2024“ ohne Trennzeichen); geschwärzt wird vor dem Kürzen, damit kein halbes Geheimnis stehen bleibt.</summary>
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

    /// <summary>Ein Feld aus jedem Eintrag einer Liste, verbunden.</summary>
    internal static string? Names(JsonElement e, string path, string field) =>
        string.Join(", ", Items(e, path).Select(x => Text(x, field)).Where(x => x is not null)) is { Length: > 0 } s ? s : null;

    /// <summary>Liste einfacher Werte („dns_domains“, „services“), verbunden.</summary>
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
        used is >= 0 && size is > 0 ? ((decimal)used.Value * 100 / size.Value).ToString("0", CultureInfo.GetCultureInfo("de-DE")) + " %" : null;

    internal static string? Uptime(long? seconds) => seconds is >= 0
        ? (seconds.Value / 86400) is var days && days == 1 ? "1 Tag" : $"{days.ToString(Inv)} Tage"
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
