using System.Globalization;
using System.Text.Json.Nodes;

namespace ItDoku.Collectors.Engine;

/// <summary>Wandelt Werte aus CIM/WMI und anderen Quellen in JSON für die Rohdaten.</summary>
public static class JsonConvert
{
    public static JsonNode? ToNode(object? value) => value switch
    {
        null => null,
        JsonNode n => n.DeepClone(),
        string s => JsonValue.Create(s.TrimEnd('\0')),
        bool b => JsonValue.Create(b),
        byte or sbyte or short or ushort or int or uint or long or ulong => JsonValue.Create(Convert.ToDecimal(value, CultureInfo.InvariantCulture)),
        decimal m => JsonValue.Create(m),
        // NaN/Unendlich sind in JSON nicht darstellbar und würden das Speichern der Rohdaten verhindern.
        double d when !double.IsFinite(d) => null,
        float f when !float.IsFinite(f) => null,
        double d => JsonValue.Create(d),
        // Über die kürzeste Textform, sonst wird 0.1f zu 0.100000001…
        float f => JsonValue.Create(decimal.Parse(f.ToString("R", CultureInfo.InvariantCulture), NumberStyles.Float, CultureInfo.InvariantCulture)),
        DateTime or DateTimeOffset => ToTime(value) is { } time ? JsonValue.Create(time) : null,
        TimeSpan ts => JsonValue.Create(ts.ToString("c", CultureInfo.InvariantCulture)),
        byte[] bytes => JsonValue.Create(Convert.ToHexString(bytes)),
        IReadOnlyDictionary<string, object?> dict => ToObject(dict),
        System.Collections.IEnumerable list => new JsonArray(list.Cast<object?>().Select(ToNode).ToArray()),
        _ => JsonValue.Create(Convert.ToString(value, CultureInfo.InvariantCulture)),
    };

    /// <summary>
    /// Zeitpunkt aus CIM: DateTime ohne Zeitzone gilt als lokale Zeit des Rechners, der die Werte umgewandelt hat.
    /// Fehlende Werte (DateTime.MinValue) ergeben null statt einer Ausnahme bei Zeitzonen östlich von UTC.
    /// </summary>
    public static DateTimeOffset? ToTime(object? value)
    {
        switch (value)
        {
            case DateTimeOffset dto:
                return dto == DateTimeOffset.MinValue || dto == DateTimeOffset.MaxValue ? null : dto;
            case DateTime dt when dt != DateTime.MinValue && dt != DateTime.MaxValue:
                try
                {
                    return new DateTimeOffset(dt.Kind == DateTimeKind.Unspecified ? DateTime.SpecifyKind(dt, DateTimeKind.Local) : dt);
                }
                catch (ArgumentOutOfRangeException)
                {
                    return null;
                }
            default:
                return null;
        }
    }

    public static JsonObject ToObject(IReadOnlyDictionary<string, object?> dict, IEnumerable<string>? keep = null)
    {
        var obj = new JsonObject();
        var keys = keep?.ToArray();
        foreach (var (k, v) in dict)
        {
            if (keys is not null && !keys.Contains(k, StringComparer.OrdinalIgnoreCase)) continue;
            obj[k] = ToNode(v);
        }
        return obj;
    }

    public static JsonArray ToArray(IEnumerable<IReadOnlyDictionary<string, object?>> rows, IEnumerable<string>? keep = null)
    {
        var k = keep?.ToArray();
        return new JsonArray(rows.Select(r => (JsonNode?)ToObject(r, k)).ToArray());
    }
}
