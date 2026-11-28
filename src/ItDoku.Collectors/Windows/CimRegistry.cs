using ItDoku.Transports.Windows;

namespace ItDoku.Collectors.Windows;

/// <summary>
/// Registry des Zielsystems lesen (HKLM) über StdRegProv. Nur die lesenden Methoden, die SafeCim freigibt.
/// </summary>
internal static class CimRegistry
{
    private const uint Hklm = 0x80000002;

    /// <summary>
    /// StdRegProv liefert Win32-Fehlercodes: 0 = ok, 2 = Schlüssel fehlt; fehlt nur der Wert, kommt je nach
    /// Windows-Version 1 oder 2. Hat der Wert einen anderen Typ als erfragt (z. B. ein Installer schreibt
    /// DisplayVersion als DWORD), kommt WBEM_E_TYPE_MISMATCH: für die Doku „kein verwertbarer Wert“, kein Fehler.
    /// Alles andere (z. B. 5 = Zugriff verweigert) ist ein echter Fehler.
    /// </summary>
    private static bool IsMissing(uint rc) => rc is 1 or 2 or TypeMismatch;

    private const uint TypeMismatch = 0x80041005;

    private const uint KeyNotFound = 2;

    public static IReadOnlyDictionary<string, object?> Call(ICimReader cim, string method, string key, string? value)
    {
        var args = new Dictionary<string, object> { ["hDefKey"] = Hklm, ["sSubKeyName"] = key };
        if (value is not null) args["sValueName"] = value;
        return cim.InvokeReadMethod(@"root\default", "StdRegProv", method, args);
    }

    /// <summary>Ein Aufruf ohne Rückgabewert ist ein Fehler, kein „ok“.</summary>
    public static uint ReturnValue(IReadOnlyDictionary<string, object?> result, string key) =>
        result.GetValueOrDefault("ReturnValue") is { } rc
            ? Convert.ToUInt32(rc)
            : throw new InvalidOperationException($"Registry {key}: Antwort ohne Rückgabewert");

    /// <summary>Wert lesen; null, wenn Schlüssel oder Wert fehlt. Andere Fehler werfen (sonst stünde „nicht gesetzt“ im Bericht).</summary>
    private static object? Value(ICimReader cim, string method, string key, string value, string field)
    {
        var result = Call(cim, method, key, value);
        var rc = ReturnValue(result, key);
        if (IsMissing(rc)) return null;
        if (rc != 0) throw new InvalidOperationException($"Registry {key} [{value}] nicht lesbar (Fehler {rc})");
        return result.GetValueOrDefault(field);
    }

    public static string? String(ICimReader cim, string key, string value) =>
        Value(cim, "GetStringValue", key, value, "sValue") as string;

    public static uint? Dword(ICimReader cim, string key, string value) =>
        Value(cim, "GetDWORDValue", key, value, "uValue") is { } v ? Convert.ToUInt32(v) : null;

    public static byte[]? Binary(ICimReader cim, string key, string value) =>
        Value(cim, "GetBinaryValue", key, value, "uValue") switch
        {
            byte[] bytes => bytes,
            // Werte außerhalb 0–255 lösen eine OverflowException aus: ein kaputter Wert, kein stilles Abschneiden.
            object?[] items => items.Select(i => Convert.ToByte(i)).ToArray(),
            _ => null,
        };

    public static IReadOnlyList<string>? MultiString(ICimReader cim, string key, string value) =>
        Value(cim, "GetMultiStringValue", key, value, "sValue") is object?[] items ? items.OfType<string>().ToArray() : null;

    /// <summary>Gibt es den Schlüssel? „Zugriff verweigert“ wirft, statt still „nein“ zu melden.</summary>
    public static bool KeyExists(ICimReader cim, string key) => SubKeys(cim, key) is not null;

    /// <summary>Unterschlüssel; null, wenn der Schlüssel fehlt. Andere Fehler werfen.</summary>
    public static IReadOnlyList<string>? SubKeys(ICimReader cim, string key) => Names(cim, "EnumKey", key);

    /// <summary>Wertnamen eines Schlüssels; null, wenn der Schlüssel fehlt.</summary>
    public static IReadOnlyList<string>? ValueNames(ICimReader cim, string key) => Names(cim, "EnumValues", key);

    private static IReadOnlyList<string>? Names(ICimReader cim, string method, string key)
    {
        var result = Call(cim, method, key, null);
        var rc = ReturnValue(result, key);
        if (rc == KeyNotFound) return null;
        if (rc != 0) throw new InvalidOperationException($"Registry {key} nicht lesbar (Fehler {rc})");
        return result.GetValueOrDefault("sNames") is object?[] names ? names.OfType<string>().ToArray() : [];
    }
}
