using ItDoku.Transports.Windows;

namespace ItDoku.Collectors.Windows;

/// <summary>
/// Read the target system's registry (HKLM) via StdRegProv. Only the read methods that SafeCim permits.
/// </summary>
internal static class CimRegistry
{
    private const uint Hklm = 0x80000002;

    /// <summary>
    /// StdRegProv returns Win32 error codes: 0 = ok, 2 = key missing; if only the value is missing, 1 or 2 comes depending on
    /// the Windows version. If the value has a different type than requested (e.g. an installer writes DisplayVersion as
    /// DWORD), WBEM_E_TYPE_MISMATCH comes: for the documentation "no usable value", not an error. Everything else (e.g. 5 =
    /// access denied) is a real error.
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

    /// <summary>A call without a return value is an error, not "ok".</summary>
    public static uint ReturnValue(IReadOnlyDictionary<string, object?> result, string key) =>
        result.GetValueOrDefault("ReturnValue") is { } rc
            ? Convert.ToUInt32(rc)
            : throw new InvalidOperationException(Tr($"Registry {key}: response without return value"));

    /// <summary>Read value; null if key or value is missing. Other errors throw (otherwise the report would say "not
    /// set").</summary>
    private static object? Value(ICimReader cim, string method, string key, string value, string field)
    {
        var result = Call(cim, method, key, value);
        var rc = ReturnValue(result, key);
        if (IsMissing(rc)) return null;
        if (rc != 0) throw new InvalidOperationException(Tr($"Registry {key} [{value}] not readable (error {rc})"));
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
            // Values outside 0–255 raise an OverflowException: a broken value, no silent truncation.
            object?[] items => items.Select(i => Convert.ToByte(i)).ToArray(),
            _ => null,
        };

    public static IReadOnlyList<string>? MultiString(ICimReader cim, string key, string value) =>
        Value(cim, "GetMultiStringValue", key, value, "sValue") is object?[] items ? items.OfType<string>().ToArray() : null;

    /// <summary>Does the key exist? "Access denied" throws instead of silently reporting "no".</summary>
    public static bool KeyExists(ICimReader cim, string key) => SubKeys(cim, key) is not null;

    /// <summary>Subkeys; null if the key is missing. Other errors throw.</summary>
    public static IReadOnlyList<string>? SubKeys(ICimReader cim, string key) => Names(cim, "EnumKey", key);

    /// <summary>Value names of a key; null if the key is missing.</summary>
    public static IReadOnlyList<string>? ValueNames(ICimReader cim, string key) => Names(cim, "EnumValues", key);

    private static IReadOnlyList<string>? Names(ICimReader cim, string method, string key)
    {
        var result = Call(cim, method, key, null);
        var rc = ReturnValue(result, key);
        if (rc == KeyNotFound) return null;
        if (rc != 0) throw new InvalidOperationException(Tr($"Registry {key} not readable (error {rc})"));
        return result.GetValueOrDefault("sNames") is object?[] names ? names.OfType<string>().ToArray() : [];
    }
}
