using System.Collections.Concurrent;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;

namespace ItDoku.Core;

/// <summary>Language of the user interface, the documents and the texts in the raw data of a run.</summary>
public enum Language { English, German }

/// <summary>
/// Translated texts. The English text in the code is the key; other languages live in one embedded file per language
/// (Languages/de.json). A missing entry falls back to English, and a test makes sure that no entry is missing.
/// </summary>
/// <remarks>
/// Look texts up where they are used. A text in a constant or static field would freeze the language of the first access;
/// tables that hold texts go through <see cref="PerLanguage{T}"/>.
/// </remarks>
public static class Texts
{
    private static readonly CultureInfo EnglishCulture = CultureInfo.GetCultureInfo("en-US");
    private static readonly CultureInfo GermanCulture = CultureInfo.GetCultureInfo("de-DE");
    private static readonly Lazy<IReadOnlyDictionary<string, string>> German = new(() => Load("de"));

    // Scoped per async flow: a document of an older run is written in the language of that run while the UI keeps its own.
    private static readonly AsyncLocal<Language?> Scoped = new();
    private static volatile Language _default = Language.English;

    public static Language Current => Scoped.Value ?? _default;

    /// <summary>Number formats of the current language (independent of the Windows settings of the computer).</summary>
    public static CultureInfo Culture => Current == Language.German ? GermanCulture : EnglishCulture;

    /// <summary>Percent value in the notation of the language: "88%" or "88 %".</summary>
    public static string Percent(decimal value) => value.ToString("0", Culture) + (Current == Language.German ? " %" : "%");

    /// <summary>English dates are written year first: 03/04/2026 would be read differently in the US and the UK.</summary>
    public static string DateFormat => Current == Language.German ? "dd.MM.yyyy" : "yyyy-MM-dd";

    public static string DateTimeFormat => DateFormat + " HH:mm";

    /// <summary>Language of the process; not taken from Windows, so that a run looks the same on every computer.</summary>
    public static void SetDefault(Language language) => _default = language;

    /// <summary>Uses a language for the current async flow until the result is disposed.</summary>
    public static IDisposable Use(Language language)
    {
        var scope = new Scope(Scoped.Value);
        Scoped.Value = language;
        return scope;
    }

    /// <summary>"en" or "de"; null for anything else.</summary>
    public static Language? Parse(string? code) => code?.ToLowerInvariant() switch
    {
        "en" => Language.English,
        "de" => Language.German,
        _ => null,
    };

    public static string Tr(string english) => Find(english) ?? english;

    /// <summary>Text with values: Tr($"{count} devices read") looks up "{0} devices read".</summary>
    // Preferred over Tr(string): the compiler would otherwise join an interpolated string of constants into one text, which has
    // no entry in the language file.
    [OverloadResolutionPriority(1)]
    public static string Tr(TextHandler text) => text.Format();

    /// <summary>All entries of a language file (for the completeness test).</summary>
    public static IReadOnlyDictionary<string, string> Entries(Language language) =>
        language == Language.German ? German.Value : new Dictionary<string, string>();

    internal static string? Find(string english) =>
        Current == Language.German && German.Value.TryGetValue(english, out var text) ? text : null;

    private static Dictionary<string, string> Load(string code)
    {
        using var stream = typeof(Texts).Assembly.GetManifestResourceStream($"ItDoku.Core.Languages.{code}.json")
                           ?? throw new InvalidOperationException($"Language file {code}.json is missing in the program.");
        return JsonSerializer.Deserialize<Dictionary<string, string>>(stream) ?? [];
    }

    private sealed class Scope(Language? previous) : IDisposable
    {
        public void Dispose() => Scoped.Value = previous;
    }
}

/// <summary>Collects an interpolated string as template and values, so that the template can be looked up.</summary>
[InterpolatedStringHandler]
public readonly struct TextHandler
{
    private readonly StringBuilder _template;
    private readonly List<object?> _values;

    public TextHandler(int literalLength, int formattedCount)
    {
        _template = new StringBuilder(literalLength + formattedCount * 3);
        _values = new List<object?>(formattedCount);
    }

    public void AppendLiteral(string text) => _template.Append(text.Replace("{", "{{").Replace("}", "}}"));

    public void AppendFormatted<T>(T value) => Append(value, 0, null);

    public void AppendFormatted<T>(T value, string? format) => Append(value, 0, format);

    public void AppendFormatted<T>(T value, int alignment) => Append(value, alignment, null);

    public void AppendFormatted<T>(T value, int alignment, string? format) => Append(value, alignment, format);

    private void Append(object? value, int alignment, string? format)
    {
        _template.Append('{').Append(_values.Count).Append('}');
        var text = value is IFormattable f ? f.ToString(format, Texts.Culture) : value?.ToString() ?? "";
        _values.Add(alignment < 0 ? text.PadRight(-alignment) : text.PadLeft(alignment));
    }

    internal string Format()
    {
        var template = _template.ToString();
        return string.Format(CultureInfo.InvariantCulture, Texts.Find(template) ?? template, _values.ToArray());
    }
}

/// <summary>A table that contains translated texts, built once per language.</summary>
public sealed class PerLanguage<T>(Func<T> create)
{
    private readonly ConcurrentDictionary<Language, Lazy<T>> _values = new();

    // Built in the language of the key, even if another thread changes the default in between.
    public T Value => _values.GetOrAdd(Texts.Current, language => new Lazy<T>(() =>
    {
        using var _ = Texts.Use(language);
        return create();
    })).Value;
}
