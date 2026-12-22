namespace ItDoku.Core;

/// <summary>One truncation rule for all layers: device texts, messages and free texts end after at most
/// <c>max</c> characters with "…", without splitting a character pair (surrogate, e.g. emoji).</summary>
public static class TextLimit
{
    public static string Shorten(string text, int max)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(max, 1);
        if (text.Length <= max) return text;
        // Half a character pair would be invalid UTF-16; Word, Excel and JSON output would replace or reject it.
        var length = char.IsHighSurrogate(text[max - 1]) ? max - 1 : max;
        return text[..length] + "…";
    }

    public static string? ShortenOrNull(string? text, int max) => text is null ? null : Shorten(text, max);
}
