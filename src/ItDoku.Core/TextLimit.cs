namespace ItDoku.Core;

/// <summary>Eine Kürzregel für alle Schichten: Gerätetexte, Meldungen und Freitexte enden nach höchstens
/// <c>max</c> Zeichen mit „…“, ohne ein Zeichenpaar (Surrogat, z. B. Emoji) zu trennen.</summary>
public static class TextLimit
{
    public static string Shorten(string text, int max)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(max, 1);
        if (text.Length <= max) return text;
        // Ein halbes Zeichenpaar wäre ungültiges UTF-16; Word, Excel und JSON-Ausgabe würden es ersetzen oder ablehnen.
        var length = char.IsHighSurrogate(text[max - 1]) ? max - 1 : max;
        return text[..length] + "…";
    }

    public static string? ShortenOrNull(string? text, int max) => text is null ? null : Shorten(text, max);
}
