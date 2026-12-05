using ItDoku.Core;

namespace ItDoku.Tests;

/// <summary>Die gemeinsame Kürzregel: höchstens max Zeichen plus „…“, nie ein halbes Zeichenpaar.</summary>
public sealed class TextLimitTests
{
    [Fact]
    public void Text_up_to_the_limit_stays_unchanged()
    {
        Assert.Equal("ZZZ QA", TextLimit.Shorten("ZZZ QA", 6));
        Assert.Equal("", TextLimit.Shorten("", 5));
        Assert.Null(TextLimit.ShortenOrNull(null, 5));
    }

    [Fact]
    public void Longer_text_is_cut_with_an_ellipsis()
    {
        Assert.Equal("ZZZ Q…", TextLimit.Shorten("ZZZ QA", 5));
        Assert.Equal("ZZZ Q…", TextLimit.ShortenOrNull("ZZZ QA", 5));
    }

    [Fact]
    public void A_surrogate_pair_at_the_cut_is_never_split()
    {
        // "ab" + Emoji (zwei UTF-16-Zeichen) + "c": Schnitt nach 3 Zeichen läge mitten im Emoji.
        var text = "ab\U0001F600c";
        var cut = TextLimit.Shorten(text, 3);
        Assert.Equal("ab…", cut);
        Assert.DoesNotContain(cut, char.IsSurrogate);
        // Gegenprobe: Bei 4 passt das ganze Emoji hinein und bleibt erhalten.
        Assert.Equal("ab\U0001F600…", TextLimit.Shorten(text, 4));
    }

    [Fact]
    public void A_limit_below_one_is_rejected()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => TextLimit.Shorten("ZZZ QA", 0));
    }
}
