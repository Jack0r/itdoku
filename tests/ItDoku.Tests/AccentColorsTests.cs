using System.Globalization;
using ItDoku.Report;

namespace ItDoku.Tests;

/// <summary>Farben des Dokuments aus der Akzentfarbe: ohne Farbe bitgleich wie bisher, sonst lesbar auf Weiß im selben Farbton.</summary>
public sealed class AccentColorsTests
{
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("xyz")]
    [InlineData("#12345")]
    [InlineData("# 1F386")]
    public void Without_a_valid_color_the_previous_colors_stay_exactly(string? color)
    {
        var c = AccentColors.From(color);
        Assert.Equal("1F3864", c.Title);
        Assert.Equal("2F5496", c.Heading);
        Assert.Equal("F2F2F2", c.TableHead);
        Assert.Equal("0B5CAD", c.HtmlAccent);
        Assert.False(c.Custom);
        Assert.Equal(AccentColors.Default, c);
        Assert.Null(AccentColors.AdjustmentNote(color));
    }

    [Fact]
    public void Default_style_uses_default_colors()
    {
        Assert.Equal(AccentColors.Default, DocumentStyle.Default.Colors);
        Assert.True(DocumentStyle.Default.Company.IsEmpty);
        Assert.Null(DocumentStyle.Default.CompanyLogo);
        // Je Aufruf neu: Eine Änderung an einem Dokument färbt nie auf den Standard ab.
        Assert.NotSame(DocumentStyle.Default, DocumentStyle.Default);
        DocumentStyle.Default.Company.Name = "ZZZ QA";
        Assert.Null(DocumentStyle.Default.Company.Name);
    }

    [Theory]
    [InlineData("#1F3864")]
    [InlineData("1f3864")]
    [InlineData(" #1f3864 ")]
    public void A_dark_enough_color_stays_as_entered(string color)
    {
        var c = AccentColors.From(color);
        Assert.True(c.Custom);
        Assert.Equal("1F3864", c.Title);
        Assert.Equal("1F3864", c.Heading);
        Assert.Equal("1F3864", c.HtmlAccent);
        // 88 % Weiß: 31 + 224·0,88 = 228 (E4), 56 + 199·0,88 = 231 (E7), 100 + 155·0,88 = 236 (EC).
        Assert.Equal("E4E7EC", c.TableHead);
        Assert.Null(AccentColors.AdjustmentNote(color));
        // Gegenprobe: dieselbe Farbe ist nicht der Standard (Überschrift 2 wird ebenfalls die Akzentfarbe).
        Assert.NotEqual(AccentColors.Default, c);
    }

    [Fact]
    public void Contrast_on_white_follows_wcag()
    {
        Assert.Equal(1.0, AccentColors.ContrastOnWhite("FFFFFF"), 6);
        Assert.Equal(21.0, AccentColors.ContrastOnWhite("000000"), 6);
        // Bekannter Wert: #767676 ist das hellste Grau mit 4,5 : 1 auf Weiß, #777777 knapp darunter.
        Assert.True(AccentColors.ContrastOnWhite("767676") >= 4.5);
        Assert.True(AccentColors.ContrastOnWhite("777777") < 4.5);
    }

    [Theory]
    [InlineData("#FFCC00")]
    [InlineData("#E3007A")]
    [InlineData("#00FF00")]
    [InlineData("#00FFFF")]
    [InlineData("#FF0000")]
    [InlineData("#FFFF00")]
    [InlineData("#87CEEB")]
    [InlineData("#808080")]
    [InlineData("#FFFFFF")]
    [InlineData("#000000")]
    public void Every_color_becomes_readable_in_the_same_hue_and_only_as_dark_as_needed(string color)
    {
        var input = color[1..];
        var c = AccentColors.From(color);
        Assert.True(c.Custom);
        Assert.Matches("^[0-9A-F]{6}$", c.Title);
        Assert.True(AccentColors.ContrastOnWhite(c.Title) >= AccentColors.MinContrast, $"{c.Title}: {AccentColors.ContrastOnWhite(c.Title)}");
        Assert.Equal(c.Title, c.Heading);
        Assert.Equal(c.Title, c.HtmlAccent);

        if (AccentColors.ContrastOnWhite(input) >= AccentColors.MinContrast)
        {
            Assert.Equal(input, c.Title);
            Assert.Null(AccentColors.AdjustmentNote(color));
            return;
        }
        // Abgedunkelt: Hinweis nennt die neue Farbe; Farbton bleibt (Grau bleibt Grau), Helligkeit sinkt.
        Assert.Contains("#" + c.Title, AccentColors.AdjustmentNote(color), StringComparison.Ordinal);
        var (hIn, sIn, lIn) = Hsl(input);
        var (hOut, sOut, lOut) = Hsl(c.Title);
        Assert.True(lOut < lIn);
        if (sIn == 0) Assert.Equal(0, sOut, 6);
        else Assert.True(HueDistance(hIn, hOut) <= 3, $"Farbton {hIn:0.0}° -> {hOut:0.0}° ({c.Title})");
        // So wenig dunkler wie nötig: knapp über der Grenze, nicht weit darüber.
        Assert.True(AccentColors.ContrastOnWhite(c.Title) < 5.0, $"{c.Title}: {AccentColors.ContrastOnWhite(c.Title)}");
    }

    [Fact]
    public void Fixed_results_for_known_colors()
    {
        // Golden Master: ändert sich die Regel bewusst, hier neu festschreiben.
        Assert.Equal(new AccentColors("1F3864", "1F3864", "E4E7EC", "1F3864", true), AccentColors.From("#1F3864"));
        Assert.Equal([FfCc00, White, E3007A], new[] { "#FFCC00", "#FFFFFF", "#E3007A" }.Select(c => AccentColors.From(c).Title).ToArray());
        Assert.Equal(new AccentColors(FfCc00, FfCc00, Tint(FfCc00), FfCc00, true), AccentColors.From("#FFCC00"));
        Assert.Equal(new AccentColors(White, White, Tint(White), White, true), AccentColors.From("#FFFFFF"));
        Assert.Equal(new AccentColors(E3007A, E3007A, Tint(E3007A), E3007A, true), AccentColors.From("#E3007A"));
    }

    // Festgeschriebene Ergebnisse (siehe Fixed_results_for_known_colors).
    private const string FfCc00 = "8F7200";
    private const string White = "757575";
    private const string E3007A = "E3007A";

    [Fact]
    public void AdjustmentNote_names_the_new_color_in_german()
    {
        var note = AccentColors.AdjustmentNote("#FFCC00");
        Assert.NotNull(note);
        Assert.Contains("4,5 : 1", note, StringComparison.Ordinal);
        Assert.StartsWith("Für die Lesbarkeit auf Weiß abgedunkelt auf #", note, StringComparison.Ordinal);
        // Gegenprobe: eine lesbare Farbe braucht keinen Hinweis.
        Assert.Null(AccentColors.AdjustmentNote("#000000"));
    }

    // ---------- Hilfen (unabhängig vom Code unter Test) ----------

    private static string Tint(string rgb)
    {
        int Mix(int i) => (int)Math.Round(int.Parse(rgb.Substring(i, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture) * 0.12 + 255 * 0.88);
        return $"{Mix(0):X2}{Mix(2):X2}{Mix(4):X2}";
    }

    private static double HueDistance(double a, double b)
    {
        var d = Math.Abs(a - b) % 360;
        return d > 180 ? 360 - d : d;
    }

    /// <summary>Farbton in Grad, Sättigung und Helligkeit 0..1.</summary>
    private static (double H, double S, double L) Hsl(string rgb)
    {
        double C(int i) => int.Parse(rgb.Substring(i, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture) / 255.0;
        double r = C(0), g = C(2), b = C(4);
        double max = Math.Max(r, Math.Max(g, b)), min = Math.Min(r, Math.Min(g, b)), l = (max + min) / 2, d = max - min;
        if (d == 0) return (0, 0, l);
        var s = d / (1 - Math.Abs(2 * l - 1));
        double h = max == r ? 60 * (((g - b) / d) % 6) : max == g ? 60 * ((b - r) / d + 2) : 60 * ((r - g) / d + 4);
        return (h < 0 ? h + 360 : h, s, l);
    }
}
