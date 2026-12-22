using System.Globalization;
using System.Text;
using System.Xml;

namespace ItDoku.Report;

/// <summary>
/// Draws the map as a self-contained SVG (for HTML and Word). Only presentation attributes, no CSS and no script in the SVG
/// itself: otherwise Word does not show parts of it. All texts come from devices in the customer network (every device reports
/// its LLDP name itself) and are therefore escaped.
/// </summary>
internal static class MapSvg
{
    private const int LabelChars = 24;
    private const int DetailChars = 30;

    internal static (string Fill, string Stroke) Colors(MapNodeKind kind) => kind switch
    {
        MapNodeKind.Network => ("#dbeafe", "#1d4ed8"),
        MapNodeKind.Server => ("#dcfce7", "#15803d"),
        MapNodeKind.Hypervisor => ("#ede9fe", "#6d28d9"),
        MapNodeKind.Storage => ("#fef3c7", "#b45309"),
        MapNodeKind.Ups => ("#fee2e2", "#b91c1c"),
        MapNodeKind.Subnet => ("#ccfbf1", "#0f766e"),
        MapNodeKind.Unread => ("#f3f4f6", "#6b7280"),
        _ => throw new ArgumentOutOfRangeException(nameof(kind), kind, null),
    };

    internal const string LinkColor = "#374151";
    internal const string DerivedColor = "#6b7280";
    internal const string BlockedColor = "#dc2626";

    /// <param name="link">Section key → jump target (HTML only); without it no links.</param>
    public static string Render(MapDrawing d, Func<string, string?>? link = null)
    {
        var sb = new StringBuilder();
        sb.Append(CultureInfo.InvariantCulture, $"<svg xmlns=\"http://www.w3.org/2000/svg\" class=\"netmap\" viewBox=\"0 0 {N(d.Width)} {N(d.Height)}\" ");
        sb.Append(CultureInfo.InvariantCulture, $"width=\"{N(d.Width)}\" height=\"{N(d.Height)}\" font-family=\"Segoe UI, Arial, sans-serif\" role=\"img\" aria-label=\"{E(d.Title)}\">");
        sb.Append(CultureInfo.InvariantCulture, $"<title>{E(d.Title)}</title><rect x=\"0\" y=\"0\" width=\"{N(d.Width)}\" height=\"{N(d.Height)}\" fill=\"#ffffff\"/>");

        foreach (var l in d.Lines)
        {
            var cls = "link" + (l.Derived ? " derived" : "") + (l.ToUnread ? " unread" : "") + (l.Blocked ? " blocked" : "");
            var color = l.Blocked ? BlockedColor : l.Derived ? DerivedColor : LinkColor;
            var dash = l.Blocked ? " stroke-dasharray=\"2 4\"" : l.Derived ? " stroke-dasharray=\"6 4\"" : "";
            sb.Append($"<g class=\"{cls}\" data-a=\"{E(l.A)}\" data-b=\"{E(l.B)}\"><title>{E(l.Tooltip)}</title>");
            sb.Append(CultureInfo.InvariantCulture,
                $"<line x1=\"{N(l.X1)}\" y1=\"{N(l.Y1)}\" x2=\"{N(l.X2)}\" y2=\"{N(l.Y2)}\" stroke=\"{color}\" stroke-width=\"{(l.Count > 1 ? "3" : "1.5")}\"{dash}/>");
            if (LineLabel(l) is { } label)
                sb.Append(CultureInfo.InvariantCulture,
                    $"<text x=\"{N((l.X1 + l.X2) / 2 + 4)}\" y=\"{N((l.Y1 + l.Y2) / 2 - 2)}\" font-size=\"10\" fill=\"{color}\">{E(label)}</text>");
            sb.Append("</g>");
        }

        if (d.LooseTop is { } top)
            sb.Append(CultureInfo.InvariantCulture,
                $"<text x=\"20\" y=\"{N(top + 16)}\" font-size=\"12\" fill=\"#59636e\">{E(d.LooseTitle)}</text>");

        foreach (var b in d.Boxes)
        {
            var (fill, stroke) = Colors(b.Kind);
            var unread = b.Kind == MapNodeKind.Unread;
            var href = b.Key is null ? null : link?.Invoke(b.Key);
            sb.Append($"<g class=\"node{(unread ? " unread" : "")}\" data-id=\"{E(b.Id)}\"{(href is null ? "" : $" data-href=\"{E(href)}\"")}>");
            sb.Append($"<title>{E(b.Tooltip)}</title>");
            sb.Append(CultureInfo.InvariantCulture,
                $"<rect x=\"{N(b.X)}\" y=\"{N(b.Y)}\" width=\"{N(b.W)}\" height=\"{N(b.H)}\" rx=\"6\" fill=\"{fill}\" stroke=\"{stroke}\" stroke-width=\"{(b.StpRoot ? "2.5" : "1.2")}\"{(unread ? " stroke-dasharray=\"4 3\"" : "")}/>");
            var y = b.Y + 20;
            sb.Append(CultureInfo.InvariantCulture,
                $"<text x=\"{N(b.X + 8)}\" y=\"{N(y)}\" font-size=\"12\" font-weight=\"600\" fill=\"#1f2328\">{E(Cut(b.Label, LabelChars))}</text>");
            if (b.Detail is { } detail)
                sb.Append(CultureInfo.InvariantCulture,
                    $"<text x=\"{N(b.X + 8)}\" y=\"{N(y + 16)}\" font-size=\"10\" fill=\"#59636e\">{E(Cut(detail, DetailChars))}</text>");
            var extra = string.Join(" · ", new[] { b.StpRoot ? Tr("STP root") : null, b.Endpoints > 0 ? Tr($"{b.Endpoints} end devices") : null }.Where(t => t is not null));
            if (extra.Length > 0)
                sb.Append(CultureInfo.InvariantCulture,
                    $"<text x=\"{N(b.X + 8)}\" y=\"{N(y + 31)}\" font-size=\"10\" fill=\"{stroke}\">{E(extra)}</text>");
            sb.Append("</g>");
        }
        sb.Append("</svg>");
        return sb.ToString();
    }

    /// <summary>Number of combined connections, plus how many STP blocks, if not all.</summary>
    internal static string? LineLabel(MapLine l) =>
        (l.Count > 1 ? $"{l.Count}×" : "") + (l.BlockedCount > 0 && !l.Blocked ? Tr($" ({l.BlockedCount} blocked)") : "") is { Length: > 0 } t ? t.Trim() : null;

    /// <summary>Truncates without splitting a character outside the BMP (emoji: two UTF-16 units).</summary>
    internal static string Cut(string text, int max)
    {
        if (text.Length <= max) return text;
        var end = max - 1;
        if (char.IsHighSurrogate(text[end - 1])) end--;
        return text[..end].TrimEnd() + "…";
    }

    private static string N(double v) => Math.Round(v, 1).ToString("0.#", CultureInfo.InvariantCulture);

    /// <summary>For text and attributes; characters that XML does not allow (control characters from foreign devices) are
    /// dropped.</summary>
    internal static string E(string text)
    {
        var sb = new StringBuilder(text.Length);
        foreach (var piece in XmlPieces(text))
            sb.Append(piece switch { "<" => "&lt;", ">" => "&gt;", "&" => "&amp;", "\"" => "&quot;", "'" => "&#39;", "\n" => "&#10;", _ => piece });
        return sb.ToString();
    }

    /// <summary>
    /// Characters that XML allows (line break and tab yes, other control characters no), emoji as a complete surrogate pair;
    /// lone surrogates are dropped.
    /// </summary>
    internal static IEnumerable<string> XmlPieces(string text)
    {
        for (var i = 0; i < text.Length; i++)
        {
            var ch = text[i];
            if (char.IsHighSurrogate(ch) && i + 1 < text.Length && XmlConvert.IsXmlSurrogatePair(text[i + 1], ch))
            {
                yield return text.Substring(i, 2);
                i++;
            }
            else if (ch is '\n' or '\t' || XmlConvert.IsXmlChar(ch) && !char.IsControl(ch))
                yield return ch.ToString();
        }
    }
}
