using System.Globalization;
using System.Xml.Linq;

namespace ItDoku.Report;

/// <summary>
/// Karte als draw.io-Datei (unkomprimiertes mxfile, eine Seite je Ansicht) mit denselben Positionen wie im Dokument.
/// Beschriftungen als reiner Text (html=0): Gerätenamen aus dem Kundennetz dürfen in draw.io kein HTML werden.
/// </summary>
internal static class DrawIoWriter
{
    public static string Write(IReadOnlyList<MapDrawing> drawings)
    {
        var file = new XElement("mxfile", new XAttribute("host", "ITDoku"));
        for (var p = 0; p < drawings.Count; p++)
        {
            var d = drawings[p];
            var root = new XElement("root", new XElement("mxCell", new XAttribute("id", "0")),
                new XElement("mxCell", new XAttribute("id", "1"), new XAttribute("parent", "0")));
            var ids = new Dictionary<string, string>(StringComparer.Ordinal);
            for (var i = 0; i < d.Boxes.Count; i++)
            {
                var b = d.Boxes[i];
                var id = ids[b.Id] = $"n{i + 1}";
                var (fill, stroke) = MapSvg.Colors(b.Kind);
                var label = string.Join("\n", new[] { b.Label, b.Detail, b.StpRoot ? "STP-Root" : null, b.Endpoints > 0 ? $"{b.Endpoints} Endgeräte" : null }
                    .Where(t => t is not null));
                var style = $"rounded=1;whiteSpace=wrap;html=0;align=left;verticalAlign=top;spacingLeft=6;fontSize=11;fillColor={fill};strokeColor={stroke};"
                            + (b.Kind == MapNodeKind.Unread ? "dashed=1;" : "") + (b.StpRoot ? "strokeWidth=2.5;" : "");
                root.Add(new XElement("UserObject", new XAttribute("id", id), new XAttribute("label", Clean(label)), new XAttribute("tooltip", Tip(b.Tooltip)),
                    new XElement("mxCell", new XAttribute("style", style), new XAttribute("vertex", "1"), new XAttribute("parent", "1"),
                        Geometry(b.X, b.Y, b.W, b.H))));
            }
            for (var i = 0; i < d.Lines.Count; i++)
            {
                var l = d.Lines[i];
                var color = l.Blocked ? MapSvg.BlockedColor : l.Derived ? MapSvg.DerivedColor : MapSvg.LinkColor;
                var style = $"endArrow=none;html=0;strokeColor={color};strokeWidth={(l.Count > 1 ? 3 : 1.5).ToString(CultureInfo.InvariantCulture)};"
                            + (l.Blocked ? "dashed=1;dashPattern=2 4;" : l.Derived ? "dashed=1;dashPattern=6 4;" : "");
                root.Add(new XElement("UserObject", new XAttribute("id", $"e{i + 1}"), new XAttribute("label", MapSvg.LineLabel(l) ?? ""),
                    new XAttribute("tooltip", Tip(l.Tooltip)),
                    new XElement("mxCell", new XAttribute("style", style), new XAttribute("edge", "1"), new XAttribute("parent", "1"),
                        new XAttribute("source", ids[l.A]), new XAttribute("target", ids[l.B]),
                        new XElement("mxGeometry", new XAttribute("relative", "1"), new XAttribute("as", "geometry")))));
            }
            if (d.LooseTop is { } top)
                root.Add(new XElement("mxCell", new XAttribute("id", "loose"), new XAttribute("value", "Ohne erkannte Verbindung"),
                    new XAttribute("style", "text;html=0;align=left;fontColor=#59636e;"), new XAttribute("vertex", "1"), new XAttribute("parent", "1"),
                    Geometry(20, top, 300, 24)));
            file.Add(new XElement("diagram", new XAttribute("id", $"page{p + 1}"), new XAttribute("name", Clean(d.Title)),
                new XElement("mxGraphModel", new XAttribute("grid", "1"), new XAttribute("gridSize", "10"), new XAttribute("page", "0"), root)));
        }
        return new XDocument(new XDeclaration("1.0", "utf-8", null), file).ToString();
    }

    private static XElement Geometry(double x, double y, double w, double h) => new("mxGeometry",
        new XAttribute("x", F(x)), new XAttribute("y", F(y)), new XAttribute("width", F(w)), new XAttribute("height", F(h)), new XAttribute("as", "geometry"));

    private static string F(double v) => Math.Round(v, 1).ToString("0.#", CultureInfo.InvariantCulture);

    /// <summary>XDocument maskiert &lt; &amp; und Anführungszeichen selbst; in XML verbotene Zeichen würfe es als Fehler.</summary>
    private static string Clean(string text) => string.Concat(MapSvg.XmlPieces(text).Where(p => p != "\t"));

    /// <summary>
    /// draw.io zeigt Tooltips wahrscheinlich als HTML an (unabhängig von html=0 der Beschriftung). Fremde Texte bekommen
    /// deshalb keine spitzen Klammern: Aus „&lt;b&gt;“ wird „‹b›“, nie ein Element.
    /// </summary>
    internal static string Tip(string text) => Clean(text).Replace('<', '‹').Replace('>', '›');
}
