using System.Net;
using System.Text;

namespace ItDoku.Report;

/// <summary>
/// Eine einzelne, vollständig eigenständige HTML-Datei (keine externen Ressourcen, kein Skript
/// aus dem Netz). Zum Ansehen und Durchsuchen für den Techniker.
/// </summary>
public static class HtmlRenderer
{
    private const string Css = """
        :root { --fg:#1f2328; --muted:#59636e; --line:#d1d9e0; --head:#f6f8fa; --accent:#0b5cad; }
        * { box-sizing: border-box; }
        body { font: 14px/1.5 "Segoe UI", system-ui, sans-serif; color: var(--fg); margin: 0; }
        header { padding: 24px 32px; border-bottom: 1px solid var(--line); }
        header h1 { margin: 0 0 4px; font-size: 24px; }
        header p { margin: 0; color: var(--muted); }
        .layout { display: grid; grid-template-columns: 260px 1fr; }
        nav { position: sticky; top: 0; align-self: start; max-height: 100vh; overflow: auto; padding: 16px 16px 32px 32px; border-right: 1px solid var(--line); font-size: 13px; }
        nav ul { list-style: none; padding-left: 12px; margin: 0; }
        nav > ul { padding-left: 0; }
        nav a { color: var(--fg); text-decoration: none; display: block; padding: 2px 0; }
        nav a:hover { color: var(--accent); }
        main { padding: 8px 32px 64px; max-width: 1200px; }
        h2 { margin-top: 40px; padding-bottom: 4px; border-bottom: 2px solid var(--fg); }
        h3 { margin-top: 32px; }
        h4 { margin: 20px 0 6px; color: var(--muted); }
        table { border-collapse: collapse; width: 100%; margin: 8px 0 16px; font-size: 13px; }
        th, td { border: 1px solid var(--line); padding: 4px 8px; text-align: left; vertical-align: top; }
        th { background: var(--head); }
        table.kv th { width: 220px; font-weight: 600; }
        caption { text-align: left; color: var(--muted); padding: 4px 0; }
        p.note { color: var(--muted); font-size: 13px; }
        @media print { nav { display: none; } .layout { display: block; } main { padding: 0; } }
        """;

    public static string Render(DocumentModel doc)
    {
        var sb = new StringBuilder();
        sb.Append("<!DOCTYPE html><html lang=\"de\"><head><meta charset=\"utf-8\">");
        sb.Append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">");
        // Keine Verbindungen nach außen: alles ist eingebettet; CSP verbietet Nachladen.
        sb.Append("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:\">");
        sb.Append($"<title>{E(doc.Title)}</title><style>{Css}</style></head><body>");
        sb.Append($"<header><h1>{E(doc.Title)}</h1><p>Stand {doc.Date.ToLocalTime():dd.MM.yyyy HH:mm}</p></header>");
        sb.Append("<div class=\"layout\"><nav><ul>");
        var id = 0;
        var ids = new Dictionary<Section, string>();
        foreach (var s in doc.Sections) Toc(sb, s, ids, ref id);
        sb.Append("</ul></nav><main>");
        foreach (var s in doc.Sections) RenderSection(sb, s, 2, ids);
        sb.Append("</main></div></body></html>");
        return sb.ToString();
    }

    private static void Toc(StringBuilder sb, Section s, Dictionary<Section, string> ids, ref int id)
    {
        var anchor = $"s{++id}";
        ids[s] = anchor;
        sb.Append($"<li><a href=\"#{anchor}\">{E(s.Title)}</a>");
        // Nur zwei Ebenen im Inhaltsverzeichnis; tiefere Abschnitte bekommen trotzdem Anker.
        if (s.Subsections.Count > 0)
        {
            sb.Append("<ul>");
            foreach (var sub in s.Subsections)
            {
                var subAnchor = $"s{++id}";
                ids[sub] = subAnchor;
                sb.Append($"<li><a href=\"#{subAnchor}\">{E(sub.Title)}</a></li>");
                foreach (var deeper in sub.Subsections) ids[deeper] = $"s{++id}";
            }
            sb.Append("</ul>");
        }
        sb.Append("</li>");
    }

    private static void RenderSection(StringBuilder sb, Section s, int level, Dictionary<Section, string> ids)
    {
        var h = Math.Min(level, 6);
        sb.Append($"<section><h{h} id=\"{ids.GetValueOrDefault(s)}\">{E(s.Title)}</h{h}>");
        foreach (var b in s.Blocks)
        {
            switch (b)
            {
                case ParagraphBlock p:
                    sb.Append(p.IsNote ? $"<p class=\"note\">{E(p.Text)}</p>" : $"<p>{E(p.Text)}</p>");
                    break;
                case TableBlock t:
                    RenderTable(sb, t);
                    break;
            }
        }
        foreach (var sub in s.Subsections) RenderSection(sb, sub, level + 1, ids);
        sb.Append("</section>");
    }

    private static void RenderTable(StringBuilder sb, TableBlock t)
    {
        sb.Append(t.IsKeyValue ? "<table class=\"kv\">" : "<table>");
        if (t.Caption is not null) sb.Append($"<caption>{E(t.Caption)}</caption>");
        if (t.Header is not null)
        {
            sb.Append("<thead><tr>");
            foreach (var h in t.Header) sb.Append($"<th>{E(h)}</th>");
            sb.Append("</tr></thead>");
        }
        sb.Append("<tbody>");
        foreach (var row in t.Rows)
        {
            sb.Append("<tr>");
            for (var i = 0; i < row.Count; i++)
                sb.Append(t.IsKeyValue && i == 0 ? $"<th>{E(row[i])}</th>" : $"<td>{E(row[i])}</td>");
            sb.Append("</tr>");
        }
        sb.Append("</tbody></table>");
    }

    private static string E(string? s) => WebUtility.HtmlEncode(s ?? "");
}
