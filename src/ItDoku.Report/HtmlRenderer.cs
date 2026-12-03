using System.Net;
using System.Security.Cryptography;
using System.Text;
using ItDoku.Core.Model;

namespace ItDoku.Report;

/// <summary>
/// Eine einzelne, vollständig eigenständige HTML-Datei (keine externen Ressourcen, kein Skript
/// aus dem Netz). Zum Ansehen und Durchsuchen für den Techniker. Einziges Skript ist das eigene der Netzwerkkarte
/// (Zoomen, Verschieben, Auswahl); die CSP erlaubt genau dieses über seinen Hash. Ohne Skript bleibt die Karte ein Bild.
/// </summary>
public static class HtmlRenderer
{
    private const string Css = """
        :root { --fg:#1f2328; --muted:#59636e; --line:#d1d9e0; --head:#f6f8fa; --accent:#0b5cad; --title:var(--fg); --heading:var(--fg); --rule:var(--fg); color-scheme: light; }
        * { box-sizing: border-box; }
        body { font: 14px/1.5 "Segoe UI", system-ui, sans-serif; color: var(--fg); background: #fff; margin: 0; }
        header { padding: 24px 32px; border-bottom: 1px solid var(--line); }
        header h1 { margin: 0 0 4px; font-size: 24px; color: var(--title); }
        header p { margin: 0; color: var(--muted); }
        header .logos { display: flex; justify-content: space-between; align-items: flex-start; gap: 24px; margin-bottom: 12px; }
        header img.logo { display: block; max-width: 240px; max-height: 80px; }
        header .company { margin-top: 12px; color: var(--muted); font-size: 13px; }
        header .company strong { color: var(--accent); }
        footer.doc { padding: 12px 32px; border-top: 1px solid var(--line); color: var(--muted); font-size: 12px; }
        .layout { display: grid; grid-template-columns: 260px 1fr; }
        nav { position: sticky; top: 0; align-self: start; max-height: 100vh; overflow: auto; padding: 16px 16px 32px 32px; border-right: 1px solid var(--line); font-size: 13px; }
        nav ul { list-style: none; padding-left: 12px; margin: 0; }
        nav > ul { padding-left: 0; }
        nav a { color: var(--fg); text-decoration: none; display: block; padding: 2px 0; }
        nav a:hover { color: var(--accent); }
        main { padding: 8px 32px 64px; max-width: 1200px; }
        h2 { margin-top: 40px; padding-bottom: 4px; border-bottom: 2px solid var(--rule); color: var(--title); }
        h3 { margin-top: 32px; color: var(--heading); }
        h4 { margin: 20px 0 6px; color: var(--muted); }
        table { border-collapse: collapse; width: 100%; margin: 8px 0 16px; font-size: 13px; }
        th, td { border: 1px solid var(--line); padding: 4px 8px; text-align: left; vertical-align: top; }
        th { background: var(--head); }
        table.kv th { width: 220px; font-weight: 600; }
        caption { text-align: left; color: var(--muted); padding: 4px 0; }
        p.note { color: var(--muted); font-size: 13px; }
        .map { border: 1px solid var(--line); margin: 8px 0 16px; }
        .map-tools { display: flex; flex-wrap: wrap; gap: 12px; align-items: center; padding: 6px 8px; border-bottom: 1px solid var(--line); background: var(--head); font-size: 13px; }
        .map-tools[hidden], .map-tools [hidden] { display: none; }
        .map-tools button { font: inherit; padding: 2px 10px; min-height: 2rem; }
        .map-tools .hint { color: var(--muted); }
        .map svg { display: block; width: 100%; height: auto; max-height: 75vh; cursor: grab; }
        .map g.node { cursor: pointer; }
        .map svg.focus g.node:not(.on), .map svg.focus g.link:not(.on) { opacity: .15; }
        .map.hide-derived g.link.derived, .map.hide-unread g.unread { display: none; }
        @media print { nav { display: none; } .layout { display: block; } main { padding: 0; } .map-tools { display: none; } .map svg { max-height: none; } }
        """;

    /// <summary>
    /// Netzwerkkarte: Zoomen (Strg+Rad, Knöpfe), Verschieben (Ziehen), Gerät anklicken hebt seine Verbindungen hervor. Mit LF
    /// statt CRLF: Git checkt .cs-Dateien mit CRLF aus, der Browser rechnet den CSP-Hash aber über den Text mit LF.
    /// </summary>
    internal static readonly string MapScript = MapScriptSource.ReplaceLineEndings("\n");

    private const string MapScriptSource = """
        (function () {
          document.querySelectorAll('.map').forEach(function (map) {
            var svg = map.querySelector('svg');
            var tools = map.querySelector('.map-tools');
            if (!svg || !tools) return;
            tools.hidden = false;
            var b = svg.viewBox.baseVal, full = [b.x, b.y, b.width, b.height];
            function set(x, y, w, h) { svg.setAttribute('viewBox', [x, y, w, h].join(' ')); }
            function zoom(f, cx, cy) {
              var v = svg.viewBox.baseVal;
              var w = Math.min(full[2] * 2, Math.max(full[2] / 20, v.width * f)), h = w * v.height / v.width;
              if (cx === undefined) { cx = v.x + v.width / 2; cy = v.y + v.height / 2; }
              set(cx - (cx - v.x) * w / v.width, cy - (cy - v.y) * h / v.height, w, h);
            }
            function point(e) {
              var r = svg.getBoundingClientRect(), v = svg.viewBox.baseVal;
              return { x: v.x + (e.clientX - r.left) * v.width / r.width, y: v.y + (e.clientY - r.top) * v.height / r.height };
            }
            // Nur mit Strg: sonst bliebe das Scrollen der Seite über der Karte hängen.
            svg.addEventListener('wheel', function (e) {
              if (!e.ctrlKey) return;
              e.preventDefault(); var p = point(e); zoom(e.deltaY < 0 ? 0.8 : 1.25, p.x, p.y);
            }, { passive: false });
            var drag = null, moved = false;
            svg.addEventListener('pointerdown', function (e) { var v = svg.viewBox.baseVal; drag = { x: e.clientX, y: e.clientY, vx: v.x, vy: v.y }; moved = false; });
            svg.addEventListener('pointermove', function (e) {
              if (!drag) return;
              if (!moved && Math.abs(e.clientX - drag.x) + Math.abs(e.clientY - drag.y) > 4) { moved = true; svg.setPointerCapture(e.pointerId); }
              if (!moved) return;
              var r = svg.getBoundingClientRect(), v = svg.viewBox.baseVal;
              set(drag.vx - (e.clientX - drag.x) * v.width / r.width, drag.vy - (e.clientY - drag.y) * v.height / r.height, v.width, v.height);
            });
            svg.addEventListener('pointerup', function () { drag = null; });
            tools.querySelectorAll('button[data-zoom]').forEach(function (btn) {
              btn.addEventListener('click', function () {
                var z = btn.getAttribute('data-zoom');
                if (z === 'in') zoom(0.8); else if (z === 'out') zoom(1.25); else set(full[0], full[1], full[2], full[3]);
              });
            });
            tools.querySelectorAll('input[data-hide]').forEach(function (cb) {
              cb.addEventListener('change', function () { map.classList.toggle('hide-' + cb.getAttribute('data-hide'), !cb.checked); });
            });
            var info = tools.querySelector('a.map-info'), selected = null;
            function clear() {
              svg.classList.remove('focus');
              svg.querySelectorAll('.on').forEach(function (x) { x.classList.remove('on'); });
              info.hidden = true;
            }
            svg.addEventListener('click', function (e) {
              if (moved) return;
              var g = e.target.closest('g.node');
              clear();
              if (!g || g === selected) { selected = null; return; }
              selected = g;
              var id = g.getAttribute('data-id'), others = {};
              svg.classList.add('focus');
              g.classList.add('on');
              svg.querySelectorAll('g.link').forEach(function (l) {
                var a = l.getAttribute('data-a'), bb = l.getAttribute('data-b');
                if (a === id || bb === id) { l.classList.add('on'); others[a === id ? bb : a] = true; }
              });
              svg.querySelectorAll('g.node').forEach(function (n) { if (others[n.getAttribute('data-id')] === true) n.classList.add('on'); });
              var href = g.getAttribute('data-href');
              if (href) { info.href = href; info.textContent = 'Zum Abschnitt: ' + g.querySelector('text').textContent; info.hidden = false; }
            });
          });
        })();
        """;

    public static string Render(DocumentModel doc)
    {
        var sb = new StringBuilder();
        sb.Append("<!DOCTYPE html><html lang=\"de\"><head><meta charset=\"utf-8\">");
        sb.Append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">");
        // Keine Verbindungen nach außen: alles ist eingebettet; CSP verbietet Nachladen.
        var scriptHash = Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(MapScript)));
        sb.Append($"<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:; script-src 'sha256-{scriptHash}'\">");
        sb.Append($"<title>{E(doc.Title)}</title><style>{Css}{StyleCss(doc.Style)}</style></head><body>");
        sb.Append("<header>");
        // Logos sind am Dateikopf als PNG oder JPEG geprüft; die CSP erlaubt nur data:-Bilder. Firma links, Kunde rechts.
        if (doc.Style.CompanyLogo is not null || doc.Logo is not null)
        {
            sb.Append("<div class=\"logos\">");
            if (doc.Style.CompanyLogo is { } firm) sb.Append(Image(firm, "logo company", "Firmenlogo"));
            if (doc.Logo is { } logo) sb.Append(Image(logo, "logo", "Logo"));
            sb.Append("</div>");
        }
        sb.Append($"<h1>{E(doc.Title)}</h1><p>Stand {doc.Date.ToLocalTime():dd.MM.yyyy HH:mm}</p>");
        var lines = doc.Style.CompanyDetails().Select(E).ToList();
        if (doc.Style.Company.Name is { } name) lines.Insert(0, $"<strong>{E(name)}</strong>");
        if (lines.Count > 0) sb.Append("<div class=\"company\">").Append(string.Join("<br>", lines)).Append("</div>");
        sb.Append("</header>");
        sb.Append("<div class=\"layout\"><nav><ul>");
        var id = 0;
        var ids = new Dictionary<Section, string>();
        foreach (var s in doc.Sections) Toc(sb, s, ids, ref id);
        sb.Append("</ul></nav><main>");
        var anchors = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var (section, anchor) in ids.OrderBy(kv => int.Parse(kv.Value[1..], System.Globalization.CultureInfo.InvariantCulture)))
            if (section.Key is { } key) anchors.TryAdd(key, anchor);
        foreach (var s in doc.Sections) RenderSection(sb, s, 2, ids, anchors);
        sb.Append("</main></div>");
        var footer = string.Join(" · ", new[] { doc.Style.Company.Confidentiality, doc.Style.Company.Name }.OfType<string>());
        if (footer.Length > 0) sb.Append($"<footer class=\"doc\">{E(footer)}</footer>");
        if (doc.Figures().Count > 0) sb.Append($"<script>{MapScript}</script>");
        sb.Append("</body></html>");
        return sb.ToString();
    }

    private static string Image(byte[] bytes, string cssClass, string alt) =>
        $"<img class=\"{cssClass}\" alt=\"{alt}\" src=\"data:image/{(CustomerRedactions.LogoName(bytes) == "logo.png" ? "png" : "jpeg")};base64,{Convert.ToBase64String(bytes)}\">";

    /// <summary>
    /// Farben der Vorlage und die Seitenränder beim Drucken (Vermerk links, „Seite x von y“ rechts). Farben kommen nur geprüft als
    /// RRGGBB hierher; der Vermerk wird als CSS-Zeichenkette maskiert (er darf den Stilblock nicht verlassen).
    /// </summary>
    private static string StyleCss(DocumentStyle style)
    {
        var c = style.Colors;
        // Ohne eigene Akzentfarbe bleiben die Farben des Stilblocks oben (wie vor der Firmenvorlage).
        var css = new StringBuilder(c.Custom ? $":root {{ --title:#{c.Title}; --heading:#{c.Heading}; --rule:#{c.Title}; --accent:#{c.HtmlAccent}; --head:#{c.TableHead}; }}" : "");
        css.Append(" @page { margin: 18mm 15mm; @bottom-right { content: \"Seite \" counter(page) \" von \" counter(pages); font: 9pt \"Segoe UI\", sans-serif; color: #59636e; }");
        if (style.Company.Confidentiality is { } note)
            css.Append($" @bottom-left {{ content: {CssString(note)}; font: 9pt \"Segoe UI\", sans-serif; color: #59636e; }}");
        css.Append(" } @media print { footer.doc { display: none; } }");
        return css.ToString();
    }

    /// <summary>CSS-Zeichenkette: alles außer Buchstaben, Ziffern und Leerzeichen als Hex-Escape (auch &lt;, Anführungszeichen, Zeilenumbrüche).</summary>
    internal static string CssString(string text)
    {
        var sb = new StringBuilder("\"");
        foreach (var rune in text.EnumerateRunes())
        {
            if (Rune.IsLetterOrDigit(rune) || rune.Value == ' ') sb.Append(rune.ToString());
            else sb.Append('\\').Append(rune.Value.ToString("X", System.Globalization.CultureInfo.InvariantCulture)).Append(' ');
        }
        return sb.Append('"').ToString();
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

    private static void RenderSection(StringBuilder sb, Section s, int level, Dictionary<Section, string> ids, Dictionary<string, string> anchors)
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
                case FigureBlock f:
                    // Werkzeugleiste erst mit Skript sichtbar; ohne bleibt das Bild.
                    sb.Append("<div class=\"map\"><div class=\"map-tools\" hidden>");
                    sb.Append("<button type=\"button\" data-zoom=\"in\">+</button><button type=\"button\" data-zoom=\"out\">−</button>");
                    sb.Append("<button type=\"button\" data-zoom=\"reset\">Ganze Karte</button>");
                    // Filter nur, wo es etwas zu filtern gibt (die logische Ansicht hat weder abgeleitete Linien noch Nachbarn).
                    if (f.Drawing.Lines.Any(l => l.Derived))
                        sb.Append("<label><input type=\"checkbox\" data-hide=\"derived\" checked> abgeleitete Verbindungen</label>");
                    if (f.Drawing.Boxes.Any(b => b.Kind == MapNodeKind.Unread))
                        sb.Append("<label><input type=\"checkbox\" data-hide=\"unread\" checked> nicht gelesene Nachbarn</label>");
                    sb.Append("<span class=\"hint\">Strg + Mausrad: zoomen, Ziehen: verschieben</span>");
                    sb.Append("<a class=\"map-info\" hidden></a></div>");
                    sb.Append(MapSvg.Render(f.Drawing, key => anchors.TryGetValue(key, out var a) ? "#" + a : null));
                    sb.Append("</div>");
                    break;
            }
        }
        foreach (var sub in s.Subsections) RenderSection(sb, sub, level + 1, ids, anchors);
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
