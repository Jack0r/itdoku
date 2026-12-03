using System.IO.Compression;
using System.Text;
using DocumentFormat.OpenXml;
using DocumentFormat.OpenXml.Packaging;
using DocumentFormat.OpenXml.Wordprocessing;
using ItDoku.Core.Model;
using A = DocumentFormat.OpenXml.Drawing;
using DW = DocumentFormat.OpenXml.Drawing.Wordprocessing;
using PIC = DocumentFormat.OpenXml.Drawing.Pictures;
using SVG = DocumentFormat.OpenXml.Office2019.Drawing.SVG;

namespace ItDoku.Report;

/// <summary>
/// Erzeugt ein bearbeitbares Word-Dokument (.docx) ohne installiertes Office.
/// Überschriften nutzen die eingebauten Formatvorlagen (Überschrift 1–3), damit das
/// Inhaltsverzeichnis und eine spätere Firmenvorlage greifen.
/// </summary>
public static class WordRenderer
{
    private const string Font = "Calibri";

    /// <summary>Über <see cref="AtomicFile"/> (ein Link unter dem Zielnamen wird ersetzt).</summary>
    public static void Render(DocumentModel doc, string path) => AtomicFile.Write(path, stream => Render(doc, stream));

    private static void Render(DocumentModel doc, Stream stream)
    {
        using var word = WordprocessingDocument.Create(stream, WordprocessingDocumentType.Document);
        var main = word.AddMainDocumentPart();
        AddStyles(main);
        // Felder (Inhaltsverzeichnis) beim Öffnen aktualisieren lassen.
        var settings = main.AddNewPart<DocumentSettingsPart>();
        settings.Settings = new Settings(new UpdateFieldsOnOpen { Val = true });

        var body = new Body();
        if (doc.Logo is { } logo && Logo(main, logo) is { } logoParagraph) body.Append(logoParagraph);
        body.Append(Para(doc.Title, "Title"));
        body.Append(Para($"Kunde: {doc.Customer}"));
        body.Append(Para($"Stand: {doc.Date.ToLocalTime():dd.MM.yyyy}"));
        body.Append(TableOfContents());
        // Kein eigener Seitenumbruch: Überschrift 1 beginnt ohnehin auf einer neuen Seite.

        var pictures = 0;
        foreach (var s in doc.Sections) RenderSection(main, body, s, 1, ref pictures);

        body.Append(new SectionProperties(
            new PageSize { Width = 11906, Height = 16838 }, // A4
            new PageMargin { Top = 1134, Bottom = 1134, Left = 1134, Right = 1134, Header = 708, Footer = 708, Gutter = 0 }));
        main.Document = new Document(body);
        main.Document.Save();
    }

    private static void RenderSection(MainDocumentPart main, Body body, Section s, int level, ref int pictures)
    {
        body.Append(Para(s.Title, $"Heading{Math.Min(level, 3)}"));
        foreach (var b in s.Blocks)
        {
            switch (b)
            {
                case ParagraphBlock p:
                    body.Append(Para(p.Text, p.IsNote ? "Note" : null));
                    break;
                case TableBlock t:
                    if (t.Caption is not null) body.Append(Para(t.Caption, "Caption"));
                    body.Append(Table(t));
                    body.Append(new Paragraph());
                    break;
                case FigureBlock f:
                    body.Append(Picture(main, f.Drawing, ++pictures));
                    break;
            }
        }
        foreach (var sub in s.Subsections) RenderSection(main, body, sub, level + 1, ref pictures);
    }

    // ---------- Netzwerkkarte als SVG ----------

    private const long EmuPerPixel = 9525; // 96 dpi
    private const long MaxPictureWidth = (11906 - 2 * 1134) * 635L; // nutzbare A4-Breite in EMU
    private const long MaxPictureHeight = 22L * 360_000; // 22 cm, damit Überschrift und Bild auf eine Seite passen

    /// <summary>
    /// SVG mit PNG-Ersatz, wie Word es selbst ablegt (asvg:svgBlip als Erweiterung des Blip): Word 2019/365 zeigt das SVG,
    /// ältere Versionen das PNG. Das PNG ist eine graue Fläche; ein echtes Rasterbild bräuchte eine Grafikbibliothek.
    /// </summary>
    private static Paragraph Picture(MainDocumentPart main, MapDrawing d, int id)
    {
        var png = main.AddImagePart(ImagePartType.Png);
        using (var s = new MemoryStream(PlaceholderPng())) png.FeedData(s);
        var svg = main.AddImagePart(ImagePartType.Svg);
        using (var s = new MemoryStream(Encoding.UTF8.GetBytes(MapSvg.Render(d)))) svg.FeedData(s);

        var scale = Math.Min(EmuPerPixel, Math.Min(MaxPictureWidth / d.Width, MaxPictureHeight / d.Height));
        var cx = (long)(d.Width * scale);
        var cy = (long)(d.Height * scale);
        var blip = new A.Blip(new A.BlipExtensionList(
            new A.BlipExtension(new SVG.SVGBlip { Embed = main.GetIdOfPart(svg) }) { Uri = "{96DAC541-7B7A-43D3-8B79-37D633B846F1}" }))
        {
            Embed = main.GetIdOfPart(png),
        };
        var picture = new PIC.Picture(
            new PIC.NonVisualPictureProperties(
                new PIC.NonVisualDrawingProperties { Id = 0U, Name = $"Netzwerkkarte{id}.svg" },
                new PIC.NonVisualPictureDrawingProperties()),
            new PIC.BlipFill(blip, new A.Stretch(new A.FillRectangle())),
            new PIC.ShapeProperties(
                new A.Transform2D(new A.Offset { X = 0, Y = 0 }, new A.Extents { Cx = cx, Cy = cy }),
                new A.PresetGeometry(new A.AdjustValueList()) { Preset = A.ShapeTypeValues.Rectangle }));
        var inline = new DW.Inline(
            new DW.Extent { Cx = cx, Cy = cy },
            new DW.EffectExtent { LeftEdge = 0, TopEdge = 0, RightEdge = 0, BottomEdge = 0 },
            new DW.DocProperties { Id = (uint)id, Name = Clean(d.Title), Description = Clean(d.Title) },
            new DW.NonVisualGraphicFrameDrawingProperties(new A.GraphicFrameLocks { NoChangeAspect = true }),
            new A.Graphic(new A.GraphicData(picture) { Uri = "http://schemas.openxmlformats.org/drawingml/2006/picture" }))
        {
            DistanceFromTop = 0U, DistanceFromBottom = 0U, DistanceFromLeft = 0U, DistanceFromRight = 0U,
        };
        return new Paragraph(new Run(new Drawing(inline)));
    }

    private const long MaxLogoWidth = 6L * 360_000; // 6 cm
    private const long MaxLogoHeight = 3L * 360_000; // 3 cm

    /// <summary>Kundenlogo über dem Titel, höchstens 6 × 3 cm; null, wenn sich die Bildgröße nicht lesen lässt.</summary>
    private static Paragraph? Logo(MainDocumentPart main, byte[] logo)
    {
        if (ImageSize.Of(logo) is not var (width, height)) return null;
        var part = main.AddImagePart(CustomerRedactions.LogoName(logo) == "logo.png" ? ImagePartType.Png : ImagePartType.Jpeg);
        using (var s = new MemoryStream(logo)) part.FeedData(s);
        var scale = Math.Min(EmuPerPixel, Math.Min((double)MaxLogoWidth / width, (double)MaxLogoHeight / height));
        var cx = (long)(width * scale);
        var cy = (long)(height * scale);
        var picture = new PIC.Picture(
            new PIC.NonVisualPictureProperties(
                new PIC.NonVisualDrawingProperties { Id = 0U, Name = "Logo" },
                new PIC.NonVisualPictureDrawingProperties()),
            new PIC.BlipFill(new A.Blip { Embed = main.GetIdOfPart(part) }, new A.Stretch(new A.FillRectangle())),
            new PIC.ShapeProperties(
                new A.Transform2D(new A.Offset { X = 0, Y = 0 }, new A.Extents { Cx = cx, Cy = cy }),
                new A.PresetGeometry(new A.AdjustValueList()) { Preset = A.ShapeTypeValues.Rectangle }));
        // Kennung 9000: getrennt von den fortlaufend gezählten Karten.
        var inline = new DW.Inline(
            new DW.Extent { Cx = cx, Cy = cy },
            new DW.EffectExtent { LeftEdge = 0, TopEdge = 0, RightEdge = 0, BottomEdge = 0 },
            new DW.DocProperties { Id = 9000U, Name = "Logo", Description = "Logo" },
            new DW.NonVisualGraphicFrameDrawingProperties(new A.GraphicFrameLocks { NoChangeAspect = true }),
            new A.Graphic(new A.GraphicData(picture) { Uri = "http://schemas.openxmlformats.org/drawingml/2006/picture" }))
        {
            DistanceFromTop = 0U, DistanceFromBottom = 0U, DistanceFromLeft = 0U, DistanceFromRight = 0U,
        };
        return new Paragraph(new Run(new Drawing(inline)));
    }

    /// <summary>PNG 1 × 1 Pixel in Hellgrau (Ersatzbild für Word-Versionen ohne SVG).</summary>
    internal static byte[] PlaceholderPng()
    {
        using var ms = new MemoryStream();
        ms.Write([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]);
        // IHDR: Breite 1, Höhe 1, 8 Bit, Farbtyp 2 (RGB)
        Chunk(ms, "IHDR", [0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]);
        using var data = new MemoryStream();
        using (var z = new ZLibStream(data, CompressionLevel.Optimal, leaveOpen: true)) z.Write([0, 0xF3, 0xF4, 0xF6]); // Filter 0, RGB
        Chunk(ms, "IDAT", data.ToArray());
        Chunk(ms, "IEND", []);
        return ms.ToArray();
    }

    private static void Chunk(Stream s, string type, byte[] data)
    {
        var typeBytes = Encoding.ASCII.GetBytes(type);
        s.Write(BigEndian((uint)data.Length));
        s.Write(typeBytes);
        s.Write(data);
        s.Write(BigEndian(Crc32([.. typeBytes, .. data])));
    }

    private static byte[] BigEndian(uint v) => [(byte)(v >> 24), (byte)(v >> 16), (byte)(v >> 8), (byte)v];

    private static uint Crc32(byte[] bytes)
    {
        var crc = 0xFFFFFFFFu;
        foreach (var b in bytes)
        {
            crc ^= b;
            for (var k = 0; k < 8; k++) crc = (crc & 1) != 0 ? 0xEDB88320u ^ (crc >> 1) : crc >> 1;
        }
        return ~crc;
    }

    private static Paragraph Para(string text, string? style = null)
    {
        var p = new Paragraph();
        if (style is not null) p.Append(new ParagraphProperties(new ParagraphStyleId { Val = style }));
        p.Append(new Run(new Text(Clean(text)) { Space = SpaceProcessingModeValues.Preserve }));
        return p;
    }

    private static Table Table(TableBlock t)
    {
        var table = new Table();
        table.Append(new TableProperties(
            new TableStyle { Val = "ItDokuTable" },
            new TableWidth { Width = "5000", Type = TableWidthUnitValues.Pct },
            // Nur der Hex-Wert (0x0020 Kopfzeile, 0x0200/0x0400 ohne Bänderung); die Einzelattribute kennt Word 2007 nicht.
            new TableLook { Val = t.Header is not null ? "0620" : "0600" }));
        // tblGrid ist Pflicht (sonst meldet Word das Dokument als beschädigt); Breiten in Twips, nutzbare A4-Breite.
        const int usable = 11906 - 2 * 1134;
        var columns = Math.Max(1, Math.Max(t.Header?.Count ?? 0, t.Rows.Count == 0 ? 0 : t.Rows.Max(r => r.Count)));
        var grid = new TableGrid();
        for (var i = 0; i < columns; i++)
        {
            var w = t.IsKeyValue && columns == 2 ? (i == 0 ? usable * 3 / 10 : usable * 7 / 10) : usable / columns;
            grid.Append(new GridColumn { Width = w.ToString(System.Globalization.CultureInfo.InvariantCulture) });
        }
        table.Append(grid);
        if (t.Header is not null)
        {
            var header = new TableRow(new TableRowProperties(new TableHeader()));
            foreach (var h in t.Header) header.Append(Cell(h, bold: true, shade: true));
            table.Append(header);
        }
        foreach (var row in t.Rows)
        {
            var tr = new TableRow(new TableRowProperties(new CantSplit()));
            for (var i = 0; i < row.Count; i++)
                tr.Append(Cell(row[i], bold: t.IsKeyValue && i == 0, shade: t.IsKeyValue && i == 0, width: t.IsKeyValue && i == 0 ? 1500 : null));
            table.Append(tr);
        }
        return table;
    }

    private static TableCell Cell(string text, bool bold = false, bool shade = false, int? width = null)
    {
        var props = new TableCellProperties();
        if (width is not null) props.Append(new TableCellWidth { Width = width.Value.ToString(), Type = TableWidthUnitValues.Pct });
        if (shade) props.Append(new Shading { Val = ShadingPatternValues.Clear, Fill = "F2F2F2" });
        // Reihenfolge laut Schema: b vor sz.
        var runProps = new RunProperties();
        if (bold) runProps.Append(new Bold());
        runProps.Append(new FontSize { Val = "18" });
        var run = new Run(runProps, new Text(Clean(text)) { Space = SpaceProcessingModeValues.Preserve });
        var para = new Paragraph(new ParagraphProperties(new SpacingBetweenLines { Before = "0", After = "0" }), run);
        return new TableCell(props, para);
    }

    private static Paragraph TableOfContents()
    {
        var p = new Paragraph();
        p.Append(new Run(new FieldChar { FieldCharType = FieldCharValues.Begin }));
        p.Append(new Run(new FieldCode(" TOC \\o \"1-2\" \\h \\z \\u ") { Space = SpaceProcessingModeValues.Preserve }));
        p.Append(new Run(new FieldChar { FieldCharType = FieldCharValues.Separate }));
        p.Append(new Run(new Text("Inhaltsverzeichnis wird beim Öffnen in Word aktualisiert.")));
        p.Append(new Run(new FieldChar { FieldCharType = FieldCharValues.End }));
        return p;
    }

    /// <summary>
    /// Steuerzeichen und einzelne Surrogate aus Fremddaten sind in XML ungültig und würden das Dokument beschädigen.
    /// </summary>
    private static string Clean(string? s)
    {
        if (string.IsNullOrEmpty(s)) return "";
        var sb = new System.Text.StringBuilder(s.Length);
        for (var i = 0; i < s.Length; i++)
        {
            var c = s[i];
            if (char.IsHighSurrogate(c) && i + 1 < s.Length && char.IsLowSurrogate(s[i + 1]))
            {
                sb.Append(c).Append(s[++i]);
                continue;
            }
            if (char.IsSurrogate(c) || c is '\uFFFE' or '\uFFFF' || (c < ' ' && c is not ('\t' or '\n'))) continue;
            sb.Append(c);
        }
        return sb.ToString();
    }

    private static void AddStyles(MainDocumentPart main)
    {
        var part = main.AddNewPart<StyleDefinitionsPart>();
        var styles = new Styles();
        styles.Append(new DocDefaults(
            new RunPropertiesDefault(new RunPropertiesBaseStyle(
                new RunFonts { Ascii = Font, HighAnsi = Font, ComplexScript = Font },
                new FontSize { Val = "21" },
                new Languages { Val = "de-DE" })),
            new ParagraphPropertiesDefault(new ParagraphPropertiesBaseStyle(new SpacingBetweenLines { After = "120", Line = "264", LineRule = LineSpacingRuleValues.Auto }))));
        styles.Append(ParaStyle("Normal", "Normal", null, null, isDefault: true));
        styles.Append(ParaStyle("Title", "Title", "Normal", new RunProperties(new Bold(), new Color { Val = "1F3864" }, new FontSize { Val = "48" })));
        styles.Append(Heading(1, "32", "1F3864"));
        styles.Append(Heading(2, "26", "2F5496"));
        styles.Append(Heading(3, "22", "2F5496"));
        styles.Append(ParaStyle("Caption", "Caption", "Normal", new RunProperties(new Italic(), new Color { Val = "595959" }, new FontSize { Val = "18" })));
        styles.Append(ParaStyle("Note", "Hinweis", "Normal", new RunProperties(new Color { Val = "595959" }, new FontSize { Val = "18" })));
        styles.Append(new Style(
            new StyleName { Val = "ItDoku Tabelle" },
            new BasedOn { Val = "TableNormal" },
            new StyleTableProperties(
                new TableBorders(
                    new TopBorder { Val = BorderValues.Single, Size = 4, Color = "BFBFBF" },
                    new LeftBorder { Val = BorderValues.Single, Size = 4, Color = "BFBFBF" },
                    new BottomBorder { Val = BorderValues.Single, Size = 4, Color = "BFBFBF" },
                    new RightBorder { Val = BorderValues.Single, Size = 4, Color = "BFBFBF" },
                    new InsideHorizontalBorder { Val = BorderValues.Single, Size = 4, Color = "BFBFBF" },
                    new InsideVerticalBorder { Val = BorderValues.Single, Size = 4, Color = "BFBFBF" }),
                new TableCellMarginDefault(
                    new TopMargin { Width = "30", Type = TableWidthUnitValues.Dxa },
                    new TableCellLeftMargin { Width = 80, Type = TableWidthValues.Dxa },
                    new BottomMargin { Width = "30", Type = TableWidthUnitValues.Dxa },
                    new TableCellRightMargin { Width = 80, Type = TableWidthValues.Dxa })))
        { Type = StyleValues.Table, StyleId = "ItDokuTable" });
        part.Styles = styles;
    }

    private static Style Heading(int level, string size, string color)
    {
        var style = ParaStyle($"Heading{level}", $"heading {level}", "Normal", next: "Normal", run:
            new RunProperties(new Bold(), new Color { Val = color }, new FontSize { Val = size }));
        style.StyleParagraphProperties = new StyleParagraphProperties(
            new KeepNext(),
            new PageBreakBefore { Val = level == 1 },
            new SpacingBetweenLines { Before = level == 1 ? "360" : "240", After = "120" },
            new OutlineLevel { Val = level - 1 });
        return style;
    }

    private static Style ParaStyle(string id, string name, string? basedOn, RunProperties? run, bool isDefault = false, string? next = null)
    {
        var style = new Style { Type = StyleValues.Paragraph, StyleId = id, Default = isDefault ? OnOffValue.FromBoolean(true) : null };
        style.Append(new StyleName { Val = name });
        if (basedOn is not null) style.Append(new BasedOn { Val = basedOn });
        // Schema-Reihenfolge: name, basedOn, next, qFormat, pPr, rPr.
        if (next is not null) style.Append(new NextParagraphStyle { Val = next });
        style.Append(new PrimaryStyle());
        if (run is not null) style.Append(new StyleRunProperties(run.ChildElements.Select(c => c.CloneNode(true))));
        return style;
    }
}
