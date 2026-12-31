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
/// Creates an editable Word document (.docx) without Office installed. Headings use the built-in styles (heading 1–3), so that
/// the table of contents and a later company template take effect.
/// </summary>
public static class WordRenderer
{
    private const string Font = "Calibri";

    /// <summary>Via <see cref="AtomicFile"/> (a link under the target name is replaced).</summary>
    public static void Render(DocumentModel doc, string path) => AtomicFile.Write(path, stream => Render(doc, stream));

    private static void Render(DocumentModel doc, Stream stream)
    {
        using var word = WordprocessingDocument.Create(stream, WordprocessingDocumentType.Document);
        var main = word.AddMainDocumentPart();
        var colors = doc.Style.Colors;
        AddStyles(main, colors, doc.Compact);
        // Have the table of contents updated on opening. Compact has none: Word computes page numbers in header and footer
        // itself, so the prompt on opening is not needed.
        var settings = main.AddNewPart<DocumentSettingsPart>();
        settings.Settings = doc.Compact ? new Settings() : new Settings(new UpdateFieldsOnOpen { Val = true });

        var body = new Body();
        if (doc.Compact)
        {
            body.Append(Para(doc.Title, "Title"));
            body.Append(Para(Tr($"Customer: {doc.Customer} · As of: {Fmt.DateText(doc.Date)}")));
        }
        else
        {
            foreach (var element in Cover(main, doc)) body.Append(element);
            foreach (var element in TableOfContents()) body.Append(element);
            // No separate page break: heading 1 starts on a new page anyway.
        }

        var pictures = 0;
        foreach (var s in doc.Sections) RenderSection(main, body, s, 1, ref pictures, colors);

        var header = main.AddNewPart<HeaderPart>();
        header.Header = new Header(HeaderParagraph(doc, colors));
        var footer = main.AddNewPart<FooterPart>();
        footer.Footer = new Footer(FooterParagraph(doc.Style.Company));
        // Schema order: header and footer references first, titlePg after the page margins. The cover page (first page) stays
        // without header and footer; compact has none, there they are on every page.
        var section = new SectionProperties(
            new HeaderReference { Type = HeaderFooterValues.Default, Id = main.GetIdOfPart(header) },
            new FooterReference { Type = HeaderFooterValues.Default, Id = main.GetIdOfPart(footer) },
            new PageSize { Width = PageWidth, Height = 16838 }, // A4
            new PageMargin { Top = Margin, Bottom = Margin, Left = Margin, Right = Margin, Header = 708, Footer = 708, Gutter = 0 });
        if (!doc.Compact) section.Append(new TitlePage());
        body.Append(section);
        main.Document = new Document(body);
        main.Document.Save();
    }

    /// <summary>A4 in twips, margins 2 cm each; usable width for tables, tab stops and pictures.</summary>
    private const int PageWidth = 11906;
    private const int Margin = 1134;
    private const int UsableWidth = PageWidth - 2 * Margin;

    /// <summary>
    /// Cover page: company logo (left) and customer logo (right) at the top, then title, customer and date, below them the
    /// company details. Without template only title, customer and date (and the customer logo, if present).
    /// </summary>
    private static IEnumerable<OpenXmlElement> Cover(MainDocumentPart main, DocumentModel doc)
    {
        var firmLogo = doc.Style.CompanyLogo is { } fl ? Logo(main, fl, 9001U, Tr("Company logo"), JustificationValues.Left) : null;
        var customerLogo = doc.Logo is { } cl ? Logo(main, cl, 9000U, "Logo", firmLogo is null ? JustificationValues.Left : JustificationValues.Right) : null;
        if (firmLogo is not null && customerLogo is not null) yield return LogoRow(firmLogo, customerLogo);
        else if ((firmLogo ?? customerLogo) is { } single) yield return single;

        yield return new Paragraph(new ParagraphProperties(new SpacingBetweenLines { Before = "2400", After = "0" }));
        yield return Para(doc.Title, "Title");
        yield return Para(Tr($"Customer: {doc.Customer}"));
        yield return Para(Tr($"As of: {Fmt.DateText(doc.Date)}"));

        var name = doc.Style.Company.Name;
        var details = doc.Style.CompanyDetails();
        if (name is null && details.Count == 0) yield break;
        yield return new Paragraph(new ParagraphProperties(new SpacingBetweenLines { Before = "3600", After = "0" }));
        if (name is not null) yield return Para(name, "CoverCompany");
        foreach (var line in details) yield return Para(line, "CoverDetail");
    }

    /// <summary>Two logos in one line: invisible table, company left, customer right.</summary>
    private static Table LogoRow(Paragraph left, Paragraph right)
    {
        var none = new TableBorders(
            new TopBorder { Val = BorderValues.None }, new LeftBorder { Val = BorderValues.None },
            new BottomBorder { Val = BorderValues.None }, new RightBorder { Val = BorderValues.None },
            new InsideHorizontalBorder { Val = BorderValues.None }, new InsideVerticalBorder { Val = BorderValues.None });
        var half = (UsableWidth / 2).ToString(System.Globalization.CultureInfo.InvariantCulture);
        return new Table(
            new TableProperties(new TableWidth { Width = "5000", Type = TableWidthUnitValues.Pct }, none, new TableLook { Val = "0000" }),
            new TableGrid(new GridColumn { Width = half }, new GridColumn { Width = half }),
            new TableRow(
                new TableCell(new TableCellProperties(new TableCellWidth { Width = "2500", Type = TableWidthUnitValues.Pct }), left),
                new TableCell(new TableCellProperties(new TableCellWidth { Width = "2500", Type = TableWidthUnitValues.Pct }), right)));
    }

    /// <summary>Header from page 2 (compact on every page): company name and customer, with a line in the accent
    /// color.</summary>
    private static Paragraph HeaderParagraph(DocumentModel doc, AccentColors colors)
    {
        var text = doc.Style.Company.Name is { } name ? $"{name} · {doc.Customer}" : doc.Customer;
        return new Paragraph(
            new ParagraphProperties(
                new ParagraphStyleId { Val = "HeaderText" },
                new ParagraphBorders(new BottomBorder { Val = BorderValues.Single, Size = 4, Space = 1, Color = colors.Title })),
            new Run(new Text(Clean(text)) { Space = SpaceProcessingModeValues.Preserve }));
    }

    /// <summary>Footer: confidentiality note left, "Page x of y" right (fields, counted by Word).</summary>
    private static Paragraph FooterParagraph(CompanyTemplate company)
    {
        var p = new Paragraph(new ParagraphProperties(
            new ParagraphStyleId { Val = "HeaderText" },
            new Tabs(new TabStop { Val = TabStopValues.Right, Position = UsableWidth })));
        if (company.Confidentiality is { } note) p.Append(new Run(new Text(Clean(note)) { Space = SpaceProcessingModeValues.Preserve }));
        p.Append(new Run(new TabChar()), new Run(new Text(Tr("Page ")) { Space = SpaceProcessingModeValues.Preserve }));
        foreach (var run in FieldRuns(" PAGE ", "1")) p.Append(run);
        p.Append(new Run(new Text(Tr(" of ")) { Space = SpaceProcessingModeValues.Preserve }));
        foreach (var run in FieldRuns(" NUMPAGES ", "1")) p.Append(run);
        return p;
    }

    private static IEnumerable<Run> FieldRuns(string code, string placeholder) =>
    [
        new Run(new FieldChar { FieldCharType = FieldCharValues.Begin }),
        new Run(new FieldCode(code) { Space = SpaceProcessingModeValues.Preserve }),
        new Run(new FieldChar { FieldCharType = FieldCharValues.Separate }),
        new Run(new Text(placeholder)),
        new Run(new FieldChar { FieldCharType = FieldCharValues.End }),
    ];

    private static void RenderSection(MainDocumentPart main, Body body, Section s, int level, ref int pictures, AccentColors colors)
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
                    body.Append(Table(t, colors));
                    body.Append(new Paragraph());
                    break;
                case FigureBlock f:
                    body.Append(Picture(main, f.Drawing, ++pictures));
                    break;
            }
        }
        foreach (var sub in s.Subsections) RenderSection(main, body, sub, level + 1, ref pictures, colors);
    }

    // ---------- Network map as SVG ----------

    private const long EmuPerPixel = 9525; // 96 dpi
    private const long MaxPictureWidth = UsableWidth * 635L; // usable A4 width in EMU
    private const long MaxPictureHeight = 22L * 360_000; // 22 cm, so that heading and picture fit on one page

    /// <summary>
    /// SVG with PNG fallback, as Word stores it itself (asvg:svgBlip as an extension of the blip): Word 2019/365 shows the SVG,
    /// older versions the PNG. The PNG is a gray area; a real raster image would need a graphics library.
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
                new PIC.NonVisualDrawingProperties { Id = 0U, Name = $"network-map{id}.svg" },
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

    /// <summary>Logo on the cover page, at most 6 × 3 cm; null if the image size cannot be read.</summary>
    /// <param name="id">Own identifier per logo (9000 customer, 9001 company): separate from the consecutively counted
    /// maps.</param>
    private static Paragraph? Logo(MainDocumentPart main, byte[] logo, uint id, string name, JustificationValues align)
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
        var inline = new DW.Inline(
            new DW.Extent { Cx = cx, Cy = cy },
            new DW.EffectExtent { LeftEdge = 0, TopEdge = 0, RightEdge = 0, BottomEdge = 0 },
            new DW.DocProperties { Id = id, Name = name, Description = name },
            new DW.NonVisualGraphicFrameDrawingProperties(new A.GraphicFrameLocks { NoChangeAspect = true }),
            new A.Graphic(new A.GraphicData(picture) { Uri = "http://schemas.openxmlformats.org/drawingml/2006/picture" }))
        {
            DistanceFromTop = 0U, DistanceFromBottom = 0U, DistanceFromLeft = 0U, DistanceFromRight = 0U,
        };
        return new Paragraph(new ParagraphProperties(new Justification { Val = align }), new Run(new Drawing(inline)));
    }

    /// <summary>PNG 1 × 1 pixel in light gray (fallback image for Word versions without SVG).</summary>
    internal static byte[] PlaceholderPng()
    {
        using var ms = new MemoryStream();
        ms.Write([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]);
        // IHDR: width 1, height 1, 8 bit, color type 2 (RGB)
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

    private static Table Table(TableBlock t, AccentColors colors)
    {
        var table = new Table();
        table.Append(new TableProperties(
            new TableStyle { Val = "ItDokuTable" },
            new TableWidth { Width = "5000", Type = TableWidthUnitValues.Pct },
            // Only the hex value (0x0020 header row, 0x0200/0x0400 without banding); Word 2007 does not know the individual
            // attributes.
            new TableLook { Val = t.Header is not null ? "0620" : "0600" }));
        // tblGrid is mandatory (otherwise Word reports the document as damaged); widths in twips, usable A4 width.
        const int usable = UsableWidth;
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
            foreach (var h in t.Header) header.Append(Cell(h, bold: true, fill: colors.TableHead));
            table.Append(header);
        }
        foreach (var row in t.Rows)
        {
            var tr = new TableRow(new TableRowProperties(new CantSplit()));
            for (var i = 0; i < row.Count; i++)
                tr.Append(Cell(row[i], bold: t.IsKeyValue && i == 0, fill: t.IsKeyValue && i == 0 ? colors.TableHead : null, width: t.IsKeyValue && i == 0 ? 1500 : null));
            table.Append(tr);
        }
        return table;
    }

    private static TableCell Cell(string text, bool bold = false, string? fill = null, int? width = null)
    {
        var props = new TableCellProperties();
        if (width is not null) props.Append(new TableCellWidth { Width = width.Value.ToString(), Type = TableWidthUnitValues.Pct });
        if (fill is not null) props.Append(new Shading { Val = ShadingPatternValues.Clear, Fill = fill });
        // Order according to the schema: b before sz.
        var runProps = new RunProperties();
        if (bold) runProps.Append(new Bold());
        runProps.Append(new FontSize { Val = "18" });
        var run = new Run(runProps, new Text(Clean(text)) { Space = SpaceProcessingModeValues.Preserve });
        var para = new Paragraph(new ParagraphProperties(new SpacingBetweenLines { Before = "0", After = "0" }), run);
        return new TableCell(props, para);
    }

    /// <summary>
    /// Table of contents on its own page after the cover page. The page break belongs to the heading, not to the field: Word
    /// replaces the first paragraph of the field when it updates it, so a break there would be lost at the beginning and leave an
    /// empty page at the end.
    /// </summary>
    private static IEnumerable<Paragraph> TableOfContents()
    {
        var heading = Para(Tr("Table of contents"), "TOCHeading");
        heading.ParagraphProperties!.Append(new PageBreakBefore());
        yield return heading;
        var p = new Paragraph();
        foreach (var run in FieldRuns(" TOC \\o \"1-2\" \\h \\z \\u ", Tr("The table of contents is updated when the document is "
                                                                         + "opened in Word."))) p.Append(run);
        yield return p;
    }

    /// <summary>
    /// Control characters and lone surrogates from foreign data are invalid in XML and would damage the document.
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

    private static void AddStyles(MainDocumentPart main, AccentColors colors, bool compact)
    {
        var part = main.AddNewPart<StyleDefinitionsPart>();
        var styles = new Styles();
        styles.Append(new DocDefaults(
            new RunPropertiesDefault(new RunPropertiesBaseStyle(
                new RunFonts { Ascii = Font, HighAnsi = Font, ComplexScript = Font },
                new FontSize { Val = "21" },
                new Languages { Val = Texts.Culture.Name })),
            new ParagraphPropertiesDefault(new ParagraphPropertiesBaseStyle(new SpacingBetweenLines { After = "120", Line = "264", LineRule = LineSpacingRuleValues.Auto }))));
        styles.Append(ParaStyle("Normal", "Normal", null, null, isDefault: true));
        styles.Append(ParaStyle("Title", "Title", "Normal", new RunProperties(new Bold(), new Color { Val = colors.Title }, new FontSize { Val = "48" })));
        // Compact starts a chapter without a new page: the change report is usually short.
        styles.Append(Heading(1, "32", colors.Title, pageBreak: !compact));
        styles.Append(Heading(2, "26", colors.Heading));
        styles.Append(Heading(3, "22", colors.Heading));
        // Font and color of heading 1, but without an outline level: the table of contents must not list itself.
        styles.Append(ParaStyle("TOCHeading", "TOC Heading", "Normal", new RunProperties(new Bold(), new Color { Val = colors.Title }, new FontSize { Val = "32" })));
        styles.Append(ParaStyle("CoverCompany", Tr("Company name (cover page)"), "Normal", new RunProperties(new Bold(), new Color { Val = colors.Title }), spacingAfter: "0"));
        styles.Append(ParaStyle("CoverDetail", Tr("Company details (cover page)"), "Normal", new RunProperties(new Color { Val = "595959" }, new FontSize { Val = "18" }), spacingAfter: "0"));
        styles.Append(ParaStyle("HeaderText", Tr("Header and footer"), "Normal", new RunProperties(new Color { Val = "595959" }, new FontSize { Val = "16" }), spacingAfter: "0"));
        styles.Append(ParaStyle("Caption", "Caption", "Normal", new RunProperties(new Italic(), new Color { Val = "595959" }, new FontSize { Val = "18" })));
        styles.Append(ParaStyle("Note", Tr("Note"), "Normal", new RunProperties(new Color { Val = "595959" }, new FontSize { Val = "18" })));
        styles.Append(new Style(
            new StyleName { Val = Tr("ItDoku Table") },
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

    private static Style Heading(int level, string size, string color, bool pageBreak = false)
    {
        var style = ParaStyle($"Heading{level}", $"heading {level}", "Normal", next: "Normal", run:
            new RunProperties(new Bold(), new Color { Val = color }, new FontSize { Val = size }));
        style.StyleParagraphProperties = new StyleParagraphProperties(
            new KeepNext(),
            new PageBreakBefore { Val = level == 1 && pageBreak });
        // Schema order: pBdr after pageBreakBefore, before spacing. Line below heading 1 in the accent color.
        if (level == 1)
            style.StyleParagraphProperties.Append(new ParagraphBorders(new BottomBorder { Val = BorderValues.Single, Size = 8, Space = 1, Color = color }));
        style.StyleParagraphProperties.Append(
            new SpacingBetweenLines { Before = level == 1 ? "360" : "240", After = "120" },
            new OutlineLevel { Val = level - 1 });
        return style;
    }

    private static Style ParaStyle(string id, string name, string? basedOn, RunProperties? run, bool isDefault = false, string? next = null, string? spacingAfter = null)
    {
        var style = new Style { Type = StyleValues.Paragraph, StyleId = id, Default = isDefault ? OnOffValue.FromBoolean(true) : null };
        style.Append(new StyleName { Val = name });
        if (basedOn is not null) style.Append(new BasedOn { Val = basedOn });
        // Schema order: name, basedOn, next, qFormat, pPr, rPr.
        if (next is not null) style.Append(new NextParagraphStyle { Val = next });
        style.Append(new PrimaryStyle());
        if (spacingAfter is not null) style.Append(new StyleParagraphProperties(new SpacingBetweenLines { After = spacingAfter }));
        if (run is not null) style.Append(new StyleRunProperties(run.ChildElements.Select(c => c.CloneNode(true))));
        return style;
    }
}
