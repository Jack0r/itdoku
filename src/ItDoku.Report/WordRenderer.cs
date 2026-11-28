using DocumentFormat.OpenXml;
using DocumentFormat.OpenXml.Packaging;
using DocumentFormat.OpenXml.Wordprocessing;

namespace ItDoku.Report;

/// <summary>
/// Erzeugt ein bearbeitbares Word-Dokument (.docx) ohne installiertes Office.
/// Überschriften nutzen die eingebauten Formatvorlagen (Überschrift 1–3), damit das
/// Inhaltsverzeichnis und eine spätere Firmenvorlage greifen.
/// </summary>
public static class WordRenderer
{
    private const string Font = "Calibri";

    public static void Render(DocumentModel doc, string path)
    {
        using var word = WordprocessingDocument.Create(path, WordprocessingDocumentType.Document);
        var main = word.AddMainDocumentPart();
        AddStyles(main);
        // Felder (Inhaltsverzeichnis) beim Öffnen aktualisieren lassen.
        var settings = main.AddNewPart<DocumentSettingsPart>();
        settings.Settings = new Settings(new UpdateFieldsOnOpen { Val = true });

        var body = new Body();
        body.Append(Para(doc.Title, "Title"));
        body.Append(Para($"Kunde: {doc.Customer}"));
        body.Append(Para($"Stand: {doc.Date.ToLocalTime():dd.MM.yyyy}"));
        body.Append(TableOfContents());
        // Kein eigener Seitenumbruch: Überschrift 1 beginnt ohnehin auf einer neuen Seite.

        foreach (var s in doc.Sections) RenderSection(body, s, 1);

        body.Append(new SectionProperties(
            new PageSize { Width = 11906, Height = 16838 }, // A4
            new PageMargin { Top = 1134, Bottom = 1134, Left = 1134, Right = 1134, Header = 708, Footer = 708, Gutter = 0 }));
        main.Document = new Document(body);
        main.Document.Save();
    }

    private static void RenderSection(Body body, Section s, int level)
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
            }
        }
        foreach (var sub in s.Subsections) RenderSection(body, sub, level + 1);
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
