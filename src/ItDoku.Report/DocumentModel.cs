namespace ItDoku.Report;

/// <summary>
/// Format-neutral document model. Built from the raw data and output by the renderers (Word, HTML), so that all formats show
/// the same content.
/// </summary>
public sealed class DocumentModel
{
    public required string Title { get; init; }
    public required string Customer { get; init; }
    public DateTimeOffset Date { get; init; } = DateTimeOffset.Now;
    public List<Section> Sections { get; } = [];
    /// <summary>Customer logo from the document edits (PNG or JPEG, already checked); null: none.</summary>
    public byte[]? Logo { get; set; }
    /// <summary>Effective company template (details, accent color, company logo); without a template the previous
    /// colors.</summary>
    public DocumentStyle Style { get; set; } = DocumentStyle.Default;
    /// <summary>
    /// Compact (change report): in Word without cover page and table of contents, chapters without page break; header and
    /// footer, colors and confidentiality note as in the main document.
    /// </summary>
    public bool Compact { get; set; }

    /// <summary>All maps in the document, in reading order (for the draw.io file).</summary>
    public IReadOnlyList<MapDrawing> Figures()
    {
        var result = new List<MapDrawing>();
        void Walk(Section s)
        {
            result.AddRange(s.Blocks.OfType<FigureBlock>().Select(f => f.Drawing));
            foreach (var sub in s.Subsections) Walk(sub);
        }
        foreach (var s in Sections) Walk(s);
        return result;
    }
}

public sealed class Section(string title)
{
    public string Title { get; } = title;
    /// <summary>Fixed identifier of a chapter (top level only, see DocumentBuilder.Chapters); the document edits refer to
    /// it.</summary>
    public string? Id { get; set; }
    /// <summary>Identifier of a device section that the network map links to (see SectionKeys).</summary>
    public string? Key { get; set; }
    public List<Block> Blocks { get; } = [];
    public List<Section> Subsections { get; } = [];

    public Section Paragraph(string text)
    {
        Blocks.Add(new ParagraphBlock(text));
        return this;
    }

    public Section Note(string text)
    {
        Blocks.Add(new ParagraphBlock(text, IsNote: true));
        return this;
    }

    public Section KeyValues(params (string Key, string? Value)[] rows)
    {
        var filtered = rows.Where(r => !string.IsNullOrWhiteSpace(r.Value)).Select(r => new[] { r.Key, r.Value! }).ToList();
        if (filtered.Count > 0) Blocks.Add(new TableBlock(null, filtered, IsKeyValue: true));
        return this;
    }

    public Section Table(IReadOnlyList<string> header, IEnumerable<IReadOnlyList<string>> rows, string? caption = null)
    {
        var list = rows.ToList();
        if (list.Count > 0) Blocks.Add(new TableBlock(header, list, Caption: caption));
        return this;
    }

    public Section Figure(MapDrawing drawing)
    {
        Blocks.Add(new FigureBlock(drawing));
        return this;
    }

    public Section Sub(string title)
    {
        var s = new Section(title);
        Subsections.Add(s);
        return s;
    }
}

public abstract record Block;

public sealed record ParagraphBlock(string Text, bool IsNote = false) : Block;

/// <summary>Network map; every format draws the same laid-out map.</summary>
public sealed record FigureBlock(MapDrawing Drawing) : Block;

public sealed record TableBlock(IReadOnlyList<string>? Header, IReadOnlyList<IReadOnlyList<string>> Rows, bool IsKeyValue = false, string? Caption = null) : Block;
