namespace ItDoku.Report;

/// <summary>
/// Formatneutrales Dokumentmodell. Wird aus den Rohdaten gebaut und von den Renderern
/// (Word, HTML) ausgegeben, damit alle Formate denselben Inhalt zeigen.
/// </summary>
public sealed class DocumentModel
{
    public required string Title { get; init; }
    public required string Customer { get; init; }
    public DateTimeOffset Date { get; init; } = DateTimeOffset.Now;
    public List<Section> Sections { get; } = [];
}

public sealed class Section(string title)
{
    public string Title { get; } = title;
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

    public Section Sub(string title)
    {
        var s = new Section(title);
        Subsections.Add(s);
        return s;
    }
}

public abstract record Block;

public sealed record ParagraphBlock(string Text, bool IsNote = false) : Block;

public sealed record TableBlock(IReadOnlyList<string>? Header, IReadOnlyList<IReadOnlyList<string>> Rows, bool IsKeyValue = false, string? Caption = null) : Block;
