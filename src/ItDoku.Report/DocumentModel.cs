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
    /// <summary>Kundenlogo aus der Redaktion (PNG oder JPEG, schon geprüft); null: keins.</summary>
    public byte[]? Logo { get; set; }
    /// <summary>Wirksame Firmenvorlage (Angaben, Akzentfarbe, Firmenlogo); ohne Vorlage die bisherigen Farben.</summary>
    public DocumentStyle Style { get; set; } = DocumentStyle.Default;
    /// <summary>
    /// Kompakt (Änderungsbericht): in Word ohne Deckblatt und Inhaltsverzeichnis, Kapitel ohne Seitenumbruch; Kopf- und Fußzeile,
    /// Farben und Vermerk wie im Hauptdokument.
    /// </summary>
    public bool Compact { get; set; }

    /// <summary>Alle Karten im Dokument, in Lesereihenfolge (für die draw.io-Datei).</summary>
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
    /// <summary>Feste Kennung eines Kapitels (nur oberste Ebene, siehe DocumentBuilder.Chapters); die Redaktion bezieht sich darauf.</summary>
    public string? Id { get; set; }
    /// <summary>Kennung eines Geräteabschnitts, auf den die Netzwerkkarte verweist (siehe SectionKeys).</summary>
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

/// <summary>Netzwerkkarte; jedes Format zeichnet dieselbe angeordnete Karte.</summary>
public sealed record FigureBlock(MapDrawing Drawing) : Block;

public sealed record TableBlock(IReadOnlyList<string>? Header, IReadOnlyList<IReadOnlyList<string>> Rows, bool IsKeyValue = false, string? Caption = null) : Block;
