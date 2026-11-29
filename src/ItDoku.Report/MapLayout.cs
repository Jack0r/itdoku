namespace ItDoku.Report;

public sealed record MapBox(string Id, string Label, MapNodeKind Kind, double X, double Y)
{
    public string? Detail { get; init; }
    public string? Key { get; init; }
    public bool StpRoot { get; init; }
    public int Endpoints { get; init; }
    /// <summary>Zusammengefasste nicht gelesene Nachbarn (Anzahl), sonst 0.</summary>
    public int Grouped { get; init; }
    public required string Tooltip { get; init; }
    public double W => MapLayout.BoxWidth;
    public double H => MapLayout.BoxHeight;
}

/// <summary>Eine Linie je Gerätepaar; <see cref="Count"/> Verbindungen (z. B. LAG-Mitglieder) zusammengefasst.</summary>
public sealed record MapLine(string A, string B, double X1, double Y1, double X2, double Y2)
{
    public int Count { get; init; } = 1;
    /// <summary>Alle Verbindungen nur aus MAC-Tabellen abgeleitet.</summary>
    public bool Derived { get; init; }
    /// <summary>Alle Verbindungen des Paars von STP blockiert (sonst nur ein Teil, siehe <see cref="BlockedCount"/>).</summary>
    public bool Blocked { get; init; }
    public int BlockedCount { get; init; }
    public bool ToUnread { get; init; }
    public required string Tooltip { get; init; }
}

/// <summary>Fertig angeordnete Karte; HTML, Word und draw.io zeichnen daraus dasselbe Bild.</summary>
public sealed class MapDrawing
{
    public required string Title { get; init; }
    public double Width { get; init; }
    public double Height { get; init; }
    public List<MapBox> Boxes { get; } = [];
    public List<MapLine> Lines { get; } = [];
    /// <summary>Oberkante des Bereichs der Kästen ohne Linie (null = keiner).</summary>
    public double? LooseTop { get; init; }
    /// <summary>Überschrift dieses Bereichs.</summary>
    public string LooseTitle { get; init; } = MapLayout.DefaultLooseTitle;
}

/// <summary>
/// Ebenen-Layout: Je zusammenhängendem Teil ausgehend von der STP-Root-Bridge (sonst vom Netzwerkgerät mit den meisten
/// Verbindungen) nach Abstand; innerhalb einer Ebene nach der Lage der Geräte darüber. Bei gleichen Daten immer gleich
/// (Grundlage für den Vergleich zweier Läufe).
/// </summary>
internal static class MapLayout
{
    public const double BoxWidth = 170;
    public const double BoxHeight = 60;
    private const double GapX = 24;
    private const double GapY = 70;
    private const double ComponentGap = 60;
    private const double Margin = 20;
    private const double LooseHeader = 30;
    /// <summary>Geräte je Zeile; breitere Ebenen werden umbrochen, damit die Karte auf eine Seite passt.</summary>
    private const int MaxPerRow = 8;
    /// <summary>Ab so vielen nicht gelesenen Nachbarn mit nur dieser einen Verbindung an einem Gerät: ein Sammelkasten (IP-Telefone, APs).</summary>
    internal const int MaxUnreadLeaves = 6;

    private static readonly MapNodeKind[] KindOrder =
        [MapNodeKind.Network, MapNodeKind.Subnet, MapNodeKind.Hypervisor, MapNodeKind.Server, MapNodeKind.Storage, MapNodeKind.Ups, MapNodeKind.Unread];

    internal const string DefaultLooseTitle = "Ohne erkannte Verbindung";

    public static MapDrawing Build(NetworkGraph graph, string title, string looseTitle = DefaultLooseTitle)
    {
        var nodes = graph.Nodes.ToDictionary(n => n.Id, StringComparer.Ordinal);
        var neighbors = graph.Nodes.ToDictionary(n => n.Id, _ => new SortedSet<string>(StringComparer.Ordinal), StringComparer.Ordinal);
        foreach (var l in graph.Links)
        {
            neighbors[l.A].Add(l.B);
            neighbors[l.B].Add(l.A);
        }

        // Nicht gelesene Blätter je Gerät zusammenfassen.
        var groupOf = new Dictionary<string, string>(StringComparer.Ordinal);
        var groups = new List<MapNode>();
        var groupMembers = new Dictionary<string, List<MapNode>>(StringComparer.Ordinal);
        foreach (var g in graph.Nodes.Where(n => n.Kind == MapNodeKind.Unread && neighbors[n.Id].Count == 1 && !n.StpRoot)
                     .GroupBy(n => neighbors[n.Id].Min!).Where(g => g.Count() > MaxUnreadLeaves).OrderBy(g => g.Key, StringComparer.Ordinal))
        {
            var id = $"grp:{g.Key}";
            foreach (var n in g) groupOf[n.Id] = id;
            groups.Add(new MapNode(id, $"{g.Count()} weitere Nachbarn", MapNodeKind.Unread) { Detail = "LLDP/CDP, nicht gelesen" });
            groupMembers[id] = g.OrderBy(n => n.Label, StringComparer.OrdinalIgnoreCase).ToList();
        }
        string Map(string id) => groupOf.GetValueOrDefault(id, id);
        var shown = graph.Nodes.Where(n => !groupOf.ContainsKey(n.Id)).Concat(groups).ToDictionary(n => n.Id, StringComparer.Ordinal);

        // Linien je Paar
        var pairs = graph.Links
            .GroupBy(l => string.CompareOrdinal(Map(l.A), Map(l.B)) < 0 ? (Map(l.A), Map(l.B)) : (Map(l.B), Map(l.A)))
            .OrderBy(g => g.Key.Item1, StringComparer.Ordinal).ThenBy(g => g.Key.Item2, StringComparer.Ordinal).ToList();
        var adjacency = shown.Keys.ToDictionary(k => k, _ => new SortedSet<string>(StringComparer.Ordinal), StringComparer.Ordinal);
        foreach (var p in pairs)
        {
            adjacency[p.Key.Item1].Add(p.Key.Item2);
            adjacency[p.Key.Item2].Add(p.Key.Item1);
        }

        // Teile und Ebenen
        var positions = new Dictionary<string, (double X, double Y)>(StringComparer.Ordinal);
        var placed = new HashSet<string>(StringComparer.Ordinal);
        double x0 = Margin, maxBottom = Margin;
        var order = shown.Values.OrderByDescending(n => n.StpRoot).ThenBy(n => n.Kind == MapNodeKind.Network ? 0 : 1)
            .ThenByDescending(n => adjacency[n.Id].Count).ThenBy(n => n.Label, StringComparer.OrdinalIgnoreCase).ThenBy(n => n.Id, StringComparer.Ordinal);
        var loose = new List<MapNode>();
        foreach (var root in order)
        {
            if (placed.Contains(root.Id)) continue;
            if (adjacency[root.Id].Count == 0)
            {
                placed.Add(root.Id);
                loose.Add(root);
                continue;
            }
            var levels = new List<List<string>> { new() { root.Id } };
            placed.Add(root.Id);
            while (true)
            {
                var next = levels[^1].SelectMany(id => adjacency[id]).Where(id => !placed.Contains(id)).Distinct(StringComparer.Ordinal).ToList();
                if (next.Count == 0) break;
                foreach (var id in next) placed.Add(id);
                levels.Add(next);
            }

            // Zeilen: Ebene nach Lage der Nachbarn in der Zeile darüber, breite Ebenen umbrochen.
            var rows = new List<List<string>>();
            var index = new Dictionary<string, double>(StringComparer.Ordinal);
            foreach (var level in levels)
            {
                var sorted = level
                    .OrderBy(id => adjacency[id].Where(index.ContainsKey).Select(n => index[n]).DefaultIfEmpty(double.MaxValue).Average())
                    .ThenBy(id => Array.IndexOf(KindOrder, shown[id].Kind)).ThenBy(id => shown[id].Label, StringComparer.OrdinalIgnoreCase)
                    .ThenBy(id => id, StringComparer.Ordinal).ToList();
                for (var i = 0; i < sorted.Count; i += MaxPerRow) rows.Add(sorted.Skip(i).Take(MaxPerRow).ToList());
                for (var i = 0; i < sorted.Count; i++) index[sorted[i]] = i % MaxPerRow;
            }
            var width = rows.Max(r => r.Count) * (BoxWidth + GapX) - GapX;
            for (var r = 0; r < rows.Count; r++)
            {
                var rowWidth = rows[r].Count * (BoxWidth + GapX) - GapX;
                var left = x0 + (width - rowWidth) / 2;
                for (var i = 0; i < rows[r].Count; i++)
                    positions[rows[r][i]] = (left + i * (BoxWidth + GapX), Margin + r * (BoxHeight + GapY));
            }
            maxBottom = Math.Max(maxBottom, Margin + rows.Count * (BoxHeight + GapY) - GapY);
            x0 += width + ComponentGap;
        }

        double? looseTop = null;
        if (loose.Count > 0)
        {
            looseTop = positions.Count > 0 ? maxBottom + GapY : Margin;
            var top = looseTop.Value + LooseHeader;
            var sorted = loose.OrderBy(n => Array.IndexOf(KindOrder, n.Kind)).ThenBy(n => n.Label, StringComparer.OrdinalIgnoreCase).ToList();
            for (var i = 0; i < sorted.Count; i++)
                positions[sorted[i].Id] = (Margin + i % MaxPerRow * (BoxWidth + GapX), top + i / MaxPerRow * (BoxHeight + GapY));
            maxBottom = top + ((sorted.Count - 1) / MaxPerRow + 1) * (BoxHeight + GapY) - GapY;
        }

        var drawing = new MapDrawing
        {
            Title = title,
            Width = Math.Max(positions.Values.Select(p => p.X + BoxWidth).DefaultIfEmpty(0).Max(), loose.Count > 0 ? 400 : 0) + Margin,
            Height = maxBottom + Margin,
            LooseTop = looseTop,
            LooseTitle = looseTitle,
        };
        foreach (var n in shown.Values.OrderBy(n => n.Id, StringComparer.Ordinal))
        {
            var (x, y) = positions[n.Id];
            var members = groupMembers.GetValueOrDefault(n.Id);
            drawing.Boxes.Add(new MapBox(n.Id, n.Label, n.Kind, x, y)
            {
                Detail = n.Detail, Key = n.Key, StpRoot = n.StpRoot, Endpoints = n.Endpoints, Grouped = members?.Count ?? 0,
                Tooltip = members is null
                    ? string.Join("\n", new[] { n.Label, n.Detail, KindText(n.Kind), n.StpRoot ? "STP-Root-Bridge" : null,
                        n.Endpoints > 0 ? $"{n.Endpoints} Endgeräte an Access-Ports" : null }.Where(t => t is not null))
                    : string.Join("\n", members.Take(40).Select(m => m.Detail is null ? m.Label : $"{m.Label} ({m.Detail})"))
                      + (members.Count > 40 ? $"\n… und {members.Count - 40} weitere" : ""),
            });
        }
        foreach (var p in pairs)
        {
            var (a, b) = (positions[p.Key.Item1], positions[p.Key.Item2]);
            var (x1, y1, x2, y2) = Ends(a, b);
            var grouped = groupMembers.ContainsKey(p.Key.Item1) || groupMembers.ContainsKey(p.Key.Item2);
            drawing.Lines.Add(new MapLine(p.Key.Item1, p.Key.Item2, x1, y1, x2, y2)
            {
                // Zum Sammelkasten: je Nachbar eine Verbindung, keine parallelen Links; die Anzahl steht im Kasten.
                Count = grouped ? 1 : p.Count(),
                Derived = p.All(l => l.Derived),
                // Ein blockierter Zweitlink macht die Verbindung nicht rot: Der andere leitet weiter.
                Blocked = p.All(l => l.Blocked),
                BlockedCount = p.Count(l => l.Blocked),
                ToUnread = shown[p.Key.Item1].Kind == MapNodeKind.Unread || shown[p.Key.Item2].Kind == MapNodeKind.Unread,
                Tooltip = string.Join("\n", p.Take(20).Select(l => LinkText(l, nodes))) + (p.Count() > 20 ? $"\n… und {p.Count() - 20} weitere" : ""),
            });
        }
        return drawing;
    }

    /// <summary>Von Kastenrand zu Kastenrand: übereinander oben/unten, in einer Zeile seitlich.</summary>
    private static (double, double, double, double) Ends((double X, double Y) a, (double X, double Y) b)
    {
        if (Math.Abs(a.Y - b.Y) < 0.5)
        {
            var (l, r) = a.X < b.X ? (a, b) : (b, a);
            return (l.X + BoxWidth, l.Y + BoxHeight / 2, r.X, r.Y + BoxHeight / 2);
        }
        var (u, d) = a.Y < b.Y ? (a, b) : (b, a);
        return (u.X + BoxWidth / 2, u.Y + BoxHeight, d.X + BoxWidth / 2, d.Y);
    }

    internal static string LinkText(MapLink l, IReadOnlyDictionary<string, MapNode> nodes) =>
        $"{nodes[l.A].Label} {l.PortA} ↔ {nodes[l.B].Label} {l.PortB}".Replace("  ", " ", StringComparison.Ordinal).Trim()
        + $" ({SourceText(l)}{(l.Blocked ? ", STP blockiert" : "")})";

    internal static string SourceText(MapLink l) => l.Source switch
    {
        MapLinkSource.Lldp => l.BothSides ? "LLDP, beidseitig" : "LLDP",
        MapLinkSource.Cdp => l.BothSides ? "CDP, beidseitig" : "CDP",
        MapLinkSource.MacTable => l.BothSides ? "MAC-Tabellen, beidseitig" : "MAC-Tabelle, abgeleitet",
        MapLinkSource.Address => "Adresse im Subnetz",
        _ => throw new ArgumentOutOfRangeException(nameof(l), l.Source, null),
    };

    internal static string KindText(MapNodeKind kind) => kind switch
    {
        MapNodeKind.Network => "Netzwerkgerät",
        MapNodeKind.Server => "Server",
        MapNodeKind.Hypervisor => "Hypervisor-Host",
        MapNodeKind.Storage => "Speichersystem",
        MapNodeKind.Ups => "USV",
        MapNodeKind.Unread => "nicht gelesen (nur als Nachbar bekannt)",
        MapNodeKind.Subnet => "IPv4-Subnetz",
        _ => throw new ArgumentOutOfRangeException(nameof(kind), kind, null),
    };
}
