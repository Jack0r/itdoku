using System.Text.RegularExpressions;

namespace ItDoku.Report.Compare;

/// <summary>
/// Zeilenvergleich (Myers) für geschwärzte Gerätekonfigurationen und für die Reihenfolge von Firewall-Regeln.
/// </summary>
public static partial class ConfigDiff
{
    /// <summary>Höchstens so viele geänderte Zeilen je Gerät im Bericht; der Rest wird nur gezählt.</summary>
    public const int MaxLines = 300;

    /// <summary>
    /// Ab so vielen Unterschieden wird nicht mehr nach der kürzesten Änderungsfolge gesucht. Speicher für das Zurückverfolgen etwa
    /// MaxEdits² Ganzzahlen (2000: rund 16 MB je Gerät).
    /// </summary>
    internal const int MaxEdits = 2000;

    /// <summary>Höchstens so viele Schritte (Zeilenzahl × Unterschiede); bei sehr langen Texten greift der Rückfall früher.</summary>
    internal const long MaxWork = 50_000_000;

    /// <summary>
    /// Zeilen, die sich bei jedem Lesen ändern, ohne dass jemand die Konfiguration geändert hat (Zeitstempel, Größenangaben).
    /// Sie zählen nicht als Änderung.
    /// </summary>
    [GeneratedRegex(@"^\s*(!\s*Last configuration change at|!\s*NVRAM config last updated at|!\s*No configuration change since last restart|Current configuration\s*:|Building configuration|ntp clock-period\b)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex VolatileLine();

    internal static bool IsVolatile(string line) => VolatileLine().IsMatch(line);

    /// <summary>Geänderte Zeilen zweier Konfigurationen; null, wenn sie (bis auf flüchtige Zeilen) gleich sind.</summary>
    public static ConfigChange? Compare(string device, string oldText, string newText, CancellationToken ct = default)
    {
        var a = Lines(oldText);
        var b = Lines(newText);
        var ordered = Script(a.Select(l => l.Text).ToList(), b.Select(l => l.Text).ToList(), ct: ct);
        var edits = ordered ?? Unordered(a.Select(l => l.Text).ToList(), b.Select(l => l.Text).ToList());
        if (edits.Count == 0) return null;
        // Im Rückfall stehen erst alle Entfernungen, dann alle Einfügungen: beim Kürzen beide Seiten zeigen.
        var shown = ordered ?? Balanced(edits);
        var lines = shown.Take(MaxLines)
            .Select(e => e.Removed ? new DiffLine(true, a[e.Index].Number, a[e.Index].Text) : new DiffLine(false, b[e.Index].Number, b[e.Index].Text))
            .ToList();
        return new ConfigChange(device, lines, edits.Count, Unordered: ordered is null);
    }

    /// <summary>Zeilen mit ihrer Nummer im Originaltext, ohne flüchtige Zeilen und ohne Leerzeichen am Zeilenende.</summary>
    private static List<(int Number, string Text)> Lines(string text) =>
        text.Replace("\r\n", "\n").Split('\n')
            .Select((l, i) => (Number: i + 1, Text: l.TrimEnd()))
            .Where(l => !IsVolatile(l.Text))
            .ToList();

    /// <summary>Eine Änderung: Removed mit Index in a, sonst Einfügung mit Index in b.</summary>
    internal readonly record struct Edit(bool Removed, int Index);

    /// <summary>
    /// Kürzeste Änderungsfolge nach Myers (O((N+M)·D)); in Lesereihenfolge, Entfernungen vor Einfügungen an derselben Stelle.
    /// null, wenn es mehr als <paramref name="maxEdits"/> Unterschiede sind.
    /// </summary>
    internal static List<Edit>? Script(IReadOnlyList<string> a, IReadOnlyList<string> b, int maxEdits = MaxEdits, CancellationToken ct = default)
    {
        var pre = 0;
        while (pre < a.Count && pre < b.Count && a[pre] == b[pre]) pre++;
        var suf = 0;
        while (suf < a.Count - pre && suf < b.Count - pre && a[a.Count - 1 - suf] == b[b.Count - 1 - suf]) suf++;
        int n = a.Count - pre - suf, m = b.Count - pre - suf;
        var max = n + m;
        if (max == 0) return [];
        maxEdits = (int)Math.Min(maxEdits, MaxWork / max);

        // v[k] = weitestes x auf Diagonale k; je Schritt d wird nur der Ausschnitt ±(d+1) für das Zurückverfolgen gespeichert.
        var off = max + 1;
        var v = new int[2 * max + 3];
        var trace = new List<int[]>();
        for (var d = 0; d <= Math.Min(max, maxEdits); d++)
        {
            if ((d & 63) == 0) ct.ThrowIfCancellationRequested();
            var snap = new int[2 * d + 3];
            Array.Copy(v, off - d - 1, snap, 0, snap.Length);
            trace.Add(snap);
            for (var k = -d; k <= d; k += 2)
            {
                var x = k == -d || (k != d && v[off + k - 1] < v[off + k + 1]) ? v[off + k + 1] : v[off + k - 1] + 1;
                var y = x - k;
                while (x < n && y < m && a[pre + x] == b[pre + y]) { x++; y++; }
                v[off + k] = x;
                if (x >= n && y >= m) return Backtrack(trace, n, m, pre);
            }
        }
        return null;
    }

    private static List<Edit> Backtrack(List<int[]> trace, int n, int m, int pre)
    {
        // Rückwärts: je Schritt eine Änderung, danach (in Lesereihenfolge) ggf. gleiche Zeilen, die einen Block beenden.
        var backwards = new List<(Edit Edit, bool EqualAfter)>();
        int x = n, y = m;
        for (var d = trace.Count - 1; d > 0; d--)
        {
            var snap = trace[d];
            int V(int k) => snap[k + d + 1];
            var k = x - y;
            var prevK = k == -d || (k != d && V(k - 1) < V(k + 1)) ? k + 1 : k - 1;
            var prevX = V(prevK);
            var prevY = prevX - prevK;
            var equal = false;
            while (x > prevX && y > prevY) { x--; y--; equal = true; }
            backwards.Add((x == prevX ? new Edit(false, pre + prevY) : new Edit(true, pre + prevX), equal));
            x = prevX;
            y = prevY;
        }
        backwards.Reverse();

        // Innerhalb eines Blocks ohne gleiche Zeilen dazwischen erst die alten, dann die neuen Zeilen (lesbarer als Myers' Mischung).
        var result = new List<Edit>(backwards.Count);
        var block = new List<Edit>();
        foreach (var (edit, equalAfter) in backwards)
        {
            block.Add(edit);
            if (!equalAfter) continue;
            Flush();
        }
        Flush();
        return result;

        void Flush()
        {
            result.AddRange(block.Where(e => e.Removed));
            result.AddRange(block.Where(e => !e.Removed));
            block.Clear();
        }
    }

    private static List<Edit> Balanced(List<Edit> edits)
    {
        var removed = edits.Where(e => e.Removed).ToList();
        var added = edits.Where(e => !e.Removed).ToList();
        var keepRemoved = Math.Min(removed.Count, Math.Max(MaxLines / 2, MaxLines - added.Count));
        return [.. removed.Take(keepRemoved), .. added];
    }

    /// <summary>Rückfall bei sehr vielen Unterschieden: Zeilen ohne Gegenstück, ohne Reihenfolge (als Mengen mit Anzahl).</summary>
    internal static List<Edit> Unordered(IReadOnlyList<string> a, IReadOnlyList<string> b)
    {
        var count = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var l in b) count[l] = count.GetValueOrDefault(l) + 1;
        var edits = new List<Edit>();
        for (var i = 0; i < a.Count; i++)
        {
            if (count.GetValueOrDefault(a[i]) > 0) count[a[i]]--;
            else edits.Add(new Edit(true, i));
        }
        var left = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var l in a) left[l] = left.GetValueOrDefault(l) + 1;
        for (var i = 0; i < b.Count; i++)
        {
            if (left.GetValueOrDefault(b[i]) > 0) left[b[i]]--;
            else edits.Add(new Edit(false, i));
        }
        return edits;
    }
}
