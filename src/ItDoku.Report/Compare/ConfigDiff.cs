using System.Text.RegularExpressions;

namespace ItDoku.Report.Compare;

/// <summary>
/// Line comparison (Myers) for redacted device configurations and for the order of firewall rules.
/// </summary>
public static partial class ConfigDiff
{
    /// <summary>At most this many changed lines per device in the report; the rest is only counted.</summary>
    public const int MaxLines = 300;

    /// <summary>
    /// From this many differences on, the shortest edit sequence is no longer searched. Memory for backtracking is about
    /// MaxEdits² integers (2000: around 16 MB per device).
    /// </summary>
    internal const int MaxEdits = 2000;

    /// <summary>At most this many steps (number of lines × differences); for very long texts the fallback applies
    /// earlier.</summary>
    internal const long MaxWork = 50_000_000;

    /// <summary>
    /// Lines that change on every read without anyone having changed the configuration (timestamps, size details).
    /// They do not count as a change.
    /// </summary>
    [GeneratedRegex(@"^\s*(!\s*Last configuration change at|!\s*NVRAM config last updated at|!\s*No configuration change since last restart|Current configuration\s*:|Building configuration|ntp clock-period\b)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex VolatileLine();

    internal static bool IsVolatile(string line) => VolatileLine().IsMatch(line);

    /// <summary>Changed lines of two configurations; null if they are equal (apart from volatile lines).</summary>
    public static ConfigChange? Compare(string device, string oldText, string newText, CancellationToken ct = default)
    {
        var a = Lines(oldText);
        var b = Lines(newText);
        var ordered = Script(a.Select(l => l.Text).ToList(), b.Select(l => l.Text).ToList(), ct: ct);
        var edits = ordered ?? Unordered(a.Select(l => l.Text).ToList(), b.Select(l => l.Text).ToList());
        if (edits.Count == 0) return null;
        // In the fallback all removals come first, then all insertions: show both sides when truncating.
        var shown = ordered ?? Balanced(edits);
        var lines = shown.Take(MaxLines)
            .Select(e => e.Removed ? new DiffLine(true, a[e.Index].Number, a[e.Index].Text) : new DiffLine(false, b[e.Index].Number, b[e.Index].Text))
            .ToList();
        return new ConfigChange(device, lines, edits.Count, Unordered: ordered is null);
    }

    /// <summary>Lines with their number in the original text, without volatile lines and without trailing spaces.</summary>
    private static List<(int Number, string Text)> Lines(string text) =>
        text.Replace("\r\n", "\n").Split('\n')
            .Select((l, i) => (Number: i + 1, Text: l.TrimEnd()))
            .Where(l => !IsVolatile(l.Text))
            .ToList();

    /// <summary>An edit: Removed with index into a, otherwise insertion with index into b.</summary>
    internal readonly record struct Edit(bool Removed, int Index);

    /// <summary>
    /// Shortest edit sequence after Myers (O((N+M)·D)); in reading order, removals before insertions at the same position.
    /// null if there are more than <paramref name="maxEdits"/> differences.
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

        // v[k] = furthest x on diagonal k; per step d only the slice ±(d+1) is stored for backtracking.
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
        // Backwards: one edit per step, then (in reading order) possibly equal lines that end a block.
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

        // Within a block without equal lines in between, first the old, then the new lines (more readable than Myers' mix).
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

    /// <summary>Fallback for very many differences: lines without a counterpart, without order (as multisets with
    /// counts).</summary>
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
