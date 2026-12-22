using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using ItDoku.Collectors.NetCli;
using static ItDoku.Collectors.NetCli.NetCliParser;

namespace ItDoku.Collectors.StorageCli;

/// <summary>
/// Evaluates the outputs of the storage CLIs. The result is structured the same for all platforms: system, controllers, disks,
/// groups (RAID or disk groups), pools, volumes, hosts, mappings, replication, events and problems (what the system itself
/// reports as a problem). Columns are found via their heading, not via fixed positions: the widths change with the firmware.
/// What is not recognized stays empty; the raw outputs are additionally in a file.
/// </summary>
internal static partial class StorageCliParser
{
    internal const int MaxRows = 5000;

    public static JsonObject Parse(StoragePlatform platform, IReadOnlyDictionary<string, string> outputs)
    {
        // MSA status lines ("Success: …") need no filter of their own: tables end at them, fields read only their key.
        string Out(string key) => outputs.TryGetValue(key, out var v) ? CapLines(v) : "";
        var result = new JsonObject
        {
            ["system"] = new JsonObject(),
            ["controllers"] = new JsonArray(),
            ["disks"] = new JsonArray(),
            ["groups"] = new JsonArray(),
            ["pools"] = new JsonArray(),
            ["volumes"] = new JsonArray(),
            ["hosts"] = new JsonArray(),
            ["mappings"] = new JsonArray(),
            ["replication"] = new JsonArray(),
            ["events"] = new JsonArray(),
        };
        switch (platform.Id)
        {
            case StoragePlatforms.HpeMsa or StoragePlatforms.DellMe:
                Msa(Out, result);
                break;
            case StoragePlatforms.Nimble:
                Nimble(Out, result);
                break;
            case StoragePlatforms.Eternus:
                Eternus(Out, result);
                break;
        }
        result["problems"] = Problems(result);
        return result;
    }

    // ---------- HPE MSA / Dell PowerVault ME ----------

    private static void Msa(Func<string, string> output, JsonObject r)
    {
        var system = (JsonObject)r["system"]!;
        var text = output("system");
        Set(system, "name", Field(text, "System Name"));
        Set(system, "vendor", Field(text, "Vendor Name"));
        Set(system, "model", Field(text, "Product ID"));
        Set(system, "serial", Field(text, "Midplane Serial Number"));
        Set(system, "health", Field(text, "Health"));
        Set(system, "healthReason", Field(text, "Health Reason"));
        Set(system, "firmware", Field(output("versions"), "Bundle Version"));

        foreach (var block in NetCliParser.Blocks(output("controllers"), MsaControllerStart()))
            if (Field(block, "Controller ID") is { } id)
                Add(r, "controllers", Row(("name", "Controller " + id), ("serial", Field(block, "Serial Number")),
                    ("status", Field(block, "Health") ?? Field(block, "Status")), ("ip", Field(block, "IP Address"))));

        foreach (var c in HeaderTable(output("disks"), "Location"))
            Add(r, "disks", Row(("location", c.Get("Location")), ("serial", c.Get("Serial")), ("type", c.Get("Description")),
                ("size", c.Get("Size")), ("status", c.Get("Health")), ("usage", c.Get("Usage")), ("pool", c.Get("Pool"))));
        foreach (var c in HeaderTable(output("pools"), "Name", "Avail"))
            Add(r, "pools", Row(("name", c.Get("Name")), ("size", c.Get("Total")), ("free", c.Get("Avail")), ("status", c.Get("Health"))));
        foreach (var c in HeaderTable(output("diskGroups"), "Name", "RAID"))
            Add(r, "groups", Row(("name", c.Get("Name")), ("pool", c.Get("Pool")), ("raid", c.Get("RAID")), ("size", c.Get("Size")),
                ("free", c.Get("Free")), ("status", c.Get("Health"))));
        foreach (var c in HeaderTable(output("volumes"), "Pool", "Name"))
            Add(r, "volumes", Row(("name", c.Get("Name")), ("pool", c.Get("Pool")), ("size", c.Get("Total")), ("used", c.Get("Alloc")),
                ("status", c.Get("Health"))));
        // Only discovered initiators have no name: then the identifier (WWN, IQN) is used as the name.
        foreach (var c in HeaderTable(output("initiators"), "Nickname"))
            if (c.Get("ID") is { } id)
                Add(r, "hosts", Row(("name", c.Get("Nickname") ?? id), ("ids", id), ("type", c.Get("Host")), ("access", c.Get("Mapped"))));

        // "show maps": per volume a header "Volume View [… Name (Vol1) ] Mapping:", followed by a table of mappings.
        foreach (var block in NetCliParser.Blocks(output("maps"), MsaMapHead()))
        {
            if (MsaMapHead().Match(block) is not { Success: true } head) continue;
            var volume = head.Groups[1].Value;
            foreach (var c in HeaderTable(block, "Ports"))
                Add(r, "mappings", Row(("volume", volume), ("host", c.Get("Nickname") ?? c.Get("Identifier")), ("lun", c.Get("LUN")),
                    ("ports", c.Get("Ports")), ("access", c.Get("Access"))));
        }

        foreach (var line in Lines(output("events")))
            if (MsaEvent().Match(line) is { Success: true } e && e.Groups[2].Value is "WARNING" or "ERROR" or "CRITICAL")
                Add(r, "events", Row(("time", e.Groups[1].Value), ("severity", e.Groups[2].Value), ("text", e.Groups[3].Value)));
    }

    [GeneratedRegex(@"^\s*Controller ID\s*:", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 1000)]
    private static partial Regex MsaControllerStart();

    [GeneratedRegex(@"^Volume View\b[^\n]*?\bName \(([^)\n]*)\)", RegexOptions.Multiline | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 1000)]
    private static partial Regex MsaMapHead();

    /// <summary>"2024-05-01 09:00:00 [314] #A1234: Controller A WARNING text".</summary>
    [GeneratedRegex(@"^\s*(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+\[\d+\]\s+#\S+\s+\S+\s+\S+\s+(INFORMATIONAL|WARNING|ERROR|CRITICAL|RESOLVED)\s+(.*)$", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 1000)]
    private static partial Regex MsaEvent();

    // ---------- HPE Nimble / Alletra 6000 ----------

    private static void Nimble(Func<string, string> output, JsonObject r)
    {
        var system = (JsonObject)r["system"]!;
        var group = output("group");
        Set(system, "name", Field(group, "Group name"));
        Set(system, "firmware", Field(group, "Version current") ?? Field(group, "Version"));
        system["vendor"] = "HPE";
        // Model and serial number from the first array of the group; the status is the worst of all arrays.
        var arrays = DashTable(output("arrays")).ToList();
        foreach (var a in arrays)
        {
            Set(system, "model", a.Get("Model"));
            Set(system, "serial", a.Get("Serial"));
        }
        Set(system, "health", arrays.Select(a => a.Get("Status")).FirstOrDefault(s => !IsGood(s)) ?? arrays.Select(a => a.Get("Status")).FirstOrDefault());
        foreach (var c in DashTable(output("controllers")))
            Add(r, "controllers", Row(("name", c.Get("Name")), ("status", c.Get("State") ?? c.Get("Status"))));
        foreach (var d in DashTable(output("disks")))
            Add(r, "disks", Row(("location", d.Get("Slot")), ("serial", d.Get("Serial")), ("type", d.Get("Type")), ("size", d.Sized("Size")),
                ("status", d.Get("Disk State") ?? d.Get("State"))));
        foreach (var p in DashTable(output("pools")))
            Add(r, "pools", Row(("name", p.Get("Name")), ("size", p.Sized("Capacity")), ("free", p.Sized("Free")), ("used", p.Sized("Usage"))));
        foreach (var v in DashTable(output("volumes")))
            Add(r, "volumes", Row(("name", v.Get("Name")), ("pool", v.Get("Pool")), ("size", v.Sized("Size")), ("used", v.Sized("Usage")),
                ("status", v.Get("Online") is { } online ? (online.Equals("Yes", StringComparison.OrdinalIgnoreCase) ? "online" : "offline") : null)));
        // Initiator groups: "Initiators" there is a count, not an identifier.
        foreach (var g in DashTable(output("initiatorGroups")))
            Add(r, "hosts", Row(("name", g.Get("Name")), ("type", g.Get("Protocol"))));
        foreach (var p in DashTable(output("partners")))
            Add(r, "replication", Row(("name", p.Get("Name")), ("partner", p.Get("Hostname")), ("status", p.Get("Status"))));
        foreach (var v in DashTable(output("volumeCollections")))
            if (v.Get("Partner") is { } partner)
                Add(r, "replication", Row(("name", v.Get("Name")), ("partner", partner), ("status", v.Get("Status"))));
    }

    // ---------- Fujitsu ETERNUS DX/AF ----------

    private static void Eternus(Func<string, string> output, JsonObject r)
    {
        var system = (JsonObject)r["system"]!;
        var enclosure = Brackets(output("enclosure"));
        Set(system, "name", Brackets(output("name")).GetValueOrDefault("Name") ?? enclosure.GetValueOrDefault("Storage System Name"));
        system["vendor"] = "Fujitsu";
        Set(system, "model", enclosure.GetValueOrDefault("Model Name"));
        Set(system, "serial", enclosure.GetValueOrDefault("Serial Number"));
        Set(system, "firmware", enclosure.GetValueOrDefault("Firmware Version"));
        Set(system, "health", Brackets(output("status")).GetValueOrDefault("Summary Status") ?? enclosure.GetValueOrDefault("Status"));

        foreach (var d in DashTable(output("disks")))
            Add(r, "disks", Row(("location", d.Get("Location")), ("status", d.Get("Status")), ("size", d.Get("Size")), ("type", d.Get("Type")),
                ("usage", d.Get("Usage"))));
        foreach (var g in DashTable(output("raidGroups")))
            Add(r, "groups", Row(("name", g.Get("Name")), ("raid", g.Get("Level")), ("status", g.Get("Status")), ("size", g.Sized("Total")),
                ("free", g.Sized("Free"))));
        foreach (var p in DashTable(output("pools")))
            Add(r, "pools", Row(("name", p.Get("Name")), ("raid", p.Get("Level")), ("status", p.Get("Status")), ("size", p.Sized("Total")),
                ("used", p.Sized("Used"))));
        foreach (var v in DashTable(output("volumes")))
            Add(r, "volumes", Row(("name", v.Get("Name")), ("status", v.Get("Status")), ("size", v.Sized("Size")), ("pool", v.Nth("Name", 1))));
        // Host affinity: port group, host group and LUN group, each with "Name" in the heading. ETERNUS maps LUN groups, not
        // individual volumes.
        foreach (var a in DashTable(output("hostAffinity")))
            Add(r, "mappings", Row(("ports", a.Nth("Name", 0)), ("host", a.Nth("Name", 1)),
                ("volume", a.Nth("Name", 2) is { } lunGroup ? Tr($"LUN group {lunGroup}") : null)));
    }

    /// <summary>"key   [value]", also two pairs on one line; the first value per key applies.</summary>
    internal static Dictionary<string, string> Brackets(string text)
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var line in Lines(text))
            foreach (Match m in BracketPair().Matches(line))
                if (NetCliParser.Text(m.Groups[2].Value) is { } value)
                    result.TryAdd(m.Groups[1].Value.Trim(), value);
        return result;
    }

    [GeneratedRegex(@"([A-Za-z][^\[\]]*?)\s*\[([^\]]*)\]", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 1000)]
    private static partial Regex BracketPair();

    // ---------- Tables ----------

    /// <summary>A table row: values per column heading, in column order.</summary>
    internal sealed class TableRow(IReadOnlyList<(string Header, string? Value)> cells)
    {
        /// <summary>
        /// Value of the column with exactly this heading, otherwise of the first whose heading contains the text
        /// (case-insensitive). On MSA each heading word has a column: "Health" is then not "Health Reason".
        /// </summary>
        public string? Get(string header) => Index(header) is var i and >= 0 ? cells[i].Value : null;

        /// <summary>Like <see cref="Get"/>, but a number with the unit from the heading ("Size (MiB)" → "2048 MiB").</summary>
        public string? Sized(string header)
        {
            if (Index(header) is not (var i and >= 0) || cells[i].Value is not { } value) return null;
            return NumberOnly().IsMatch(value) && UnitInHeader().Match(cells[i].Header) is { Success: true } unit ? $"{value} {unit.Groups[1].Value}" : value;
        }

        private int Index(string header)
        {
            for (var i = 0; i < cells.Count; i++)
                if (cells[i].Header.Equals(header, StringComparison.OrdinalIgnoreCase)) return i;
            for (var i = 0; i < cells.Count; i++)
                if (cells[i].Header.Contains(header, StringComparison.OrdinalIgnoreCase)) return i;
            return -1;
        }

        /// <summary>Value of the n-th column (from 0) whose heading contains the text.</summary>
        public string? Nth(string header, int n) =>
            cells.Where(c => c.Header.Contains(header, StringComparison.OrdinalIgnoreCase)).Skip(n).Select(c => c.Value).FirstOrDefault();
    }

    [GeneratedRegex(@"\(\s*([KMGTP]i?B)\s*\)", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 1000)]
    private static partial Regex UnitInHeader();

    [GeneratedRegex(@"^\d+(?:[.,]\d+)?$", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 1000)]
    private static partial Regex NumberOnly();

    /// <summary>
    /// Table with one heading line (MSA/ME): each heading word is a column; a value belongs to the last column that starts at
    /// most one character after the value's start; several words of one column are joined. An empty first column (initiator
    /// without name) is allowed. Ends at the first empty or status line ("Info:", "Success:").
    /// </summary>
    /// <param name="mustContain">Word the heading must contain.</param>
    internal static IEnumerable<TableRow> HeaderTable(string text, string firstHeader, string? mustContain = null)
    {
        var lines = Lines(text).ToList();
        var at = lines.FindIndex(l => l.TrimStart().StartsWith(firstHeader + " ", StringComparison.Ordinal) && Word().Matches(l).Count >= 3
                                      && (mustContain is null || Word().Matches(l).Any(w => w.Value == mustContain)));
        if (at < 0) yield break;
        var columns = Word().Matches(lines[at]).Select(m => (Start: m.Index, Name: m.Value)).ToList();
        var rows = 0;
        for (var j = at + 1; j < lines.Count; j++)
        {
            var line = lines[j];
            if (DashLineOnly().IsMatch(line)) continue;
            if (string.IsNullOrWhiteSpace(line) || IsStatusLine(line)) yield break;
            var cells = columns.Select(c => (c.Name, Words: new List<string>())).ToList();
            foreach (Match w in Word().Matches(line))
                cells[Math.Max(0, columns.FindLastIndex(c => c.Start <= w.Index + 1))].Words.Add(w.Value);
            if (++rows > MaxRows) yield break;
            yield return new TableRow(cells.Select(c => (c.Name, Text(string.Join(' ', c.Words)))).ToList());
        }
    }

    [GeneratedRegex(@"^\s*[-=]{3,}\s*$", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 1000)]
    private static partial Regex DashLineOnly();

    /// <summary>Status and footer lines of the MSA CLI: "Success: …", "Info: …", "Warning: …", "Error: …".</summary>
    private static bool IsStatusLine(string line)
    {
        var t = line.TrimStart();
        return t.StartsWith("Success:", StringComparison.Ordinal) || t.StartsWith("Info:", StringComparison.Ordinal)
               || t.StartsWith("Warning:", StringComparison.Ordinal) || t.StartsWith("Error:", StringComparison.Ordinal);
    }

    /// <summary>
    /// Table with a dash line under the heading (Nimble "----+----", ETERNUS "---- -------"): the dash groups define the
    /// columns. Headings can span two lines; a word belongs to the column in which it starts. Rows up to the next empty or dash
    /// line.
    /// </summary>
    internal static IEnumerable<TableRow> DashTable(string text)
    {
        var lines = Lines(text).ToList();
        var rows = 0;
        for (var i = 0; i < lines.Count; i++)
        {
            if (!DashGroups().IsMatch(lines[i])) continue;
            var spans = DashGroup().Matches(lines[i]).Select(m => (Start: m.Index, End: m.Index + m.Length)).ToList();
            if (spans.Count < 2) continue;
            // Heading: the non-empty lines directly above (without dash lines).
            var headerLines = new List<string>();
            for (var h = i - 1; h >= 0 && !string.IsNullOrWhiteSpace(lines[h]) && !DashGroups().IsMatch(lines[h]); h--) headerLines.Insert(0, lines[h]);
            if (headerLines.Count == 0) continue;
            var headers = spans.Select(_ => new List<string>()).ToList();
            foreach (var line in headerLines)
                foreach (Match w in Word().Matches(line))
                    headers[Column(spans, w.Index)].Add(w.Value);
            var names = headers.Select(h => string.Join(' ', h)).ToList();
            for (var j = i + 1; j < lines.Count && !string.IsNullOrWhiteSpace(lines[j]) && !DashGroups().IsMatch(lines[j]); j++)
            {
                var cells = names.Select(n => (n, new List<string>())).ToList();
                foreach (Match w in Word().Matches(lines[j]))
                    cells[Column(spans, w.Index)].Item2.Add(w.Value);
                var row = new TableRow(cells.Select(c => (c.n, Text(string.Join(' ', c.Item2)))).ToList());
                if (++rows > MaxRows) yield break;
                yield return row;
            }
        }
    }

    /// <summary>Column in which a word starts: the last column that starts at or before it (right-aligned numbers stick out to
    /// the left).</summary>
    private static int Column(List<(int Start, int End)> spans, int at)
    {
        var index = 0;
        for (var k = 0; k < spans.Count; k++)
            if (spans[k].Start <= at) index = k;
        // A word that starts before the end of the previous column but is in its gap belongs to the next column.
        if (index + 1 < spans.Count && at >= spans[index].End) index++;
        return index;
    }

    /// <summary>Dash line of at least two groups, separated by spaces or "+".</summary>
    [GeneratedRegex(@"^\s*-{2,}(?:[ +]+-{2,})+\s*$", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 1000)]
    private static partial Regex DashGroups();

    [GeneratedRegex(@"-{2,}", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 1000)]
    private static partial Regex DashGroup();

    [GeneratedRegex(@"\S+", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 1000)]
    private static partial Regex Word();

    // ---------- Problems ----------

    /// <summary>States that are not a problem (depending on platform and object).</summary>
    private static readonly HashSet<string> GoodStates = new(StringComparer.OrdinalIgnoreCase)
    {
        "OK", "Normal", "Available", "Operational", "Online", "Reachable", "Connected", "Active", "Standby", "in use", "Spare", "Present", "Up",
        "N/A", // empty bays, column without meaning for this object
    };

    internal static bool IsGood(string? state) => state is null || GoodStates.Contains(state.Trim());

    /// <summary>What the system itself reports as a problem; no thresholds of our own (e.g. usage).</summary>
    private static JsonArray Problems(JsonObject r)
    {
        var problems = new List<string>();
        var system = r["system"]!;
        if (Str(system, "health") is { } health && !IsGood(health))
            problems.Add(Tr($"System reports \"{health}\"{(Str(system, "healthReason") is { } reason ? $": {reason}" : "")}"));
        void Check(string array, string what, string nameKey)
        {
            var bad = r[array]!.AsArray().Where(x => !IsGood(Str(x, "status"))).ToList();
            if (bad.Count == 0) return;
            var names = string.Join(", ", bad.Take(5).Select(x => $"{Str(x, nameKey) ?? "?"} ({Str(x, "status")})"));
            problems.Add(Tr($"{bad.Count} {what} not OK: {names}{(bad.Count > 5 ? " …" : "")}"));
        }
        Check("controllers", "Controller", "name");
        Check("disks", Tr("drive(s)"), "location");
        Check("groups", Tr("RAID/disk group(s)"), "name");
        Check("pools", "Pool(s)", "name");
        Check("volumes", Tr("volume(s)"), "name");
        Check("replication", Tr("replication(s)"), "name");
        var events = r["events"]!.AsArray();
        if (events.Count > 0)
            problems.Add(Tr($"{events.Count} warnings or errors among the latest events (see the Events section)"));
        return new JsonArray(problems.Select(p => (JsonNode)JsonValue.Create(p)).ToArray());
    }

    // ---------- Helpers ----------

    /// <summary>Maximum length of a line for evaluation: otherwise the patterns would take a long time on a huge line.</summary>
    internal const int MaxLineChars = 4096;

    /// <summary>
    /// Truncates overlong lines and leaves everything else as it is. Needed before evaluation and redaction: the redaction
    /// patterns take quadratic time on a single huge line (device without line breaks), over half a minute already at 1.6
    /// million characters, and the evaluation patterns ran into their timeout.
    /// </summary>
    internal static string CapLines(string text)
    {
        if (text.Length <= MaxLineChars) return text;
        var lines = text.Split('\n');
        var cut = false;
        for (var i = 0; i < lines.Length; i++)
            if (lines[i].Length > MaxLineChars)
            {
                lines[i] = Tr($"{lines[i][..MaxLineChars]} …(truncated)");
                cut = true;
            }
        return cut ? string.Join('\n', lines) : text;
    }

    private static string? Field(string text, string key) => NetCliParser.Field(text, Regex.Escape(key));

    private static JsonArray Arr(JsonObject r, string key) => r[key]!.AsArray();

    private static void Add(JsonObject r, string key, JsonObject row)
    {
        var target = Arr(r, key);
        if (row.Count > 0 && target.Count < MaxRows) target.Add(row);
    }

    private static string? Str(JsonNode? node, string key) => node?[key] is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;
}
