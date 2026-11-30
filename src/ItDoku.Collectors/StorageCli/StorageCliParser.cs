using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using ItDoku.Collectors.NetCli;
using static ItDoku.Collectors.NetCli.NetCliParser;

namespace ItDoku.Collectors.StorageCli;

/// <summary>
/// Wertet die Ausgaben der Speicher-CLIs aus. Ergebnis für alle Plattformen gleich aufgebaut: system, controllers, disks,
/// groups (RAID- bzw. Disk-Gruppen), pools, volumes, hosts, mappings, replication, events und problems (was das System
/// selbst als Problem meldet). Spalten werden über ihre Überschrift gefunden, nicht über feste Positionen: Die Breiten
/// ändern sich mit der Firmware. Was nicht erkannt wird, bleibt leer; die Rohausgaben stehen zusätzlich in einer Datei.
/// </summary>
internal static partial class StorageCliParser
{
    internal const int MaxRows = 5000;

    public static JsonObject Parse(StoragePlatform platform, IReadOnlyDictionary<string, string> outputs)
    {
        // Statuszeilen der MSA („Success: …“) brauchen keinen eigenen Filter: Tabellen enden an ihnen, Felder lesen nur ihren Schlüssel.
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
        // Nur entdeckte Initiatoren haben keinen Namen: dann steht die Kennung (WWN, IQN) als Name.
        foreach (var c in HeaderTable(output("initiators"), "Nickname"))
            if (c.Get("ID") is { } id)
                Add(r, "hosts", Row(("name", c.Get("Nickname") ?? id), ("ids", id), ("type", c.Get("Host")), ("access", c.Get("Mapped"))));

        // „show maps“: je Volume ein Kopf „Volume View [… Name (Vol1) ] Mapping:“, darunter eine Tabelle der Zuordnungen.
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

    /// <summary>„2024-05-01 09:00:00 [314] #A1234: Controller A WARNING Text“.</summary>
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
        // Modell und Seriennummer vom ersten Array der Gruppe; der Zustand ist der schlechteste aller Arrays.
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
        // Initiatorgruppen: „Initiators“ ist dort eine Anzahl, keine Kennung.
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
        // Host-Affinität: Port-Gruppe, Host-Gruppe und LUN-Gruppe, jeweils mit „Name“ in der Überschrift. ETERNUS ordnet
        // LUN-Gruppen zu, nicht einzelne Volumes.
        foreach (var a in DashTable(output("hostAffinity")))
            Add(r, "mappings", Row(("ports", a.Nth("Name", 0)), ("host", a.Nth("Name", 1)),
                ("volume", a.Nth("Name", 2) is { } lunGroup ? "LUN-Gruppe " + lunGroup : null)));
    }

    /// <summary>„Schlüssel   [Wert]“, auch zwei Paare in einer Zeile; der erste Wert je Schlüssel gilt.</summary>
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

    // ---------- Tabellen ----------

    /// <summary>Eine Zeile einer Tabelle: Werte je Spaltenüberschrift, in Spaltenreihenfolge.</summary>
    internal sealed class TableRow(IReadOnlyList<(string Header, string? Value)> cells)
    {
        /// <summary>
        /// Wert der Spalte mit genau dieser Überschrift, sonst der ersten, deren Überschrift den Text enthält (Groß-/Kleinschreibung
        /// egal). Bei MSA hat jedes Überschriftswort eine Spalte: „Health“ ist dann nicht „Health Reason“.
        /// </summary>
        public string? Get(string header) => Index(header) is var i and >= 0 ? cells[i].Value : null;

        /// <summary>Wie <see cref="Get"/>, eine Zahl aber mit der Einheit aus der Überschrift („Size (MiB)“ → „2048 MiB“).</summary>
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

        /// <summary>Wert der n-ten Spalte (ab 0), deren Überschrift den Text enthält.</summary>
        public string? Nth(string header, int n) =>
            cells.Where(c => c.Header.Contains(header, StringComparison.OrdinalIgnoreCase)).Skip(n).Select(c => c.Value).FirstOrDefault();
    }

    [GeneratedRegex(@"\(\s*([KMGTP]i?B)\s*\)", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 1000)]
    private static partial Regex UnitInHeader();

    [GeneratedRegex(@"^\d+(?:[.,]\d+)?$", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 1000)]
    private static partial Regex NumberOnly();

    /// <summary>
    /// Tabelle mit einer Überschriftszeile (MSA/ME): Jedes Überschriftswort ist eine Spalte, ein Wert gehört zur letzten Spalte,
    /// die spätestens ein Zeichen nach seinem Anfang beginnt; mehrere Wörter einer Spalte werden verbunden. Eine leere erste
    /// Spalte (Initiator ohne Namen) ist erlaubt. Ende an der ersten Leer- oder Statuszeile („Info:“, „Success:“).
    /// </summary>
    /// <param name="mustContain">Wort, das die Überschrift enthalten muss.</param>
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

    /// <summary>Status- und Fußzeilen der MSA-CLI: „Success: …“, „Info: …“, „Warning: …“, „Error: …“.</summary>
    private static bool IsStatusLine(string line)
    {
        var t = line.TrimStart();
        return t.StartsWith("Success:", StringComparison.Ordinal) || t.StartsWith("Info:", StringComparison.Ordinal)
               || t.StartsWith("Warning:", StringComparison.Ordinal) || t.StartsWith("Error:", StringComparison.Ordinal);
    }

    /// <summary>
    /// Tabelle mit Strichzeile unter der Überschrift (Nimble „----+----“, ETERNUS „---- -------“): Die Strichgruppen geben die
    /// Spalten vor. Überschriften können zweizeilig sein; ein Wort gehört zur Spalte, in der es beginnt. Zeilen bis zur
    /// nächsten Leer- oder Strichzeile.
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
            // Überschrift: die nicht leeren Zeilen direkt darüber (ohne Strichzeilen).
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

    /// <summary>Spalte, in der ein Wort beginnt: die letzte Spalte, die spätestens dort anfängt (rechtsbündige Zahlen ragen nach links).</summary>
    private static int Column(List<(int Start, int End)> spans, int at)
    {
        var index = 0;
        for (var k = 0; k < spans.Count; k++)
            if (spans[k].Start <= at) index = k;
        // Ein Wort, das vor dem Ende der vorigen Spalte beginnt, aber in deren Lücke steht, gehört zur nächsten Spalte.
        if (index + 1 < spans.Count && at >= spans[index].End) index++;
        return index;
    }

    /// <summary>Strichzeile aus mindestens zwei Gruppen, getrennt durch Leerzeichen oder „+“.</summary>
    [GeneratedRegex(@"^\s*-{2,}(?:[ +]+-{2,})+\s*$", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 1000)]
    private static partial Regex DashGroups();

    [GeneratedRegex(@"-{2,}", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 1000)]
    private static partial Regex DashGroup();

    [GeneratedRegex(@"\S+", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 1000)]
    private static partial Regex Word();

    // ---------- Probleme ----------

    /// <summary>Zustände, die kein Problem sind (je nach Plattform und Objekt).</summary>
    private static readonly HashSet<string> GoodStates = new(StringComparer.OrdinalIgnoreCase)
    {
        "OK", "Normal", "Available", "Operational", "Online", "Reachable", "Connected", "Active", "Standby", "in use", "Spare", "Present", "Up",
        "N/A", // leere Schächte, Spalte ohne Bedeutung für dieses Objekt
    };

    internal static bool IsGood(string? state) => state is null || GoodStates.Contains(state.Trim());

    /// <summary>Was das System selbst als Problem meldet; keine eigenen Schwellen (z. B. Belegung).</summary>
    private static JsonArray Problems(JsonObject r)
    {
        var problems = new List<string>();
        var system = r["system"]!;
        if (Str(system, "health") is { } health && !IsGood(health))
            problems.Add($"System meldet „{health}“" + (Str(system, "healthReason") is { } reason ? $": {reason}" : ""));
        void Check(string array, string what, string nameKey)
        {
            var bad = r[array]!.AsArray().Where(x => !IsGood(Str(x, "status"))).ToList();
            if (bad.Count == 0) return;
            var names = string.Join(", ", bad.Take(5).Select(x => $"{Str(x, nameKey) ?? "?"} ({Str(x, "status")})"));
            problems.Add($"{bad.Count} {what} nicht in Ordnung: {names}{(bad.Count > 5 ? " …" : "")}");
        }
        Check("controllers", "Controller", "name");
        Check("disks", "Laufwerk(e)", "location");
        Check("groups", "RAID-/Disk-Gruppe(n)", "name");
        Check("pools", "Pool(s)", "name");
        Check("volumes", "Volume(s)", "name");
        Check("replication", "Replikation(en)", "name");
        var events = r["events"]!.AsArray();
        if (events.Count > 0)
            problems.Add($"{events.Count} Warnungen oder Fehler unter den letzten Ereignissen (siehe Abschnitt Ereignisse)");
        return new JsonArray(problems.Select(p => (JsonNode)JsonValue.Create(p)).ToArray());
    }

    // ---------- Hilfen ----------

    /// <summary>Höchstlänge einer Zeile für die Auswertung: Sonst bräuchten die Muster bei einer riesigen Zeile lange.</summary>
    internal const int MaxLineChars = 4096;

    /// <summary>
    /// Kürzt überlange Zeilen und lässt alles andere, wie es ist. Vor Auswertung und Schwärzung nötig: Die Muster der Schwärzung
    /// brauchen bei einer einzigen riesigen Zeile (Gerät ohne Zeilenumbrüche) quadratisch lange, 1,6 Mio. Zeichen schon über
    /// eine halbe Minute, und die Muster der Auswertung liefen in ihr Zeitlimit.
    /// </summary>
    internal static string CapLines(string text)
    {
        if (text.Length <= MaxLineChars) return text;
        var lines = text.Split('\n');
        var cut = false;
        for (var i = 0; i < lines.Length; i++)
            if (lines[i].Length > MaxLineChars)
            {
                lines[i] = lines[i][..MaxLineChars] + " …(gekürzt)";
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
