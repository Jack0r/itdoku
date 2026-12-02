using System.Globalization;
using System.Text.Json.Nodes;
using ItDoku.Collectors.Engine;
using ItDoku.Transports.Snmp;

namespace ItDoku.Collectors.Snmp;

/// <summary>
/// Wählt das Geräteprofil (<see cref="DeviceProfiles"/>) und liest dessen herstellereigene Objekte. Ergebnis unter
/// „profile“: Eckdaten (Modell, Seriennummer, Firmware), weitere Werte und Tabellen als fertige Texte, dazu was das Gerät
/// selbst als Problem meldet. Ohne passendes Profil bleibt es bei den Standard-MIBs („Profil fehlt“ im Dokument).
/// </summary>
internal static class ProfileReader
{
    private static readonly CultureInfo De = CultureInfo.GetCultureInfo("de-DE");

    /// <summary>Objekte je GET bei Einzelabfragen: Antworten mit Modelltexten bleiben so unter einem UDP-Paket.</summary>
    internal const int ValuesPerGet = 16;

    /// <summary>Zeilen je Block beim Lesen in Folge; ein ganz leerer Block beendet die Tabelle.</summary>
    internal const int SequenceBlock = 8;

    /// <summary>
    /// Profil zum Gerät nach sysObjectID; bei allgemeiner Kennung (Net-SNMP) die Profile mit <c>probeGeneric</c>.
    /// Hat ein Kandidat eine Probe, wird sie immer gefragt, auch wenn er der einzige ist: Präfixe wie 4413 (FASTPATH)
    /// melden mehrere Hersteller, und Geräte ohne den Herstellerbaum bekämen sonst ein leeres Profil mit falschem
    /// Herstellernamen. Antwortet das Gerät klar mit „gibt es nicht“, passt der Kandidat nicht. Schweigt es zur Probe,
    /// wird nicht weiter geprobt (jede stumme Probe kostet zwei Zeitlimits) und kein Profil mit Probe gewählt: Die
    /// Probe gehört zu den Werten des Profils, deren Abfrage dann ebenso verstummte; bei geteilten Präfixen entschiede
    /// sonst die Reihenfolge über den Herstellernamen. Ein Profil ohne Probe mit demselben Präfix bleibt Rückfall.
    /// </summary>
    internal static async Task<DeviceProfile?> SelectAsync(SafeSnmp snmp, string? objectId, CancellationToken ct)
    {
        var candidates = DeviceProfiles.ByObjectId(objectId).ToList();
        var byId = candidates.Count > 0;
        if (!byId && DeviceProfiles.IsGeneric(objectId))
            candidates = DeviceProfiles.All.Where(p => p.Match.ProbeGeneric && p.Match.Probe is not null).ToList();

        var probes = 0;
        var silenced = false;
        foreach (var profile in candidates)
        {
            if (profile.Match.Probe is not { } probe) return profile;
            if (silenced || ++probes > DeviceProfiles.MaxProbes) continue;
            try
            {
                if ((await snmp.GetAsync([probe], ct).ConfigureAwait(false)).Any(v => v.Oid == probe && !v.IsMissing)) return profile;
            }
            catch (SnmpErrorException)
            {
                // v1-Agent: Objekt unbekannt.
            }
            catch (SnmpNoResponseException)
            {
                silenced = true;
            }
        }
        return null;
    }

    internal static async Task ReadAsync(CollectContext ctx, SafeSnmp snmp, DeviceProfile profile, JsonObject raw, CancellationToken ct)
    {
        var values = new Dictionary<string, SnmpValue>(StringComparer.Ordinal);
        var tables = new Dictionary<string, Dictionary<string, SnmpValue>>(StringComparer.Ordinal);
        try
        {
            if (profile.Values.Count > 0)
                foreach (var (oid, v) in await UpsReader.GetTolerantAsync(snmp, profile.Values.Select(v => v.Oid).ToArray(), ct).ConfigureAwait(false))
                    values[oid] = v;

            foreach (var table in profile.Tables)
            {
                var columns = table.Columns.Select(c => c.Oid(table)).ToList();
                foreach (var c in columns) tables[c] = new Dictionary<string, SnmpValue>(StringComparer.Ordinal);
                try
                {
                    await ReadTableAsync(ctx, snmp, table, columns, values, raw, tables, ct).ConfigureAwait(false);
                }
                catch (SnmpErrorException ex)
                {
                    // Eine Tabelle mit Fehlerstatus kostet nicht das übrige Profil.
                    ctx.Output.Warnings.Add($"{table.Title}: nicht gelesen ({ex.Message})");
                }
            }
        }
        finally
        {
            // Auch wenn das Gerät mitten im Lesen verstummt: Was schon gelesen ist, bleibt erhalten. Hat das Gerät gar
            // nichts geliefert (z. B. Probe stumm, Rückfall-Profil), kein leeres Profil mit Herstellernamen.
            if (values.Count > 0 || tables.Values.Any(t => t.Count > 0)) raw["profile"] = Build(profile, values, tables);
            else raw["profileMissing"] = true;
        }
    }

    private static async Task ReadTableAsync(CollectContext ctx, SafeSnmp snmp, ProfileTable table, IReadOnlyList<string> columns,
        IReadOnlyDictionary<string, SnmpValue> values, JsonObject raw, Dictionary<string, Dictionary<string, SnmpValue>> tables,
        CancellationToken ct)
    {
        switch (table.Read)
        {
            case "entity":
                var indexes = Indexes(raw["entityIndexes"], table.EntityClasses);
                if (indexes.Count > DeviceProfiles.MaxRows)
                    ctx.Output.Warnings.Add($"{table.Title}: mehr als {DeviceProfiles.MaxRows} Einträge in der ENTITY-MIB, nur die ersten gelesen");
                foreach (var chunk in indexes.Take(DeviceProfiles.MaxRows).Chunk(RowsPerGet(columns.Count)))
                    await GetRowsAsync(snmp, columns, chunk, tables, ct).ConfigureAwait(false);
                break;
            case "sequence":
                if (await ReadSequenceAsync(snmp, table, columns, tables, ct).ConfigureAwait(false))
                    ctx.Output.Warnings.Add($"{table.Title}: Suche nach {DeviceProfiles.MaxRows} Indizes beendet, eventuell unvollständig");
                break;
            case "walk":
                // Nur mit bestätigtem Anker: Dann gibt es hinter der Tabelle ein Objekt, bei dem der Überhang endet.
                if (table.Anchor is not { } anchor || !values.ContainsKey(anchor))
                {
                    ctx.Output.Warnings.Add($"{table.Title}: nicht gelesen (Gerät beantwortet das Ankerobjekt nicht; ohne Anker kein Walk im Herstellerbaum)");
                    break;
                }
                foreach (var oid in columns)
                {
                    var walk = await snmp.WalkAsync(oid, ct, DeviceProfiles.MaxRows, singleSteps: true).ConfigureAwait(false);
                    if (walk.Truncated) ctx.Output.Warnings.Add($"{table.Title}: mehr als {DeviceProfiles.MaxRows} Zeilen, gekürzt");
                    foreach (var v in walk.Values)
                        if (!v.IsMissing && v.Oid.StartsWith(oid + ".", StringComparison.Ordinal))
                            tables[oid].TryAdd(v.Oid[(oid.Length + 1)..], v);
                }
                break;
        }
    }

    internal static int RowsPerGet(int columns) => Math.Max(1, ValuesPerGet / Math.Max(1, columns));

    /// <summary>Gelesene ENTITY-Indizes (siehe SnmpReader), auf die Klassen der Tabelle beschränkt, aufsteigend.</summary>
    private static List<int> Indexes(JsonNode? rows, IReadOnlyList<int>? classes) =>
        (rows as JsonArray ?? [])
            .Select(r => (Index: (int?)r?["index"], Class: (int?)r?["class"]))
            .Where(e => e.Index > 0 && (classes is null || e.Class is { } c && classes.Contains(c)))
            .Select(e => e.Index!.Value).Distinct().Order().ToList();

    /// <summary>
    /// Fortlaufende Indizes je Startwert (Standard 0) in Blöcken zu <see cref="SequenceBlock"/> Zeilen, bis ein ganzer
    /// Block leer bleibt; insgesamt höchstens <see cref="DeviceProfiles.MaxRows"/> Indizes. Lücken bis 7 Zeilen
    /// überbrückt das, größere nur über <see cref="ProfileTable.Starts"/> (z. B. Cisco je Stack-Mitglied 1001, 2001 …).
    /// Ergebnis: true, wenn die Obergrenze erreicht wurde.
    /// </summary>
    private static async Task<bool> ReadSequenceAsync(SafeSnmp snmp, ProfileTable table, IReadOnlyList<string> columns,
        Dictionary<string, Dictionary<string, SnmpValue>> tables, CancellationToken ct)
    {
        var asked = 0;
        foreach (var start in table.Starts ?? [0])
        {
            for (var first = start; ; first += SequenceBlock)
            {
                if (asked >= DeviceProfiles.MaxRows) return true;
                var block = Enumerable.Range(first, Math.Min(SequenceBlock, DeviceProfiles.MaxRows - asked)).ToArray();
                asked += block.Length;
                var found = 0;
                foreach (var chunk in block.Chunk(RowsPerGet(columns.Count)))
                    found += await GetRowsAsync(snmp, columns, chunk, tables, ct).ConfigureAwait(false);
                if (found == 0) break;
            }
        }
        return false;
    }

    /// <summary>GET der Spalten für diese Zeilen; Ergebnis: Zahl gefundener Werte.</summary>
    private static async Task<int> GetRowsAsync(SafeSnmp snmp, IReadOnlyList<string> columns, IReadOnlyList<int> rows,
        Dictionary<string, Dictionary<string, SnmpValue>> tables, CancellationToken ct)
    {
        var oids = rows.SelectMany(r => columns.Select(c => (Column: c, Row: r.ToString(CultureInfo.InvariantCulture))))
            .ToDictionary(x => $"{x.Column}.{x.Row}", StringComparer.Ordinal);
        var found = 0;
        foreach (var (oid, v) in await UpsReader.GetTolerantAsync(snmp, oids.Keys.ToArray(), ct).ConfigureAwait(false))
            if (oids.TryGetValue(oid, out var at) && tables[at.Column].TryAdd(at.Row, v)) found++;
        return found;
    }

    /// <summary>Aufbereitung ohne Netzwerk (testbar).</summary>
    internal static JsonObject Build(DeviceProfile profile, IReadOnlyDictionary<string, SnmpValue> values,
        IReadOnlyDictionary<string, Dictionary<string, SnmpValue>> tables)
    {
        var problems = new List<string>();
        var result = new JsonObject
        {
            ["name"] = profile.Name,
            ["vendor"] = profile.Vendor,
            ["mib"] = profile.Mib,
        };
        var list = new JsonArray();
        foreach (var value in profile.Values)
        {
            if (values.GetValueOrDefault(value.Oid) is not { } v || Display(v, value.Scale, value.Unit, value.States, value.Format) is not { } text) continue;
            if (value.Key is { } key)
            {
                result[key] = text;
                continue;
            }
            list.Add(new JsonObject { ["label"] = value.Label, ["value"] = text });
            if (IsProblem(value.Problems, v)) problems.Add($"{value.Label} „{text}“");
        }
        result["values"] = list;

        var tableList = new JsonArray();
        foreach (var table in profile.Tables)
        {
            var columns = table.Columns.Select(c => (Column: c, Values: tables.GetValueOrDefault(c.Oid(table)) ?? [])).ToList();
            var indexes = columns.SelectMany(c => c.Values.Keys).Distinct(StringComparer.Ordinal).Order(IndexComparer.Instance)
                .Take(DeviceProfiles.MaxRows).ToList();
            if (indexes.Count == 0) continue;
            var rows = new JsonArray();
            foreach (var index in indexes)
            {
                var cells = new JsonArray();
                foreach (var (column, colValues) in columns)
                {
                    var v = colValues.GetValueOrDefault(index);
                    var text = v is null ? null : Display(v, column.Scale, column.Unit, column.States, column.Format);
                    cells.Add(text ?? "");
                    if (v is not null && IsProblem(column.Problems, v))
                        problems.Add($"{table.Title} {RowName(columns, index)}: {column.Label} „{text}“");
                }
                rows.Add(new JsonObject { ["index"] = index, ["cells"] = cells });
            }
            tableList.Add(new JsonObject
            {
                ["title"] = table.Title,
                ["columns"] = new JsonArray(table.Columns.Select(c => (JsonNode)c.Label).ToArray()),
                ["rows"] = rows,
            });
        }
        result["tables"] = tableList;
        result["deviceProblems"] = new JsonArray(problems.Distinct().Select(p => (JsonNode)p).ToArray());
        return result;
    }

    // Textzustände (QNAP diskSummary „Warning“) können je Firmware in anderer Schreibweise kommen.
    private static bool IsProblem(IReadOnlyList<string> problems, SnmpValue v) =>
        problems.Contains(v.Value.Trim(), StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Name einer Zeile für Hinweise: die als Name markierte Spalte (eine reine Nummer mit ihrer Überschrift, „Platte 3“),
    /// sonst die erste Textspalte mit nicht rein numerischem Wert (eine Messzahl wäre kein Name), sonst „Index n“.
    /// </summary>
    private static string RowName(List<(ProfileColumn Column, Dictionary<string, SnmpValue> Values)> columns, string index)
    {
        foreach (var (column, values) in columns.Where(c => c.Column.Name))
            if (values.GetValueOrDefault(index) is { } v && SnmpReader.Text(v) is { } text)
                return long.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out _) ? $"{column.Label} {text}" : text;
        foreach (var (_, values) in columns.Where(c => c.Column is { Name: false, States: null, Scale: null, Format: null }))
            if (values.GetValueOrDefault(index) is { } v && SnmpReader.Text(v) is { } text
                && !long.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out _))
                return text;
        return $"Index {index}";
    }

    private static string? Display(SnmpValue v, decimal? scale, string? unit, IReadOnlyDictionary<string, string>? states, string? format)
    {
        if (states is not null)
            return states.TryGetValue(v.Value, out var name) ? name : SnmpReader.Text(v) is { } t ? $"Wert {t}" : null;
        if (format is not null)
            return decimal.TryParse(v.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var amount) && amount >= 0
                ? Bytes(format == "kilobytes" ? amount * 1024 : amount) : null;
        if (scale is { } factor && decimal.TryParse(v.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var n))
            return Append((n * factor).ToString("#,0.##", De), unit);
        return SnmpReader.Text(v) is { } text ? Append(text, unit) : null;
    }

    /// <summary>Binärpräfixe mit Einheit KB/MB/GB/TB wie Fmt.Bytes im Bericht (die Rohdaten tragen hier fertige Texte).</summary>
    internal static string Bytes(decimal bytes)
    {
        string[] units = ["B", "KB", "MB", "GB", "TB", "PB"];
        var i = 0;
        while (bytes >= 1024 && i < units.Length - 1)
        {
            bytes /= 1024;
            i++;
        }
        return bytes.ToString(i == 0 ? "0" : "0.#", De) + " " + units[i];
    }

    private static string Append(string text, string? unit) => unit is null ? text : $"{text} {unit}";

    /// <summary>Indexe numerisch sortieren (2 vor 10; mehrteilige Indexe Teil für Teil).</summary>
    private sealed class IndexComparer : IComparer<string>
    {
        public static readonly IndexComparer Instance = new();

        public int Compare(string? x, string? y)
        {
            var a = (x ?? "").Split('.');
            var b = (y ?? "").Split('.');
            for (var i = 0; i < Math.Min(a.Length, b.Length); i++)
            {
                var c = long.TryParse(a[i], out var na) && long.TryParse(b[i], out var nb) ? na.CompareTo(nb) : string.CompareOrdinal(a[i], b[i]);
                if (c != 0) return c;
            }
            return a.Length.CompareTo(b.Length);
        }
    }
}
