using System.Globalization;
using System.Text.Json.Nodes;
using ItDoku.Collectors.Engine;
using ItDoku.Transports.Snmp;

namespace ItDoku.Collectors.Snmp;

/// <summary>
/// Selects the device profile (<see cref="DeviceProfiles"/>) and reads its vendor-specific objects. Result under "profile": key
/// data (model, serial number, firmware), further values and tables as ready-made texts, plus what the device itself reports as
/// a problem. Without a matching profile only the standard MIBs are used ("profile missing" in the document).
/// </summary>
internal static class ProfileReader
{

    /// <summary>Objects per GET for single queries: responses with model texts thus stay below one UDP packet.</summary>
    internal const int ValuesPerGet = 16;

    /// <summary>Rows per block when reading in sequence; a completely empty block ends the table.</summary>
    internal const int SequenceBlock = 8;

    /// <summary>
    /// Profile for the device by sysObjectID; with a generic identifier (Net-SNMP) the profiles with <c>probeGeneric</c>.
    /// If a candidate has a probe, it is always queried, even if it is the only one: prefixes such as 4413 (FASTPATH) are
    /// reported by several vendors, and devices without the vendor subtree would otherwise get an empty profile with the wrong
    /// vendor name. If the device clearly answers "does not exist", the candidate does not match. If it stays silent on the
    /// probe, no further probing is done (each silent probe costs two timeouts) and no profile with a probe is chosen: the
    /// probe belongs to the values of the profile, whose query would then stay silent too; with shared prefixes the order would
    /// otherwise decide the vendor name. A profile without a probe with the same prefix remains the fallback.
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
                // v1 agent: unknown object.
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
                    // A table with an error status does not cost the rest of the profile.
                    ctx.Output.Warnings.Add(Tr($"{Tr(table.Title)}: not read ({ex.Message})"));
                }
            }
        }
        finally
        {
            // Even if the device goes silent in the middle of reading: what has already been read is kept. If the device
            // delivered nothing at all (e.g. probe silent, fallback profile), no empty profile with a vendor name.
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
                    ctx.Output.Warnings.Add(Tr($"{Tr(table.Title)}: more than {DeviceProfiles.MaxRows} entries in the ENTITY-MIB, "
                                               + $"only the first ones read"));
                foreach (var chunk in indexes.Take(DeviceProfiles.MaxRows).Chunk(RowsPerGet(columns.Count)))
                    await GetRowsAsync(snmp, columns, chunk, tables, ct).ConfigureAwait(false);
                break;
            case "sequence":
                if (await ReadSequenceAsync(snmp, table, columns, tables, ct).ConfigureAwait(false))
                    ctx.Output.Warnings.Add(Tr($"{Tr(table.Title)}: search stopped after {DeviceProfiles.MaxRows} indexes, possibly "
                                               + $"incomplete"));
                break;
            case "walk":
                // Only with a confirmed anchor: then there is an object after the table where the overshoot ends.
                if (table.Anchor is not { } anchor || !values.ContainsKey(anchor))
                {
                    ctx.Output.Warnings.Add(Tr($"{Tr(table.Title)}: not read (the device does not answer the anchor object; no walk "
                                               + $"in the vendor tree without an anchor)"));
                    break;
                }
                foreach (var oid in columns)
                {
                    var walk = await snmp.WalkAsync(oid, ct, DeviceProfiles.MaxRows, singleSteps: true).ConfigureAwait(false);
                    if (walk.Truncated) ctx.Output.Warnings.Add(Tr($"{Tr(table.Title)}: more than {DeviceProfiles.MaxRows} rows, "
                                                                   + $"truncated"));
                    foreach (var v in walk.Values)
                        if (!v.IsMissing && v.Oid.StartsWith(oid + ".", StringComparison.Ordinal))
                            tables[oid].TryAdd(v.Oid[(oid.Length + 1)..], v);
                }
                break;
        }
    }

    internal static int RowsPerGet(int columns) => Math.Max(1, ValuesPerGet / Math.Max(1, columns));

    /// <summary>ENTITY indexes that were read (see SnmpReader), restricted to the classes of the table, ascending.</summary>
    private static List<int> Indexes(JsonNode? rows, IReadOnlyList<int>? classes) =>
        (rows as JsonArray ?? [])
            .Select(r => (Index: (int?)r?["index"], Class: (int?)r?["class"]))
            .Where(e => e.Index > 0 && (classes is null || e.Class is { } c && classes.Contains(c)))
            .Select(e => e.Index!.Value).Distinct().Order().ToList();

    /// <summary>
    /// Consecutive indexes per start value (default 0) in blocks of <see cref="SequenceBlock"/> rows until a whole block stays
    /// empty; at most <see cref="DeviceProfiles.MaxRows"/> indexes in total. This bridges gaps of up to 7 rows, larger ones
    /// only via <see cref="ProfileTable.Starts"/> (e.g. Cisco per stack member 1001, 2001 …).
    /// Result: true if the upper limit was reached.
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

    /// <summary>GET of the columns for these rows; result: number of values found.</summary>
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

    /// <summary>Processing without network (testable).</summary>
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
            list.Add(new JsonObject { ["label"] = Tr(value.Label), ["value"] = text });
            if (IsProblem(value.Problems, v)) problems.Add(Tr($"{Tr(value.Label)} \"{text}\""));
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
                        problems.Add(Tr($"{Tr(table.Title)} {RowName(columns, index)}: {Tr(column.Label)} \"{text}\""));
                }
                rows.Add(new JsonObject { ["index"] = index, ["cells"] = cells });
            }
            tableList.Add(new JsonObject
            {
                ["title"] = Tr(table.Title),
                ["columns"] = new JsonArray(table.Columns.Select(c => (JsonNode)Tr(c.Label)).ToArray()),
                ["rows"] = rows,
            });
        }
        result["tables"] = tableList;
        result["deviceProblems"] = new JsonArray(problems.Distinct().Select(p => (JsonNode)p).ToArray());
        return result;
    }

    // Text states (QNAP diskSummary "Warning") can come in a different spelling depending on the firmware.
    private static bool IsProblem(IReadOnlyList<string> problems, SnmpValue v) =>
        problems.Contains(v.Value.Trim(), StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Name of a row for hints: the column marked as name (a plain number with its heading, "Disk 3"), otherwise the first text
    /// column with a not purely numeric value (a measurement would not be a name), otherwise "Index n".
    /// </summary>
    private static string RowName(List<(ProfileColumn Column, Dictionary<string, SnmpValue> Values)> columns, string index)
    {
        foreach (var (column, values) in columns.Where(c => c.Column.Name))
            if (values.GetValueOrDefault(index) is { } v && SnmpReader.Text(v) is { } text)
                return long.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out _) ? $"{Tr(column.Label)} {text}" : text;
        foreach (var (_, values) in columns.Where(c => c.Column is { Name: false, States: null, Scale: null, Format: null }))
            if (values.GetValueOrDefault(index) is { } v && SnmpReader.Text(v) is { } text
                && !long.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out _))
                return text;
        return $"Index {index}";
    }

    private static string? Display(SnmpValue v, decimal? scale, string? unit, IReadOnlyDictionary<string, string>? states, string? format)
    {
        if (states is not null)
            return states.TryGetValue(v.Value, out var name) ? Tr(name) : SnmpReader.Text(v) is { } t ? Tr($"value {t}") : null;
        if (format is not null)
            return decimal.TryParse(v.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var amount) && amount >= 0
                ? Bytes(format == "kilobytes" ? amount * 1024 : amount) : null;
        if (scale is { } factor && decimal.TryParse(v.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var n))
            return Append((n * factor).ToString("#,0.##", Texts.Culture), unit);
        return SnmpReader.Text(v) is { } text ? Append(text, unit) : null;
    }

    /// <summary>Binary prefixes with unit KB/MB/GB/TB like Fmt.Bytes in the report (the raw data carries ready-made texts
    /// here).</summary>
    internal static string Bytes(decimal bytes)
    {
        string[] units = ["B", "KB", "MB", "GB", "TB", "PB"];
        var i = 0;
        while (bytes >= 1024 && i < units.Length - 1)
        {
            bytes /= 1024;
            i++;
        }
        return bytes.ToString(i == 0 ? "0" : "0.#", Texts.Culture) + " " + units[i];
    }

    private static string Append(string text, string? unit) => unit is null ? text : $"{text} {unit}";

    /// <summary>Sort indexes numerically (2 before 10; multi-part indexes part by part).</summary>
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
