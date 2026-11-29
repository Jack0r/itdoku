using System.Globalization;
using System.Text.Json.Nodes;
using ItDoku.Transports.Snmp;

namespace ItDoku.Collectors.Snmp;

/// <summary>
/// Datenträger aus HOST-RESOURCES-MIB (hrStorageTable) für Speichersysteme: Größe und Belegung je Volume, auch wenn
/// das Herstellerprofil keine Volumes kennt. Nur feste und Netzwerk-Datenträger; Arbeitsspeicher, Auslagerung und
/// virtuelle Bereiche nicht. Der übrige HOST-RESOURCES-Baum (Prozesse mit Parametern, Software) bleibt gesperrt.
/// </summary>
internal static class HostStorageReader
{
    internal const string Entry = "1.3.6.1.2.1.25.2.3.1";
    private const string TypeFixedDisk = "1.3.6.1.2.1.25.2.1.4";
    private const string TypeNetworkDisk = "1.3.6.1.2.1.25.2.1.10";
    internal const int MaxRows = 200;

    internal static async Task ReadAsync(SafeSnmp snmp, JsonObject raw, List<string> warnings, CancellationToken ct)
    {
        // Indizes über die Beschreibung (Spalte 3) in Einzelschritten: Der Überhang ist dann die erste Zeile von
        // Spalte 4 derselben Tabelle. Die übrigen Spalten per GET an genau diesen Indizes.
        var descr = $"{Entry}.3";
        var walk = await snmp.WalkAsync(descr, ct, MaxRows, singleSteps: true).ConfigureAwait(false);
        if (walk.Truncated) warnings.Add($"Datenträger: mehr als {MaxRows} Einträge, gekürzt");
        var rows = walk.Values.Where(v => !v.IsMissing && v.Oid.StartsWith(descr + ".", StringComparison.Ordinal))
            .Select(v => (Index: v.Oid[(descr.Length + 1)..], Descr: v)).ToList();

        var values = new Dictionary<string, SnmpValue>(StringComparer.Ordinal);
        foreach (var chunk in rows.Chunk(ProfileReader.RowsPerGet(4)))
        {
            var oids = chunk.SelectMany(r => new[] { 2, 4, 5, 6 }.Select(c => $"{Entry}.{c}.{r.Index}")).ToArray();
            foreach (var (oid, v) in await UpsReader.GetTolerantAsync(snmp, oids, ct).ConfigureAwait(false)) values[oid] = v;
        }
        raw["storage"] = Build(rows.Select(r => (r.Index, r.Descr)).ToList(), values);
    }

    internal static JsonArray Build(IReadOnlyList<(string Index, SnmpValue Descr)> rows, IReadOnlyDictionary<string, SnmpValue> values)
    {
        var list = new JsonArray();
        foreach (var (index, descr) in rows)
        {
            var type = values.GetValueOrDefault($"{Entry}.2.{index}")?.Value.TrimStart('.');
            var kind = type == TypeFixedDisk ? "fest" : type == TypeNetworkDisk ? "Netzwerk" : null;
            if (kind is null) continue;
            long? Num(int c) => values.GetValueOrDefault($"{Entry}.{c}.{index}") is { } v
                                && long.TryParse(v.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) ? n : null;
            var unit = Num(4);
            // hrStorageSize/Used zählen in Einheiten von hrStorageAllocationUnits (Bytes); 32 Bit: große Volumes laufen über.
            // Gesättigter Zähler (2^31-1) heißt „zu groß für 32 Bit“: dann lieber keine Größe als eine falsche.
            long? Bytes(long? units) => units is >= 0 and < int.MaxValue && unit is > 0 ? units * unit : null;
            list.Add(new JsonObject
            {
                ["index"] = index,
                ["kind"] = kind,
                ["description"] = SnmpReader.Text(descr),
                ["sizeBytes"] = Bytes(Num(5)),
                ["usedBytes"] = Bytes(Num(6)),
            });
        }
        return list;
    }
}
