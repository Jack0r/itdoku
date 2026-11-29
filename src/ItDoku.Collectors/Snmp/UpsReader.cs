using System.Globalization;
using System.Text.Json.Nodes;
using ItDoku.Collectors.Engine;
using ItDoku.Core.Model;
using ItDoku.Transports.Snmp;

namespace ItDoku.Collectors.Snmp;

/// <summary>
/// USV über SNMP: UPS-MIB (RFC 1628), APC PowerNet-MIB und Eaton XUPS-MIB. Die drei MIBs messen in verschiedenen
/// Einheiten (Restlaufzeit in Minuten, 1/100 s oder Sekunden; Spannung in 0,1 V oder V); hier wird alles auf eine Form
/// gebracht. Herstellerwerte gehen vor (Seriennummer und Batteriedaten fehlen in der UPS-MIB), die UPS-MIB ergänzt.
/// Bewertet wird erst im Dokument; hier stehen die Werte, die Schwellen des Projekts und der Stichtag.
/// </summary>
internal static class UpsReader
{
    internal const string Rfc = "1.3.6.1.2.1.33.1";
    internal const string Apc = "1.3.6.1.4.1.318.1.1.1";
    internal const string Eaton = "1.3.6.1.4.1.534.1";
    internal const string RfcName = "UPS-MIB";
    internal const string ApcName = "PowerNet-MIB";
    internal const string EatonName = "XUPS-MIB";

    internal const int MaxLines = 12;
    internal const int MaxAlarms = 64;
    /// <summary>Höchste Last laut UPS-MIB und XUPS-MIB (0..200 %).</summary>
    private const int MaxLoadPercent = 200;

    private const string ApcProbe = Apc + ".1.1.1.0"; // upsBasicIdentModel
    private const string EatonProbe = Eaton + ".1.2.0"; // xupsIdentModel
    private const string RfcProbe = Rfc + ".1.2.0"; // upsIdentModel

    private const int ApcEnterprise = 318;
    private const int EatonEnterprise = 534;

    // ---------- Erkennung ----------

    /// <summary>
    /// Welche USV-MIBs das Gerät beantwortet (leer = keine USV). Eigene Abfragen nach der Systemabfrage: Ein Gerät,
    /// das eine unbekannte OID mit Fehlerstatus beantwortet, gilt dann nur als „keine USV“, statt ganz auszufallen.
    /// Herstellerbäume nur bei passender Enterprise-Nummer, damit nicht jedes Gerät drei Proben bekommt.
    /// Jede Probe für sich: Bleibt eine ohne Antwort (Paket verloren, Agent kennt den Baum nicht und schweigt), gilt
    /// nur diese MIB als nicht vorhanden; die übrigen Proben und das normale Lesen laufen weiter, ohne Warnung.
    /// Ein leerer Modelltext zählt: Er belegt, dass das Gerät das Objekt kennt.
    /// </summary>
    internal static async Task<IReadOnlyList<string>> ProbeAsync(SafeSnmp snmp, string? objectId, CancellationToken ct)
    {
        var probes = new List<(string Name, string Oid)>();
        var enterprise = SnmpVendors.Enterprise(objectId);
        if (enterprise == ApcEnterprise) probes.Add((ApcName, ApcProbe));
        if (enterprise == EatonEnterprise) probes.Add((EatonName, EatonProbe));
        probes.Add((RfcName, RfcProbe));
        var found = new List<string>();
        foreach (var (name, oid) in probes)
        {
            try
            {
                if ((await snmp.GetAsync([oid], ct).ConfigureAwait(false)).Any(v => v.Oid == oid && !v.IsMissing))
                    found.Add(name);
            }
            catch (Exception ex) when (ex is SnmpErrorException or SnmpNoResponseException)
            {
                // Diese MIB hat das Gerät nicht (v1: noSuchName) oder es schweigt dazu.
            }
        }
        return found;
    }

    /// <summary>
    /// GET, das einzelne fehlende Objekte verkraftet: Antwortet das Gerät mit Fehlerstatus (alte Agenten bei einer
    /// unbekannten OID), wird jedes Objekt einzeln gefragt. Fehlende Werte fehlen im Ergebnis.
    /// </summary>
    internal static async Task<Dictionary<string, SnmpValue>> GetTolerantAsync(SafeSnmp snmp, IReadOnlyList<string> oids, CancellationToken ct)
    {
        var result = new Dictionary<string, SnmpValue>(StringComparer.Ordinal);
        await GetPartAsync(oids).ConfigureAwait(false);
        return result;

        // v1-Agenten lehnen die ganze Anfrage ab, wenn ein Objekt fehlt: dann in Hälften teilen statt jedes Objekt
        // einzeln zu fragen (bei 16 Objekten und einem unbekannten höchstens 9 statt 17 Anfragen).
        async Task GetPartAsync(IReadOnlyList<string> part)
        {
            try
            {
                Add(await snmp.GetAsync(part, ct).ConfigureAwait(false));
            }
            catch (SnmpErrorException) when (part.Count > 1)
            {
                var half = part.Count / 2;
                await GetPartAsync(part.Take(half).ToArray()).ConfigureAwait(false);
                await GetPartAsync(part.Skip(half).ToArray()).ConfigureAwait(false);
            }
            catch (SnmpErrorException)
            {
                // Dieses Objekt kennt das Gerät nicht.
            }
        }

        void Add(IReadOnlyList<SnmpValue> values)
        {
            foreach (var v in values)
                if (!v.IsMissing && v.Value.Length > 0) result.TryAdd(v.Oid, v);
        }
    }

    // ---------- Lesen ----------

    // Skalare, je Nummer das Objekt laut MIB (geprüft gegen UPS-MIB/RFC 1628, PowerNet-MIB und XUPS-MIB aus LibreNMS).
    private static readonly string[] RfcScalars =
    [
        "1.1", "1.2", "1.3", "1.4", // upsIdentManufacturer, Model, UPSSoftwareVersion, AgentSoftwareVersion
        "2.1", "2.3", "2.4", "2.5", "2.7", // upsBatteryStatus, EstimatedMinutesRemaining, EstimatedChargeRemaining, BatteryVoltage, BatteryTemperature
        "4.1", "4.2", // upsOutputSource, upsOutputFrequency
        "6.1", // upsAlarmsPresent
        "7.3", "7.4", // upsTestResultsSummary, upsTestResultsDetail
        "9.5", "9.6", // upsConfigOutputVA, upsConfigOutputPower
    ];
    private static readonly string[] ApcScalars =
    [
        "1.1.1", // upsBasicIdentModel
        "1.2.1", "1.2.2", "1.2.3", "1.2.9", // upsAdvIdentFirmwareRevision, DateOfManufacture, SerialNumber, ApparentPowerRating
        "2.1.1", "2.1.3", // upsBasicBatteryStatus, upsBasicBatteryLastReplaceDate
        // upsAdvBatteryCapacity, Temperature, RunTimeRemaining, ReplaceIndicator, NumOfBattPacks, NumOfBadBattPacks, ActualVoltage
        "2.2.1", "2.2.2", "2.2.3", "2.2.4", "2.2.5", "2.2.6", "2.2.8",
        "3.2.1", "3.2.4", // upsAdvInputLineVoltage, upsAdvInputFrequency
        "4.1.1", // upsBasicOutputStatus
        "4.2.1", "4.2.2", "4.2.3", "4.2.8", // upsAdvOutputVoltage, Frequency, Load, ActivePower
        "7.2.3", "7.2.4", // upsAdvTestDiagnosticsResults, upsAdvTestLastDiagnosticsDate
    ];
    private static readonly string[] EatonScalars =
    [
        "1.1", "1.2", "1.3", "1.6", // xupsIdentManufacturer, Model, SoftwareVersion, SerialNumber
        // xupsBatTimeRemaining, BatVoltage, BatCapacity, BatteryAbmStatus, BatteryLastReplacedDate, BatteryFailure, BatteryAged, BatteryLowCapacity
        "2.1", "2.2", "2.4", "2.5", "2.6", "2.7", "2.9", "2.10",
        "3.1", // xupsInputFrequency (0,1 Hz)
        "4.1", "4.2", "4.5", // xupsOutputLoad, xupsOutputFrequency, xupsOutputSource
        "6.1", // xupsEnvAmbientTemp
        "7.1", // xupsAlarms (Anzahl)
        "8.2", // xupsTestBatteryStatus
        "10.3", // xupsConfigOutputWatts
    ];

    /// <summary>Tabellen (Phasen, Alarme) als Spalte → Index → Wert.</summary>
    internal sealed class Tables
    {
        public Dictionary<string, Dictionary<string, SnmpValue>> Columns { get; } = new(StringComparer.Ordinal);

        public Dictionary<string, SnmpValue> Column(string oid) =>
            Columns.TryGetValue(oid, out var c) ? c : new Dictionary<string, SnmpValue>(StringComparer.Ordinal);
    }

    private static readonly string[] TableColumns =
    [
        $"{Rfc}.3.3.1.2", $"{Rfc}.3.3.1.3", // Eingang: Frequenz (0,1 Hz), Spannung
        $"{Rfc}.4.4.1.2", $"{Rfc}.4.4.1.3", $"{Rfc}.4.4.1.4", $"{Rfc}.4.4.1.5", // Ausgang: Spannung, Strom (0,1 A), Leistung, Last
        $"{Rfc}.6.2.1.2", // Alarm (OID des Alarmtyps)
        $"{Eaton}.3.4.1.2", // Eingang: Spannung
        // Ausgang: xupsOutputVoltage, xupsOutputCurrent (A), xupsOutputWatts, xupsOutputPercentLoad
        $"{Eaton}.4.4.1.2", $"{Eaton}.4.4.1.3", $"{Eaton}.4.4.1.4", $"{Eaton}.4.4.1.8",
    ];

    /// <summary>Alle OIDs, die der Reader anfragt (Skalare und Tabellenspalten); für den Abgleich mit der Freigabeliste.</summary>
    internal static IEnumerable<string> RequestedOids() =>
        new[] { ApcProbe, EatonProbe, RfcProbe }.Concat(RfcScalars.Select(s => $"{Rfc}.{s}.0")).Concat(ApcScalars.Select(s => $"{Apc}.{s}.0"))
            .Concat(EatonScalars.Select(s => $"{Eaton}.{s}.0")).Concat(TableColumns);

    internal static async Task ReadAsync(CollectContext ctx, SafeSnmp snmp, JsonObject raw, IReadOnlyList<string> mibs, CancellationToken ct)
    {
        var values = new Dictionary<string, SnmpValue>(StringComparer.Ordinal);
        var tables = new Tables();
        await ctx.SectionAsync("USV lesen", async () =>
        {
            foreach (var (name, root, scalars) in new[] { (ApcName, Apc, ApcScalars), (EatonName, Eaton, EatonScalars), (RfcName, Rfc, RfcScalars) })
            {
                if (!mibs.Contains(name)) continue;
                foreach (var (oid, v) in await GetTolerantAsync(snmp, scalars.Select(s => $"{root}.{s}.0").ToArray(), ct).ConfigureAwait(false))
                    values[oid] = v;
            }
            foreach (var column in TableColumns)
            {
                var owner = column.StartsWith(Eaton + ".", StringComparison.Ordinal) ? EatonName : RfcName;
                if (!mibs.Contains(owner)) continue;
                var max = column == $"{Rfc}.6.2.1.2" ? MaxAlarms : MaxLines;
                var walk = await snmp.WalkAsync(column, ct, max).ConfigureAwait(false);
                if (walk.Truncated) ctx.Output.Warnings.Add($"USV: mehr als {max} Einträge in {column}, gekürzt");
                var col = new Dictionary<string, SnmpValue>(StringComparer.Ordinal);
                foreach (var v in walk.Values)
                    if (!v.IsMissing && v.Oid.StartsWith(column + ".", StringComparison.Ordinal))
                        col.TryAdd(v.Oid[(column.Length + 1)..], v);
                tables.Columns[column] = col;
            }
        }).ConfigureAwait(false);
        raw["ups"] = Build(mibs, values, tables, DateOnly.FromDateTime(DateTime.Now), ctx.Ups);
    }

    // ---------- Aufbereiten (ohne Netzwerk, testbar) ----------

    private static readonly string[] RfcBattery = ["", "unbekannt", "normal", "schwach", "erschöpft"];
    private static readonly string[] ApcBattery = ["", "unbekannt", "normal", "schwach", "Fehler", "keine Batterie"];
    private static readonly string[] EatonBattery =
        ["", "lädt", "entlädt", "Erhaltungsladung", "Ruhephase", "unbekannt", "getrennt", "im Test", "Batterie prüfen"];
    private static readonly string[] RfcSource = ["", "sonstige", "keine (Ausgang aus)", "normal", "Bypass", "Batterie", "Booster", "Reducer"];
    private static readonly string[] EatonSource =
        ["", "sonstige", "keine (Ausgang aus)", "normal", "Bypass", "Batterie", "Booster", "Reducer", "Parallelbetrieb (Kapazität)",
         "Parallelbetrieb (redundant)", "Hocheffizienz", "Wartungs-Bypass", "ESS"];
    private static readonly string[] ApcOutput =
        ["", "unbekannt", "normal (online)", "Batterie", "SmartBoost", "zeitgesteuerter Ruhezustand", "Software-Bypass", "aus", "Neustart",
         "Bypass (geschaltet)", "Bypass (Hardwarefehler)", "Ruhezustand bis Netzrückkehr", "SmartTrim", "Eco-Modus", "Hot Standby",
         "Batterietest", "Not-Bypass", "Bypass-Bereitschaft", "Energiesparmodus", "Spot-Modus", "eConversion"];
    private static readonly string[] RfcTest = ["", "bestanden", "Warnung", "Fehler", "abgebrochen", "läuft", "kein Test ausgeführt"];
    private static readonly string[] ApcTest = ["", "bestanden", "fehlgeschlagen", "ungültiger Test", "läuft"];
    private static readonly string[] EatonTest = ["", "unbekannt", "bestanden", "fehlgeschlagen", "läuft", "nicht unterstützt", "gesperrt", "geplant"];

    // upsWellKnownAlarms (RFC 1628, 1.3.6.1.2.1.33.1.6.3.n)
    private static readonly string[] RfcAlarms =
    [
        "", "Batterie defekt", "Betrieb auf Batterie", "Batterie schwach", "Batterie erschöpft", "Temperatur außerhalb", "Eingang gestört",
        "Ausgang gestört", "Überlast", "Bypass aktiv", "Bypass gestört", "Ausgang auf Anforderung aus", "USV auf Anforderung aus",
        "Ladegerät defekt", "Ausgang aus", "USV aus", "Lüfter defekt", "Sicherung defekt", "allgemeiner Fehler", "Selbsttest fehlgeschlagen",
        "Kommunikation verloren", "wartet auf Netz", "Abschaltung steht an", "Abschaltung unmittelbar", "Test läuft",
    ];
    private const string RfcAlarmRoot = "1.3.6.1.2.1.33.1.6.3.";
    // Alarme, die nur einen Zustand melden und keinen Handlungsbedarf (Test läuft).
    private static readonly HashSet<int> InformationalAlarms = [24];

    internal static JsonObject Build(IReadOnlyList<string> mibs, IReadOnlyDictionary<string, SnmpValue> v, Tables t, DateOnly today, UpsThresholds thresholds)
    {
        string? Text(string oid) => SnmpReader.Text(v.GetValueOrDefault(oid));
        long? Num(string oid) =>
            v.GetValueOrDefault(oid) is { } x && long.TryParse(x.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) ? n : null;
        int? Int(string oid) => Num(oid) is { } n && n is >= int.MinValue and <= int.MaxValue ? (int)n : null;
        static string? Name(string[] names, int? n) =>
            n is { } i ? i > 0 && i < names.Length ? names[i] : $"Wert {i.ToString(CultureInfo.InvariantCulture)}" : null;
        string A(string s) => $"{Apc}.{s}.0";
        string E(string s) => $"{Eaton}.{s}.0";
        string R(string s) => $"{Rfc}.{s}.0";

        var problems = new List<string>();
        var ups = new JsonObject { ["sources"] = new JsonArray(mibs.Select(m => (JsonNode)m).ToArray()) };

        // Kennwerte
        ups["manufacturer"] = Text(E("1.1")) ?? Text(R("1.1")) ?? (mibs.Contains(ApcName) ? "APC" : null);
        ups["model"] = Text(A("1.1.1")) ?? Text(E("1.2")) ?? Text(R("1.2"));
        ups["serial"] = Text(A("1.2.3")) ?? Text(E("1.6"));
        ups["firmware"] = Text(A("1.2.1")) ?? Text(E("1.3")) ?? Text(R("1.3"));
        ups["agentFirmware"] = Text(R("1.4"));
        // APC liefert die Nennleistung als Text („1500“); UPS-MIB als Zahl.
        ups["ratedVa"] = Positive(ParseLeadingNumber(Text(A("1.2.9")))) ?? Positive(Num(R("9.5")));
        ups["ratedWatts"] = Positive(Num(E("10.3"))) ?? Positive(Num(R("9.6")));

        // Batterie
        var apcBattery = Int(A("2.1.1"));
        var rfcBattery = Int(R("2.1"));
        var eatonAbm = Int(E("2.5"));
        ups["batteryStatus"] = Name(ApcBattery, apcBattery) ?? Name(EatonBattery, eatonAbm) ?? Name(RfcBattery, rfcBattery);
        if (apcBattery is 3 || rfcBattery is 3) problems.Add("Batterie schwach");
        if (rfcBattery is 4) problems.Add("Batterie erschöpft");
        if (apcBattery is 4 || Int(E("2.7")) is 1) problems.Add("Batteriefehler");
        if (apcBattery is 5) problems.Add("keine Batterie erkannt");
        if (eatonAbm is 6) problems.Add("Batterie getrennt");
        if (eatonAbm is 8) problems.Add("Batterie prüfen");
        var replace = Int(A("2.2.4")) is 2 || Int(E("2.9")) is 1;
        ups["replaceBattery"] = Int(A("2.2.4")) is not null || Int(E("2.9")) is not null ? replace : null;
        if (replace) problems.Add("Batterie tauschen");

        // APC meldet 0 % für „nicht unterstützt“: nur glauben, wenn die Batterie nicht als normal gilt.
        var apcCapacity = Num(A("2.2.1")) is { } cap && (cap > 0 || apcBattery is not 2) ? cap : (long?)null;
        ups["capacityPercent"] = apcCapacity ?? Num(E("2.4")) ?? Num(R("2.4"));
        // Restlaufzeit: APC in 1/100 s (4294967295 = nicht vorhanden), Eaton in Sekunden, UPS-MIB in Minuten.
        ups["runtimeMinutes"] = Num(A("2.2.3")) is { } ticks && ticks < uint.MaxValue ? ticks / 6000
            : Num(E("2.1")) is { } seconds && seconds >= 0 ? seconds / 60
            : Num(R("2.3"));
        ups["batteryVoltage"] = Num(A("2.2.8")) is { } av && av >= 0 ? av
            : Num(E("2.2")) is { } ev && ev > 0 ? ev
            : Num(R("2.5")) is { } rv ? Math.Round(rv / 10.0, 1) : null;
        // APC: 255 = kein Fühler.
        ups["batteryTemperatureC"] = Num(A("2.2.2")) is { } at && at != 255 ? at : Num(R("2.7"));
        ups["ambientTemperatureC"] = Num(E("6.1"));
        ups["batteryPacks"] = Num(A("2.2.5"));
        ups["badBatteryPacks"] = Num(A("2.2.6"));
        if (Num(A("2.2.6")) is > 0) problems.Add($"{Num(A("2.2.6"))} Batteriepaket(e) defekt");

        // Batteriedatum: Tausch geht vor; sonst Herstelldatum der USV (dann vermutlich noch die erste Batterie).
        var replacedText = Text(A("2.1.3")) ?? Text(E("2.6"));
        var manufacturedText = Text(A("1.2.2"));
        var replaced = UpsValues.ParseDate(replacedText);
        var made = UpsValues.ParseDate(manufacturedText);
        ups["batteryReplaced"] = replacedText;
        ups["batteryReplacedOn"] = IsoDate(replaced);
        ups["manufactured"] = manufacturedText;
        ups["manufacturedOn"] = IsoDate(made);
        // Ein Tauschdatum in der Zukunft (Uhr der USV falsch gestellt) ergibt kein Alter: dann das Herstelldatum.
        if (replaced is { } r && r > today) problems.Add("Tauschdatum der Batterie liegt in der Zukunft (Uhr der USV prüfen)");
        if (replaced is { } r2 && r2 <= today)
            ups["batteryAge"] = Age("Tausch der Batterie", r2, today);
        else if (made is { } m && m <= today)
            ups["batteryAge"] = Age("Herstellung der USV, kein Tauschdatum bekannt", m, today);

        // Ausgang
        var apcOutput = Int(A("4.1.1"));
        var source = Int(E("4.5")) ?? Int(R("4.1"));
        ups["outputSource"] = Name(ApcOutput, apcOutput) ?? (Int(E("4.5")) is { } es ? Name(EatonSource, es) : Name(RfcSource, Int(R("4.1"))));
        var onBattery = apcOutput is 3 || source is 5;
        var onBypass = apcOutput is 6 or 9 or 10 or 16 || source is 4 or 11;
        if (onBattery) problems.Add("läuft auf Batterie");
        if (onBypass) problems.Add("Bypass aktiv (Last ungeschützt)");
        // APC 5 und 11: Ruhezustand, der Ausgang ist dabei aus.
        if (apcOutput is 5 or 7 or 11 || source is 2) problems.Add("Ausgang aus");

        // Phasentabellen: hier UPS-MIB vor Eaton (anders als bei den Skalaren). Beide messen dasselbe; die UPS-MIB
        // hat zusätzlich den Strom in 0,1 A und ist bei Eaton-Karten meist ebenfalls vorhanden.
        var output = Lines(t, $"{Rfc}.4.4.1", 2, 3, 4, 5, currentTenths: true);
        if (output.Count == 0) output = Lines(t, $"{Eaton}.4.4.1", 2, 3, 4, 8, currentTenths: false);
        ups["output"] = new JsonArray(output.Select(o => (JsonNode)o).ToArray());
        // Mehrphasig: die höchste Phase zählt (eine überlastete Phase schaltet ab, auch wenn die anderen frei sind).
        // Last laut MIB 0 bis 200 %; alles darüber ist ein Messfehler oder ein falsch belegtes Objekt.
        var loads = output.Select(o => (long?)o["loadPercent"]?.GetValue<long>())
            .Append(Num(A("4.2.3"))).Append(Num(E("4.1"))).Where(x => x is >= 0 and <= MaxLoadPercent).ToList();
        ups["loadPercent"] = loads.Count > 0 ? loads.Max() : null;
        ups["outputPowerWatts"] = Num(A("4.2.8")) is { } w && w >= 0 ? w : null;
        ups["outputVoltage"] = Num(A("4.2.1"));
        ups["outputFrequencyHz"] = Num(A("4.2.2")) is { } ahz ? ahz
            : Num(E("4.2")) is { } ehz ? Math.Round(ehz / 10.0, 1)
            : Num(R("4.2")) is { } rhz ? Math.Round(rhz / 10.0, 1) : null;

        // Eingang
        var input = new JsonArray();
        var rfcFreq = t.Column($"{Rfc}.3.3.1.2");
        var rfcVolt = t.Column($"{Rfc}.3.3.1.3");
        var eatonVolt = t.Column($"{Eaton}.3.4.1.2");
        foreach (var idx in rfcVolt.Keys.Union(rfcFreq.Keys).OrderBy(LineOrder).Take(MaxLines))
            input.Add(new JsonObject
            {
                ["line"] = idx,
                ["voltage"] = Long(rfcVolt.GetValueOrDefault(idx)),
                ["frequencyHz"] = Long(rfcFreq.GetValueOrDefault(idx)) is { } f ? Math.Round(f / 10.0, 1) : null,
            });
        // Eaton: Frequenz nur als ein Wert für den ganzen Eingang (0,1 Hz).
        var eatonHz = Num(E("3.1")) is { } ef && ef > 0 ? Math.Round(ef / 10.0, 1) : (double?)null;
        if (input.Count == 0)
            foreach (var idx in eatonVolt.Keys.OrderBy(LineOrder).Take(MaxLines))
                input.Add(new JsonObject { ["line"] = idx, ["voltage"] = Long(eatonVolt[idx]), ["frequencyHz"] = eatonHz });
        if (input.Count == 0 && (Num(A("3.2.1")) is not null || Num(A("3.2.4")) is not null))
            input.Add(new JsonObject { ["line"] = "1", ["voltage"] = Num(A("3.2.1")), ["frequencyHz"] = Num(A("3.2.4")) });
        ups["input"] = input;

        // Alarme (UPS-MIB): Typ als OID der well-known-Liste. Nur echte OIDs: Freitext an dieser Stelle wäre
        // Gerätetext, der als Bewertung im Dokument stünde.
        var alarms = new JsonArray();
        foreach (var (_, a) in t.Column($"{Rfc}.6.2.1.2").OrderBy(x => LineOrder(x.Key)))
        {
            var isOid = a.IsObjectId;
            var oid = a.Value.TrimStart('.');
            var known = isOid && oid.StartsWith(RfcAlarmRoot, StringComparison.Ordinal)
                        && int.TryParse(oid[RfcAlarmRoot.Length..], NumberStyles.None, CultureInfo.InvariantCulture, out var n) && n > 0 && n < RfcAlarms.Length
                ? n : (int?)null;
            var text = known is { } k ? RfcAlarms[k] : isOid ? $"herstellereigener Alarm ({oid})" : "unbekannter Alarm";
            alarms.Add(text);
            // Batterie- und Bypassbetrieb stehen schon als Zustand in den Hinweisen; „Test läuft“ ist nur ein Zustand.
            var duplicate = known is 2 && onBattery || known is 9 && onBypass;
            if (!duplicate && (known is not { } kk || !InformationalAlarms.Contains(kk))) problems.Add($"Alarm „{text}“");
        }
        ups["alarms"] = alarms;
        var alarmCount = Num(R("6.1")) ?? Num(E("7.1"));
        ups["alarmCount"] = alarmCount;
        if (alarms.Count == 0 && alarmCount is > 0 and var count)
            problems.Add($"{count} Alarm(e) aktiv (Einzelheiten in der Oberfläche der USV)");

        // Selbsttest
        var apcTest = Int(A("7.2.3"));
        var rfcTest = Int(R("7.3"));
        var eatonTest = Int(E("8.2"));
        ups["test"] = new JsonObject
        {
            ["result"] = Name(ApcTest, apcTest) ?? Name(EatonTest, eatonTest) ?? Name(RfcTest, rfcTest),
            ["date"] = Text(A("7.2.4")),
            ["dateOn"] = IsoDate(UpsValues.ParseDate(Text(A("7.2.4")))),
            ["detail"] = Text(R("7.4")),
        };
        if (apcTest is 2 || eatonTest is 3 || rfcTest is 3) problems.Add("letzter Selbsttest fehlgeschlagen");
        else if (rfcTest is 2) problems.Add("letzter Selbsttest mit Warnung");

        ups["deviceProblems"] = new JsonArray(problems.Distinct().Select(p => (JsonNode)p).ToArray());
        ups["thresholds"] = new JsonObject
        {
            ["runtimeMinutes"] = thresholds.RuntimeMinutes,
            ["loadPercent"] = thresholds.LoadPercent,
            ["batteryAgeYears"] = thresholds.BatteryAgeYears,
        };
        ups["collectedOn"] = today.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        return ups;
    }

    private static string? IsoDate(DateOnly? date) => date?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);

    private static JsonObject Age(string basis, DateOnly date, DateOnly today) => new()
    {
        ["basis"] = basis,
        ["date"] = date.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture),
        ["days"] = UpsValues.AgeDays(date, today),
    };

    private static List<JsonObject> Lines(Tables t, string entry, int voltage, int? current, int power, int load, bool currentTenths)
    {
        var v = t.Column($"{entry}.{voltage}");
        var c = current is { } ci ? t.Column($"{entry}.{ci}") : new Dictionary<string, SnmpValue>();
        var p = t.Column($"{entry}.{power}");
        var l = t.Column($"{entry}.{load}");
        return v.Keys.Union(l.Keys).Union(p.Keys).OrderBy(LineOrder).Take(MaxLines).Select(idx => new JsonObject
        {
            ["line"] = idx,
            ["voltage"] = Long(v.GetValueOrDefault(idx)),
            ["currentA"] = Long(c.GetValueOrDefault(idx)) is { } a ? currentTenths ? Math.Round(a / 10.0, 1) : a : null,
            ["powerWatts"] = Long(p.GetValueOrDefault(idx)),
            ["loadPercent"] = Long(l.GetValueOrDefault(idx)),
        }).ToList();
    }

    private static int LineOrder(string index) =>
        int.TryParse(index, NumberStyles.None, CultureInfo.InvariantCulture, out var n) ? n : int.MaxValue;

    private static long? Long(SnmpValue? v) =>
        v is not null && long.TryParse(v.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) ? n : null;

    private static long? Positive(long? n) => n is > 0 ? n : null;

    private static long? ParseLeadingNumber(string? text)
    {
        if (text is null) return null;
        var digits = new string(text.TrimStart().TakeWhile(char.IsAsciiDigit).ToArray());
        return digits.Length is > 0 and < 10 ? long.Parse(digits, CultureInfo.InvariantCulture) : null;
    }
}
