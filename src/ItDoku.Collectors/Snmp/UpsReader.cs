using System.Globalization;
using System.Text.Json.Nodes;
using ItDoku.Collectors.Engine;
using ItDoku.Core.Model;
using ItDoku.Transports.Snmp;

namespace ItDoku.Collectors.Snmp;

/// <summary>
/// UPS over SNMP: UPS-MIB (RFC 1628), APC PowerNet-MIB and Eaton XUPS-MIB. The three MIBs measure in different units (remaining
/// runtime in minutes, 1/100 s or seconds; voltage in 0.1 V or V); everything is brought into one form here. Vendor values take
/// precedence (serial number and battery data are missing in the UPS-MIB), the UPS-MIB fills the gaps. Assessment happens only
/// in the document; this holds the values, the project's thresholds and the reference date.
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
    /// <summary>Highest load according to UPS-MIB and XUPS-MIB (0..200%).</summary>
    private const int MaxLoadPercent = 200;

    private const string ApcProbe = Apc + ".1.1.1.0"; // upsBasicIdentModel
    private const string EatonProbe = Eaton + ".1.2.0"; // xupsIdentModel
    private const string RfcProbe = Rfc + ".1.2.0"; // upsIdentModel

    private const int ApcEnterprise = 318;
    private const int EatonEnterprise = 534;

    // ---------- Detection ----------

    /// <summary>
    /// Which UPS MIBs the device answers (empty = no UPS). Separate queries after the system query: a device that answers an
    /// unknown OID with an error status then only counts as "no UPS" instead of failing entirely. Vendor trees only with a
    /// matching enterprise number, so that not every device gets three probes. Each probe on its own: if one gets no answer
    /// (packet lost, agent does not know the tree and stays silent), only that MIB counts as absent; the other probes and the
    /// normal reading continue, without a warning. An empty model text counts: it proves that the device knows the object.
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
                // The device does not have this MIB (v1: noSuchName) or stays silent about it.
            }
        }
        return found;
    }

    /// <summary>
    /// GET that copes with individual missing objects: if the device answers with an error status (old agents for an unknown
    /// OID), each object is requested individually. Missing values are absent from the result.
    /// </summary>
    internal static async Task<Dictionary<string, SnmpValue>> GetTolerantAsync(SafeSnmp snmp, IReadOnlyList<string> oids, CancellationToken ct)
    {
        var result = new Dictionary<string, SnmpValue>(StringComparer.Ordinal);
        await GetPartAsync(oids).ConfigureAwait(false);
        return result;

        // v1 agents reject the whole request if one object is missing: then split it into halves instead of requesting each
        // object individually (with 16 objects and one unknown, at most 9 instead of 17 requests).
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
                // The device does not know this object.
            }
        }

        void Add(IReadOnlyList<SnmpValue> values)
        {
            foreach (var v in values)
                if (!v.IsMissing && v.Value.Length > 0) result.TryAdd(v.Oid, v);
        }
    }

    // ---------- Reading ----------

    // Scalars, per number the object according to the MIB (checked against UPS-MIB/RFC 1628, PowerNet-MIB and XUPS-MIB from
    // LibreNMS).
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
        // upsAdvBatteryCapacity, Temperature, RunTimeRemaining, ReplaceIndicator, NumOfBattPacks, NumOfBadBattPacks,
        // ActualVoltage
        "2.2.1", "2.2.2", "2.2.3", "2.2.4", "2.2.5", "2.2.6", "2.2.8",
        "3.2.1", "3.2.4", // upsAdvInputLineVoltage, upsAdvInputFrequency
        "4.1.1", // upsBasicOutputStatus
        "4.2.1", "4.2.2", "4.2.3", "4.2.8", // upsAdvOutputVoltage, Frequency, Load, ActivePower
        "7.2.3", "7.2.4", // upsAdvTestDiagnosticsResults, upsAdvTestLastDiagnosticsDate
    ];
    private static readonly string[] EatonScalars =
    [
        "1.1", "1.2", "1.3", "1.6", // xupsIdentManufacturer, Model, SoftwareVersion, SerialNumber
        // xupsBatTimeRemaining, BatVoltage, BatCapacity, BatteryAbmStatus, BatteryLastReplacedDate, BatteryFailure,
        // BatteryAged, BatteryLowCapacity
        "2.1", "2.2", "2.4", "2.5", "2.6", "2.7", "2.9", "2.10",
        "3.1", // xupsInputFrequency (0.1 Hz)
        "4.1", "4.2", "4.5", // xupsOutputLoad, xupsOutputFrequency, xupsOutputSource
        "6.1", // xupsEnvAmbientTemp
        "7.1", // xupsAlarms (count)
        "8.2", // xupsTestBatteryStatus
        "10.3", // xupsConfigOutputWatts
    ];

    /// <summary>Tables (phases, alarms) as column → index → value.</summary>
    internal sealed class Tables
    {
        public Dictionary<string, Dictionary<string, SnmpValue>> Columns { get; } = new(StringComparer.Ordinal);

        public Dictionary<string, SnmpValue> Column(string oid) =>
            Columns.TryGetValue(oid, out var c) ? c : new Dictionary<string, SnmpValue>(StringComparer.Ordinal);
    }

    private static readonly string[] TableColumns =
    [
        $"{Rfc}.3.3.1.2", $"{Rfc}.3.3.1.3", // Input: frequency (0.1 Hz), voltage
        $"{Rfc}.4.4.1.2", $"{Rfc}.4.4.1.3", $"{Rfc}.4.4.1.4", $"{Rfc}.4.4.1.5", // Output: voltage, current (0.1 A), power, load
        $"{Rfc}.6.2.1.2", // Alarm (OID of the alarm type)
        $"{Eaton}.3.4.1.2", // Input: voltage
        // Output: xupsOutputVoltage, xupsOutputCurrent (A), xupsOutputWatts, xupsOutputPercentLoad
        $"{Eaton}.4.4.1.2", $"{Eaton}.4.4.1.3", $"{Eaton}.4.4.1.4", $"{Eaton}.4.4.1.8",
    ];

    /// <summary>All OIDs the reader requests (scalars and table columns); for checking against the allow list.</summary>
    internal static IEnumerable<string> RequestedOids() =>
        new[] { ApcProbe, EatonProbe, RfcProbe }.Concat(RfcScalars.Select(s => $"{Rfc}.{s}.0")).Concat(ApcScalars.Select(s => $"{Apc}.{s}.0"))
            .Concat(EatonScalars.Select(s => $"{Eaton}.{s}.0")).Concat(TableColumns);

    internal static async Task ReadAsync(CollectContext ctx, SafeSnmp snmp, JsonObject raw, IReadOnlyList<string> mibs, CancellationToken ct)
    {
        var values = new Dictionary<string, SnmpValue>(StringComparer.Ordinal);
        var tables = new Tables();
        await ctx.SectionAsync(Tr("Read UPS"), async () =>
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
                if (walk.Truncated) ctx.Output.Warnings.Add(Tr($"UPS: more than {max} entries in {column}, truncated"));
                var col = new Dictionary<string, SnmpValue>(StringComparer.Ordinal);
                foreach (var v in walk.Values)
                    if (!v.IsMissing && v.Oid.StartsWith(column + ".", StringComparison.Ordinal))
                        col.TryAdd(v.Oid[(column.Length + 1)..], v);
                tables.Columns[column] = col;
            }
        }).ConfigureAwait(false);
        raw["ups"] = Build(mibs, values, tables, DateOnly.FromDateTime(DateTime.Now), ctx.Ups);
    }

    // ---------- Processing (without network, testable) ----------

    private static string[] RfcBattery => RfcBatteryByLanguage.Value;

    private static readonly PerLanguage<string[]> RfcBatteryByLanguage = new(() => ["", Tr("unknown"), "normal", Tr("low"), Tr("depleted")]);
    private static string[] ApcBattery => ApcBatteryByLanguage.Value;

    private static readonly PerLanguage<string[]> ApcBatteryByLanguage = new(() => ["", Tr("unknown"), "normal", Tr("low"), Tr("Error"), Tr("no battery")]);
    private static string[] EatonBattery => EatonBatteryByLanguage.Value;

    private static readonly PerLanguage<string[]> EatonBatteryByLanguage = new(() => ["", Tr("charging"), Tr("discharging"), Tr("Float charge"), Tr("Resting"), Tr("unknown"), Tr("disconnected"), Tr("being tested"), Tr("Check battery")]);
    private static string[] RfcSource => RfcSourceByLanguage.Value;

    private static readonly PerLanguage<string[]> RfcSourceByLanguage = new(() => ["", Tr("other"), Tr("none (output off)"), "normal", "Bypass", Tr("Battery"), "Booster", "Reducer"]);
    private static string[] EatonSource => EatonSourceByLanguage.Value;

    private static readonly PerLanguage<string[]> EatonSourceByLanguage = new(() => ["", Tr("other"), Tr("none (output off)"), "normal", "Bypass", Tr("Battery"), "Booster", "Reducer", Tr("Parallel operation (capacity)"),
         Tr("Parallel operation (redundant)"), Tr("High efficiency"), Tr("Maintenance bypass"), "ESS"]);
    private static string[] ApcOutput => ApcOutputByLanguage.Value;

    private static readonly PerLanguage<string[]> ApcOutputByLanguage = new(() => ["", Tr("unknown"), "normal (online)", Tr("Battery"), "SmartBoost", Tr("timed sleep"), Tr("Software bypass"), Tr("off"), Tr("restarting"),
         Tr("Bypass (switched)"), Tr("Bypass (hardware failure)"), Tr("Sleep until power returns"), "SmartTrim", Tr("Eco mode"), "Hot Standby",
         Tr("Battery test"), Tr("Emergency bypass"), Tr("Bypass standby"), Tr("Power saving mode"), Tr("Spot mode"), "eConversion"]);
    private static string[] RfcTest => RfcTestByLanguage.Value;

    private static readonly PerLanguage<string[]> RfcTestByLanguage = new(() => ["", Tr("passed"), Tr("Warning"), Tr("Error"), Tr("aborted"), Tr("running"), Tr("no test performed")]);
    private static string[] ApcTest => ApcTestByLanguage.Value;

    private static readonly PerLanguage<string[]> ApcTestByLanguage = new(() => ["", Tr("passed"), Tr("failed"), Tr("invalid test"), Tr("running")]);
    private static string[] EatonTest => EatonTestByLanguage.Value;

    private static readonly PerLanguage<string[]> EatonTestByLanguage = new(() => ["", Tr("unknown"), Tr("passed"), Tr("failed"), Tr("running"), Tr("not supported"), Tr("inhibited"), Tr("scheduled")]);

    // upsWellKnownAlarms (RFC 1628, 1.3.6.1.2.1.33.1.6.3.n)
    private static string[] RfcAlarms => RfcAlarmsByLanguage.Value;

    private static readonly PerLanguage<string[]> RfcAlarmsByLanguage = new(() => [
        "", Tr("Battery defective"), Tr("Running on battery"), Tr("Battery low"), Tr("Battery depleted"), Tr("Temperature out of range"), Tr("Input fault"),
        Tr("Output fault"), Tr("Overload"), Tr("Bypass active"), Tr("Bypass fault"), Tr("Output off as requested"), Tr("UPS off as requested"),
        Tr("Charger defective"), Tr("Output off"), Tr("UPS off"), Tr("Fan defective"), Tr("Fuse defective"), Tr("general fault"), Tr("Self-test failed"),
        Tr("Communication lost"), Tr("waiting for mains power"), Tr("Shutdown pending"), Tr("Shutdown imminent"), Tr("Test running"),
    ]);
    private const string RfcAlarmRoot = "1.3.6.1.2.1.33.1.6.3.";
    // Alarms that only report a state and require no action (test running).
    private static readonly HashSet<int> InformationalAlarms = [24];

    internal static JsonObject Build(IReadOnlyList<string> mibs, IReadOnlyDictionary<string, SnmpValue> v, Tables t, DateOnly today, UpsThresholds thresholds)
    {
        string? Text(string oid) => SnmpReader.Text(v.GetValueOrDefault(oid));
        long? Num(string oid) =>
            v.GetValueOrDefault(oid) is { } x && long.TryParse(x.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) ? n : null;
        int? Int(string oid) => Num(oid) is { } n && n is >= int.MinValue and <= int.MaxValue ? (int)n : null;
        static string? Name(string[] names, int? n) =>
            n is { } i ? i > 0 && i < names.Length ? names[i] : Tr($"value {i.ToString(CultureInfo.InvariantCulture)}") : null;
        string A(string s) => $"{Apc}.{s}.0";
        string E(string s) => $"{Eaton}.{s}.0";
        string R(string s) => $"{Rfc}.{s}.0";

        var problems = new List<string>();
        var ups = new JsonObject { ["sources"] = new JsonArray(mibs.Select(m => (JsonNode)m).ToArray()) };

        // Key figures
        ups["manufacturer"] = Text(E("1.1")) ?? Text(R("1.1")) ?? (mibs.Contains(ApcName) ? "APC" : null);
        ups["model"] = Text(A("1.1.1")) ?? Text(E("1.2")) ?? Text(R("1.2"));
        ups["serial"] = Text(A("1.2.3")) ?? Text(E("1.6"));
        ups["firmware"] = Text(A("1.2.1")) ?? Text(E("1.3")) ?? Text(R("1.3"));
        ups["agentFirmware"] = Text(R("1.4"));
        // APC delivers the rated power as text ("1500"); UPS-MIB as a number.
        ups["ratedVa"] = Positive(ParseLeadingNumber(Text(A("1.2.9")))) ?? Positive(Num(R("9.5")));
        ups["ratedWatts"] = Positive(Num(E("10.3"))) ?? Positive(Num(R("9.6")));

        // Battery
        var apcBattery = Int(A("2.1.1"));
        var rfcBattery = Int(R("2.1"));
        var eatonAbm = Int(E("2.5"));
        ups["batteryStatus"] = Name(ApcBattery, apcBattery) ?? Name(EatonBattery, eatonAbm) ?? Name(RfcBattery, rfcBattery);
        if (apcBattery is 3 || rfcBattery is 3) problems.Add(Tr("Battery low"));
        if (rfcBattery is 4) problems.Add(Tr("Battery depleted"));
        if (apcBattery is 4 || Int(E("2.7")) is 1) problems.Add(Tr("Battery fault"));
        if (apcBattery is 5) problems.Add(Tr("no battery detected"));
        if (eatonAbm is 6) problems.Add(Tr("Battery disconnected"));
        if (eatonAbm is 8) problems.Add(Tr("Check battery"));
        var replace = Int(A("2.2.4")) is 2 || Int(E("2.9")) is 1;
        ups["replaceBattery"] = Int(A("2.2.4")) is not null || Int(E("2.9")) is not null ? replace : null;
        if (replace) problems.Add(Tr("Replace battery"));

        // APC reports 0% for "not supported": only believe it if the battery is not considered normal.
        var apcCapacity = Num(A("2.2.1")) is { } cap && (cap > 0 || apcBattery is not 2) ? cap : (long?)null;
        ups["capacityPercent"] = apcCapacity ?? Num(E("2.4")) ?? Num(R("2.4"));
        // Remaining runtime: APC in 1/100 s (4294967295 = not present), Eaton in seconds, UPS-MIB in minutes.
        ups["runtimeMinutes"] = Num(A("2.2.3")) is { } ticks && ticks < uint.MaxValue ? ticks / 6000
            : Num(E("2.1")) is { } seconds && seconds >= 0 ? seconds / 60
            : Num(R("2.3"));
        ups["batteryVoltage"] = Num(A("2.2.8")) is { } av && av >= 0 ? av
            : Num(E("2.2")) is { } ev && ev > 0 ? ev
            : Num(R("2.5")) is { } rv ? Math.Round(rv / 10.0, 1) : null;
        // APC: 255 = no sensor.
        ups["batteryTemperatureC"] = Num(A("2.2.2")) is { } at && at != 255 ? at : Num(R("2.7"));
        ups["ambientTemperatureC"] = Num(E("6.1"));
        ups["batteryPacks"] = Num(A("2.2.5"));
        ups["badBatteryPacks"] = Num(A("2.2.6"));
        if (Num(A("2.2.6")) is > 0) problems.Add(Tr($"{Num(A("2.2.6"))} battery pack(s) defective"));

        // Battery date: replacement takes precedence; otherwise the UPS manufacture date (then probably still the first
        // battery).
        var replacedText = Text(A("2.1.3")) ?? Text(E("2.6"));
        var manufacturedText = Text(A("1.2.2"));
        var replaced = UpsValues.ParseDate(replacedText);
        var made = UpsValues.ParseDate(manufacturedText);
        ups["batteryReplaced"] = replacedText;
        ups["batteryReplacedOn"] = IsoDate(replaced);
        ups["manufactured"] = manufacturedText;
        ups["manufacturedOn"] = IsoDate(made);
        // A replacement date in the future (UPS clock set wrong) yields no age: then the manufacture date.
        if (replaced is { } r && r > today) problems.Add(Tr("Battery replacement date is in the future (check the UPS clock)"));
        if (replaced is { } r2 && r2 <= today)
            ups["batteryAge"] = Age(Tr("Battery replacement"), r2, today);
        else if (made is { } m && m <= today)
            ups["batteryAge"] = Age(Tr("UPS manufacturing date, no replacement date known"), m, today);

        // Output
        var apcOutput = Int(A("4.1.1"));
        var source = Int(E("4.5")) ?? Int(R("4.1"));
        ups["outputSource"] = Name(ApcOutput, apcOutput) ?? (Int(E("4.5")) is { } es ? Name(EatonSource, es) : Name(RfcSource, Int(R("4.1"))));
        var onBattery = apcOutput is 3 || source is 5;
        var onBypass = apcOutput is 6 or 9 or 10 or 16 || source is 4 or 11;
        if (onBattery) problems.Add(Tr("running on battery"));
        if (onBypass) problems.Add(Tr("Bypass active (load unprotected)"));
        // APC 5 and 11: sleep mode, the output is off.
        if (apcOutput is 5 or 7 or 11 || source is 2) problems.Add(Tr("Output off"));

        // Phase tables: here UPS-MIB before Eaton (unlike the scalars). Both measure the same; the UPS-MIB additionally has
        // the current in 0.1 A and is usually present on Eaton cards too.
        var output = Lines(t, $"{Rfc}.4.4.1", 2, 3, 4, 5, currentTenths: true);
        if (output.Count == 0) output = Lines(t, $"{Eaton}.4.4.1", 2, 3, 4, 8, currentTenths: false);
        ups["output"] = new JsonArray(output.Select(o => (JsonNode)o).ToArray());
        // Multi-phase: the highest phase counts (an overloaded phase shuts down even if the others are idle). Load according
        // to the MIB is 0 to 200%; anything above is a measurement error or a wrongly assigned object.
        var loads = output.Select(o => (long?)o["loadPercent"]?.GetValue<long>())
            .Append(Num(A("4.2.3"))).Append(Num(E("4.1"))).Where(x => x is >= 0 and <= MaxLoadPercent).ToList();
        ups["loadPercent"] = loads.Count > 0 ? loads.Max() : null;
        ups["outputPowerWatts"] = Num(A("4.2.8")) is { } w && w >= 0 ? w : null;
        ups["outputVoltage"] = Num(A("4.2.1"));
        ups["outputFrequencyHz"] = Num(A("4.2.2")) is { } ahz ? ahz
            : Num(E("4.2")) is { } ehz ? Math.Round(ehz / 10.0, 1)
            : Num(R("4.2")) is { } rhz ? Math.Round(rhz / 10.0, 1) : null;

        // Input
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
        // Eaton: frequency only as one value for the whole input (0.1 Hz).
        var eatonHz = Num(E("3.1")) is { } ef && ef > 0 ? Math.Round(ef / 10.0, 1) : (double?)null;
        if (input.Count == 0)
            foreach (var idx in eatonVolt.Keys.OrderBy(LineOrder).Take(MaxLines))
                input.Add(new JsonObject { ["line"] = idx, ["voltage"] = Long(eatonVolt[idx]), ["frequencyHz"] = eatonHz });
        if (input.Count == 0 && (Num(A("3.2.1")) is not null || Num(A("3.2.4")) is not null))
            input.Add(new JsonObject { ["line"] = "1", ["voltage"] = Num(A("3.2.1")), ["frequencyHz"] = Num(A("3.2.4")) });
        ups["input"] = input;

        // Alarms (UPS-MIB): type as an OID from the well-known list. Real OIDs only: free text in this place would be device
        // text appearing in the document as an assessment.
        var alarms = new JsonArray();
        foreach (var (_, a) in t.Column($"{Rfc}.6.2.1.2").OrderBy(x => LineOrder(x.Key)))
        {
            var isOid = a.IsObjectId;
            var oid = a.Value.TrimStart('.');
            var known = isOid && oid.StartsWith(RfcAlarmRoot, StringComparison.Ordinal)
                        && int.TryParse(oid[RfcAlarmRoot.Length..], NumberStyles.None, CultureInfo.InvariantCulture, out var n) && n > 0 && n < RfcAlarms.Length
                ? n : (int?)null;
            var text = known is { } k ? RfcAlarms[k] : isOid ? Tr($"vendor-specific alarm ({oid})") : Tr("unknown alarm");
            alarms.Add(text);
            // Battery and bypass operation are already in the hints as a state; "test running" is only a state.
            var duplicate = known is 2 && onBattery || known is 9 && onBypass;
            if (!duplicate && (known is not { } kk || !InformationalAlarms.Contains(kk))) problems.Add(Tr($"Alarm \"{text}\""));
        }
        ups["alarms"] = alarms;
        var alarmCount = Num(R("6.1")) ?? Num(E("7.1"));
        ups["alarmCount"] = alarmCount;
        if (alarms.Count == 0 && alarmCount is > 0 and var count)
            problems.Add(Tr($"{count} alarm(s) active (details in the UPS user interface)"));

        // Self-test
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
        if (apcTest is 2 || eatonTest is 3 || rfcTest is 3) problems.Add(Tr("last self-test failed"));
        else if (rfcTest is 2) problems.Add(Tr("last self-test with warning"));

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
