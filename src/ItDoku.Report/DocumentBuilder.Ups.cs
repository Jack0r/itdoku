using System.Globalization;
using System.Text.Json.Nodes;
using ItDoku.Core.Model;
using static ItDoku.Report.Fmt;

namespace ItDoku.Report;

/// <summary>UPS chapter: per device key figures, battery, input and output, plus notes according to the project's
/// thresholds.</summary>
public static partial class DocumentBuilder
{
    private const decimal DaysPerYear = 365.25m;

    private static bool IsUps(CollectorOutput o) => o.Collector == "snmp" && Str(o.Data["snmp"], "class") == "ups";

    private static Section? UpsSection(IReadOnlyList<CollectorOutput> outputs)
    {
        var read = outputs.Where(IsUps).OrderBy(SnmpTitle, StringComparer.OrdinalIgnoreCase).ToList();
        if (read.Count == 0) return null;
        var section = new Section(Tr("UPS"));
        section.Paragraph(read.Count == 1 ? Tr("1 UPS read via SNMP.") : Tr($"{read.Count} UPSs read via SNMP."));
        AddV2cNote(section, read);
        var thresholds = read.Select(o => Field(Field(o.Data["snmp"], "ups"), "thresholds")).FirstOrDefault(t => t is not null);
        section.Note(Tr($"Notes based on the project thresholds: remaining runtime below "
                        + $"{Threshold(thresholds, "runtimeMinutes", UpsThresholds.DefaultRuntimeMinutes)} minutes, load from "
                        + $"{Threshold(thresholds, "loadPercent", UpsThresholds.DefaultLoadPercent)}%, battery age from "
                        + $"{Threshold(thresholds, "batteryAgeYears", UpsThresholds.DefaultBatteryAgeYears)} years; plus what the UPS "
                        + $"itself reports."));

        var duplicateTitles = read.GroupBy(SnmpTitle, StringComparer.OrdinalIgnoreCase).Where(g => g.Count() > 1)
            .Select(g => g.Key).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var o in read)
        {
            var title = SnmpTitle(o);
            var sub = section.Sub(duplicateTitles.Contains(title) ? $"{title} ({o.Target})" : title);
            sub.Key = SectionKeys.Output(o);
            AddUps(sub, o);
        }
        return section;
    }

    /// <summary>Date in German format if the reader could parse it; otherwise the text as delivered by the device.</summary>
    private static string? UpsDate(JsonNode? node, string isoKey, string rawKey) => DayText(node, isoKey) ?? Str(node, rawKey);

    /// <summary>Calendar day (yyyy-MM-dd, without time) in German format; as a date without time zone, so that no day
    /// slips.</summary>
    private static string? DayText(JsonNode? node, string key) =>
        DateOnly.TryParseExact(Str(node, key), "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var d)
            ? d.ToString(Texts.DateFormat, CultureInfo.InvariantCulture) : null;

    private static int Threshold(JsonNode? thresholds, string key, int fallback) => Int(thresholds, key) is { } n and >= 0 ? n : fallback;

    /// <summary>
    /// Notes on a UPS: first what the device itself reports, then the thresholds. The thresholds are in the
    /// raw data (from the run), so that a document regenerated later states the same values; older raw data without
    /// thresholds use the default values.
    /// </summary>
    internal static IReadOnlyList<string> UpsHints(JsonNode? ups)
    {
        var hints = Rows(ups, "deviceProblems").Select(p => Tr($"Device reports: {p}")).ToList();
        var t = Field(ups, "thresholds");
        var runtimeLimit = Threshold(t, "runtimeMinutes", UpsThresholds.DefaultRuntimeMinutes);
        var loadLimit = Threshold(t, "loadPercent", UpsThresholds.DefaultLoadPercent);
        var ageLimit = Threshold(t, "batteryAgeYears", UpsThresholds.DefaultBatteryAgeYears);

        if (Num(ups, "runtimeMinutes") is { } runtime && runtime < runtimeLimit)
            hints.Add(Tr($"Remaining runtime {runtime.ToString("0", Texts.Culture)} minutes at the current load (note below "
                         + $"{runtimeLimit} minutes): may not be enough for an orderly shutdown."));
        if (Num(ups, "loadPercent") is { } load && load >= loadLimit)
            hints.Add(Tr($"Load {load.ToString("0", Texts.Culture)}% (note from {loadLimit}%): little reserve and shorter runtime."));
        if (Field(ups, "batteryAge") is { } age && Num(age, "days") is { } days && days / DaysPerYear >= ageLimit)
            hints.Add(Tr($"Battery about {(days / DaysPerYear).ToString("0.0", Texts.Culture)} years old (note from {ageLimit} years; "
                         + $"counted from {Str(age, "basis")}): consider replacement."));
        return hints;
    }

    private static void AddUps(Section s, CollectorOutput o)
    {
        var snmp = o.Data["snmp"]!;
        var ups = snmp["ups"];
        var age = Field(ups, "batteryAge");
        var hints = UpsHints(ups);
        if (hints.Count > 0) s.Note(string.Join(" ", hints.Select(h => h.EndsWith('.') ? h : h + ".")));

        s.KeyValues(
            (Tr("Manufacturer"), Str(ups, "manufacturer") ?? Str(snmp["system"], "vendor")),
            (Tr("Model"), Str(ups, "model")),
            (Tr("Serial number"), Str(ups, "serial")),
            ("Firmware", Str(ups, "firmware")),
            (Tr("Network card"), Str(ups, "agentFirmware")),
            (Tr("Rated power"), string.Join(" / ", new[]
            {
                Num(ups, "ratedVa") is { } va ? $"{va.ToString("0", Texts.Culture)} VA" : null,
                Num(ups, "ratedWatts") is { } w ? $"{w.ToString("0", Texts.Culture)} W" : null,
            }.Where(x => x is not null)) is { Length: > 0 } rated ? rated : null),
            (Tr("Operating mode"), Str(ups, "outputSource")),
            (Tr("Output voltage"), Num(ups, "outputVoltage") is { } ov ? $"{ov.ToString("0", Texts.Culture)} V" : null),
            (Tr("Load"), Num(ups, "loadPercent") is { } load ? $"{load.ToString("0", Texts.Culture)} %" : null),
            (Tr("Output power"), Num(ups, "outputPowerWatts") is { } pw ? $"{pw.ToString("0", Texts.Culture)} W" : null),
            (Tr("Remaining runtime"), Num(ups, "runtimeMinutes") is { } rt ? Tr($"{rt.ToString("0", Texts.Culture)} minutes") : null),
            (Tr("Battery charge"), Num(ups, "capacityPercent") is { } cap ? $"{cap.ToString("0", Texts.Culture)} %" : null),
            (Tr("Battery status"), Str(ups, "batteryStatus")),
            (Tr("Replace battery"), YesNo(Bool(ups, "replaceBattery")) is { Length: > 0 } yn ? yn : null),
            // APC counts only external packs; the built-in battery is not counted.
            (Tr("External battery packs"), Num(ups, "batteryPacks") is { } packs
                ? $"{packs.ToString("0", Texts.Culture)}" + (Num(ups, "badBatteryPacks") is { } bad && bad > 0 ? Tr($", of which {bad.ToString("0", Texts.Culture)} defective") : "")
                : null),
            (Tr("Battery voltage"), Num(ups, "batteryVoltage") is { } bv ? $"{bv.ToString("0.#", Texts.Culture)} V" : null),
            (Tr("Battery temperature"), Num(ups, "batteryTemperatureC") is { } bt ? $"{bt.ToString("0", Texts.Culture)} °C" : null),
            (Tr("Ambient temperature"), Num(ups, "ambientTemperatureC") is { } amb ? $"{amb.ToString("0", Texts.Culture)} °C" : null),
            (Tr("Battery replaced"), UpsDate(ups, "batteryReplacedOn", "batteryReplaced")),
            (Tr("Manufactured on"), UpsDate(ups, "manufacturedOn", "manufactured")),
            (Tr("Battery age"), age is not null && Num(age, "days") is { } d
                ? Tr($"{(d / DaysPerYear).ToString("0.0", Texts.Culture)} years (since {Str(age, "basis")}, {DayText(age, "date")})")
                : null),
            (Tr("Last self-test"), string.Join(", ", new[] { Str(Field(ups, "test"), "result"), UpsDate(Field(ups, "test"), "dateOn", "date"), Str(Field(ups, "test"), "detail") }
                .Where(x => !string.IsNullOrEmpty(x))) is { Length: > 0 } test ? test : null),
            (Tr("Output frequency"), Num(ups, "outputFrequencyHz") is { } hz ? $"{hz.ToString("0.#", Texts.Culture)} Hz" : null),
            (Tr("Site"), Str(snmp["system"], "location")),
            (Tr("Read via"), $"{o.Target} (SNMP{Str(snmp, "version")}; {Join(ups, "sources")})"),
            (Tr("Queried"), DateTimeText(o.CollectedAt)));

        AddIfFilled(s, Tr("Input"), sub => sub.Table(["Phase", Tr("Voltage"), Tr("Frequency")],
            Rows(ups, "input").Select(i => (IReadOnlyList<string>)
            [
                Str(i, "line") ?? "", Num(i, "voltage") is { } v ? $"{v.ToString("0", Texts.Culture)} V" : "",
                Num(i, "frequencyHz") is { } f ? $"{f.ToString("0.#", Texts.Culture)} Hz" : "",
            ])));
        AddIfFilled(s, Tr("Power output"), sub => sub.Table(["Phase", Tr("Voltage"), Tr("Current draw"), Tr("Power"), Tr("Load")],
            Rows(ups, "output").Select(l => (IReadOnlyList<string>)
            [
                Str(l, "line") ?? "", Num(l, "voltage") is { } v ? $"{v.ToString("0", Texts.Culture)} V" : "",
                Num(l, "currentA") is { } a ? $"{a.ToString("0.#", Texts.Culture)} A" : "",
                Num(l, "powerWatts") is { } p ? $"{p.ToString("0", Texts.Culture)} W" : "",
                Num(l, "loadPercent") is { } pl ? $"{pl.ToString("0", Texts.Culture)} %" : "",
            ])));
        AddIfFilled(s, Tr("Alarms"), sub => sub.Table(["Alarm"], Rows(ups, "alarms").Select(a => (IReadOnlyList<string>)[a.ToString()])));

        var messages = o.Errors.Concat(o.Warnings).ToList();
        if (messages.Count > 0) s.Note(Tr($"Notes on the query: {string.Join("; ", messages)}"));
    }
}
