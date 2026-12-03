using System.Globalization;
using System.Text.Json.Nodes;
using ItDoku.Core.Model;
using static ItDoku.Report.Fmt;

namespace ItDoku.Report;

/// <summary>Kapitel USV: je Gerät Kennwerte, Batterie, Ein- und Ausgang, dazu Hinweise nach den Schwellen des Projekts.</summary>
public static partial class DocumentBuilder
{
    private const decimal DaysPerYear = 365.25m;

    private static bool IsUps(CollectorOutput o) => o.Collector == "snmp" && Str(o.Data["snmp"], "class") == "ups";

    private static Section? UpsSection(IReadOnlyList<CollectorOutput> outputs)
    {
        var read = outputs.Where(IsUps).OrderBy(SnmpTitle, StringComparer.OrdinalIgnoreCase).ToList();
        if (read.Count == 0) return null;
        var section = new Section("USV");
        section.Paragraph(read.Count == 1 ? "1 USV über SNMP gelesen." : $"{read.Count} USVs über SNMP gelesen.");
        AddV2cNote(section, read);
        var thresholds = read.Select(o => Field(Field(o.Data["snmp"], "ups"), "thresholds")).FirstOrDefault(t => t is not null);
        section.Note($"Hinweise nach den Schwellen des Projekts: Restlaufzeit unter {Threshold(thresholds, "runtimeMinutes", UpsThresholds.DefaultRuntimeMinutes)} Minuten, "
                     + $"Last ab {Threshold(thresholds, "loadPercent", UpsThresholds.DefaultLoadPercent)} %, Batteriealter ab "
                     + $"{Threshold(thresholds, "batteryAgeYears", UpsThresholds.DefaultBatteryAgeYears)} Jahren; dazu, was die USV selbst meldet.");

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

    /// <summary>Datum deutsch, wenn der Reader es lesen konnte; sonst der Text, wie ihn das Gerät liefert.</summary>
    private static string? UpsDate(JsonNode? node, string isoKey, string rawKey) => DayText(node, isoKey) ?? Str(node, rawKey);

    /// <summary>Kalendertag (yyyy-MM-dd, ohne Uhrzeit) deutsch; als Datum ohne Zeitzone, damit kein Tag verrutscht.</summary>
    private static string? DayText(JsonNode? node, string key) =>
        DateOnly.TryParseExact(Str(node, key), "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var d)
            ? d.ToString("dd.MM.yyyy", CultureInfo.InvariantCulture) : null;

    private static int Threshold(JsonNode? thresholds, string key, int fallback) => Int(thresholds, key) is { } n and >= 0 ? n : fallback;

    /// <summary>
    /// Hinweise zu einer USV: zuerst, was das Gerät selbst meldet, dann die Schwellen. Die Schwellen stehen in den
    /// Rohdaten (vom Lauf), damit ein später neu erzeugtes Dokument dieselben Werte nennt; ältere Rohdaten ohne
    /// Schwellen nehmen die Standardwerte.
    /// </summary>
    internal static IReadOnlyList<string> UpsHints(JsonNode? ups)
    {
        var hints = Rows(ups, "deviceProblems").Select(p => $"Gerät meldet: {p}").ToList();
        var t = Field(ups, "thresholds");
        var runtimeLimit = Threshold(t, "runtimeMinutes", UpsThresholds.DefaultRuntimeMinutes);
        var loadLimit = Threshold(t, "loadPercent", UpsThresholds.DefaultLoadPercent);
        var ageLimit = Threshold(t, "batteryAgeYears", UpsThresholds.DefaultBatteryAgeYears);

        if (Num(ups, "runtimeMinutes") is { } runtime && runtime < runtimeLimit)
            hints.Add($"Restlaufzeit {runtime.ToString("0", De)} Minuten bei aktueller Last (Hinweis unter {runtimeLimit} Minuten): "
                      + "reicht womöglich nicht für ein geordnetes Herunterfahren.");
        if (Num(ups, "loadPercent") is { } load && load >= loadLimit)
            hints.Add($"Last {load.ToString("0", De)} % (Hinweis ab {loadLimit} %): wenig Reserve und kürzere Laufzeit.");
        if (Field(ups, "batteryAge") is { } age && Num(age, "days") is { } days && days / DaysPerYear >= ageLimit)
            hints.Add($"Batterie etwa {(days / DaysPerYear).ToString("0.0", De)} Jahre alt (Hinweis ab {ageLimit} Jahren; gerechnet ab {Str(age, "basis")}): "
                      + "Tausch prüfen.");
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
            ("Hersteller", Str(ups, "manufacturer") ?? Str(snmp["system"], "vendor")),
            ("Modell", Str(ups, "model")),
            ("Seriennummer", Str(ups, "serial")),
            ("Firmware", Str(ups, "firmware")),
            ("Netzwerkkarte", Str(ups, "agentFirmware")),
            ("Nennleistung", string.Join(" / ", new[]
            {
                Num(ups, "ratedVa") is { } va ? $"{va.ToString("0", De)} VA" : null,
                Num(ups, "ratedWatts") is { } w ? $"{w.ToString("0", De)} W" : null,
            }.Where(x => x is not null)) is { Length: > 0 } rated ? rated : null),
            ("Betriebsart", Str(ups, "outputSource")),
            ("Ausgangsspannung", Num(ups, "outputVoltage") is { } ov ? $"{ov.ToString("0", De)} V" : null),
            ("Last", Num(ups, "loadPercent") is { } load ? $"{load.ToString("0", De)} %" : null),
            ("Ausgangsleistung", Num(ups, "outputPowerWatts") is { } pw ? $"{pw.ToString("0", De)} W" : null),
            ("Restlaufzeit", Num(ups, "runtimeMinutes") is { } rt ? $"{rt.ToString("0", De)} Minuten" : null),
            ("Batterieladung", Num(ups, "capacityPercent") is { } cap ? $"{cap.ToString("0", De)} %" : null),
            ("Batteriestatus", Str(ups, "batteryStatus")),
            ("Batterie tauschen", YesNo(Bool(ups, "replaceBattery")) is { Length: > 0 } yn ? yn : null),
            // APC zählt nur externe Pakete; die eingebaute Batterie zählt nicht mit.
            ("Externe Batteriepakete", Num(ups, "batteryPacks") is { } packs
                ? $"{packs.ToString("0", De)}" + (Num(ups, "badBatteryPacks") is { } bad && bad > 0 ? $", davon {bad.ToString("0", De)} defekt" : "")
                : null),
            ("Batteriespannung", Num(ups, "batteryVoltage") is { } bv ? $"{bv.ToString("0.#", De)} V" : null),
            ("Batterietemperatur", Num(ups, "batteryTemperatureC") is { } bt ? $"{bt.ToString("0", De)} °C" : null),
            ("Umgebungstemperatur", Num(ups, "ambientTemperatureC") is { } amb ? $"{amb.ToString("0", De)} °C" : null),
            ("Batterie getauscht", UpsDate(ups, "batteryReplacedOn", "batteryReplaced")),
            ("Hergestellt", UpsDate(ups, "manufacturedOn", "manufactured")),
            ("Batteriealter", age is not null && Num(age, "days") is { } d
                ? $"{(d / DaysPerYear).ToString("0.0", De)} Jahre (ab {Str(age, "basis")}, {DayText(age, "date")})"
                : null),
            ("Letzter Selbsttest", string.Join(", ", new[] { Str(Field(ups, "test"), "result"), UpsDate(Field(ups, "test"), "dateOn", "date"), Str(Field(ups, "test"), "detail") }
                .Where(x => !string.IsNullOrEmpty(x))) is { Length: > 0 } test ? test : null),
            ("Ausgangsfrequenz", Num(ups, "outputFrequencyHz") is { } hz ? $"{hz.ToString("0.#", De)} Hz" : null),
            ("Standort", Str(snmp["system"], "location")),
            ("Gelesen über", $"{o.Target} (SNMP{Str(snmp, "version")}; {Join(ups, "sources")})"),
            ("Abgefragt", DateTimeText(o.CollectedAt)));

        AddIfFilled(s, "Eingang", sub => sub.Table(["Phase", "Spannung", "Frequenz"],
            Rows(ups, "input").Select(i => (IReadOnlyList<string>)
            [
                Str(i, "line") ?? "", Num(i, "voltage") is { } v ? $"{v.ToString("0", De)} V" : "",
                Num(i, "frequencyHz") is { } f ? $"{f.ToString("0.#", De)} Hz" : "",
            ])));
        AddIfFilled(s, "Ausgang", sub => sub.Table(["Phase", "Spannung", "Strom", "Leistung", "Last"],
            Rows(ups, "output").Select(l => (IReadOnlyList<string>)
            [
                Str(l, "line") ?? "", Num(l, "voltage") is { } v ? $"{v.ToString("0", De)} V" : "",
                Num(l, "currentA") is { } a ? $"{a.ToString("0.#", De)} A" : "",
                Num(l, "powerWatts") is { } p ? $"{p.ToString("0", De)} W" : "",
                Num(l, "loadPercent") is { } pl ? $"{pl.ToString("0", De)} %" : "",
            ])));
        AddIfFilled(s, "Alarme", sub => sub.Table(["Alarm"], Rows(ups, "alarms").Select(a => (IReadOnlyList<string>)[a.ToString()])));

        var messages = o.Errors.Concat(o.Warnings).ToList();
        if (messages.Count > 0) s.Note("Hinweise zur Abfrage: " + string.Join("; ", messages));
    }
}
