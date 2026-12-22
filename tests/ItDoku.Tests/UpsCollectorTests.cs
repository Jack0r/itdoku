using System.Globalization;
using System.Text.Json.Nodes;
using ItDoku.Collectors.Engine;
using ItDoku.Collectors.Snmp;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Report;
using ItDoku.Tests.Support;
using ItDoku.Transports.Snmp;

namespace ItDoku.Tests;

/// <summary>
/// UPS via SNMP against the <see cref="SnmpTestAgent"/> with invented devices (APC with PowerNet and UPS MIB, Eaton with XUPS
/// MIB, one device with UPS MIB only) and the pure processing (<see cref="UpsReader.Build"/>). The OIDs come from RFC 1628,
/// PowerNet-MIB 4.5.8 and XUPS-MIB (LibreNMS copies); every OID read was checked against the object names of these MIB files
/// (names are in the reader). Not testable locally: real UPS cards (deviations from the MIB, date formats of individual
/// firmwares).
/// </summary>
public sealed class UpsCollectorTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private const string SysObjectId = "1.3.6.1.2.1.1.2.0";
    private const string Rfc = "1.3.6.1.2.1.33.1";
    private const string Apc = "1.3.6.1.4.1.318.1.1.1";
    private const string Eaton = "1.3.6.1.4.1.534.1";
    private const string IfTable = "1.3.6.1.2.1.2.2.1";

    // Decoys in blocked areas: front panel password and trap community of the APC card, Eaton test start.
    private const string DecoyApcPassword = "1.3.6.1.4.1.318.1.1.1.5.2.15.0";
    private const string DecoyApcCommunity = "1.3.6.1.4.1.318.2.1.2.1.3.1";
    private const string DecoyEatonTest = "1.3.6.1.4.1.534.1.8.1.0";
    private const string DecoyText = "zzzqa-geheim-koeder";

    private static string UsDate(DateOnly d, string format = "MM/dd/yyyy") => d.ToString(format, CultureInfo.InvariantCulture);
    private static DateOnly Today => DateOnly.FromDateTime(DateTime.Now);

    private static SnmpTestAgent ApcUps()
    {
        var a = SnmpCollectorTests.MinimalAgent(bridgeMac: false)
            .SetOid(SysObjectId, "1.3.6.1.4.1.318.1.3.27")
            .SetText($"{Apc}.1.1.1.0", "zzzqa Smart-UPS 1500")
            .SetText($"{Apc}.1.2.1.0", "UPS 09.3")
            .SetText($"{Apc}.1.2.2.0", UsDate(Today.AddYears(-6), "MM/dd/yy"))
            .SetText($"{Apc}.1.2.3.0", "ZZZQA-UPS1")
            .SetText($"{Apc}.1.2.9.0", "1500")
            .SetInteger($"{Apc}.2.1.1.0", 2) // batteryNormal
            .SetText($"{Apc}.2.1.3.0", UsDate(Today.AddYears(-5).AddDays(-10), "MM/dd/yy"))
            .SetGauge32($"{Apc}.2.2.1.0", 100)
            .SetGauge32($"{Apc}.2.2.2.0", 27)
            .SetTimeTicks($"{Apc}.2.2.3.0", 8 * 6000 + 2999) // 8 min 29.99 s: whole minutes, truncated
            .SetInteger($"{Apc}.2.2.4.0", 2) // batteryNeedsReplacing
            .SetInteger($"{Apc}.2.2.8.0", 27)
            .SetGauge32($"{Apc}.3.2.1.0", 231)
            .SetGauge32($"{Apc}.3.2.4.0", 50)
            .SetInteger($"{Apc}.4.1.1.0", 2) // onLine
            .SetGauge32($"{Apc}.4.2.1.0", 230)
            .SetGauge32($"{Apc}.4.2.3.0", 85)
            .SetInteger($"{Apc}.7.2.3.0", 1) // ok
            .SetText($"{Apc}.7.2.4.0", "10/01/26")
            // The card also speaks UPS MIB; serial number and battery data are missing there.
            .SetText($"{Rfc}.1.1.0", "APC")
            .SetText($"{Rfc}.1.2.0", "zzzqa SMT1500")
            .SetText($"{Rfc}.1.4.0", "zzzqa NMC 7.0")
            .SetInteger($"{Rfc}.2.3.0", 99) // minutes; vendor value takes precedence
            .SetText(DecoyApcPassword, DecoyText)
            .SetText(DecoyApcCommunity, DecoyText);
        return a;
    }

    private static SnmpTestAgent EatonUps() =>
        SnmpCollectorTests.MinimalAgent(bridgeMac: false)
            .SetOid(SysObjectId, "1.3.6.1.4.1.534.1")
            .SetText($"{Eaton}.1.1.0", "EATON")
            .SetText($"{Eaton}.1.2.0", "zzzqa 9PX 6000")
            .SetText($"{Eaton}.1.3.0", "INV: 1.10")
            .SetText($"{Eaton}.1.6.0", "ZZZQA-EATON1")
            .SetInteger($"{Eaton}.2.1.0", 1260) // seconds
            .SetInteger($"{Eaton}.2.2.0", 216)
            .SetInteger($"{Eaton}.2.4.0", 98)
            .SetInteger($"{Eaton}.2.5.0", 3) // floating
            .SetText($"{Eaton}.2.6.0", "unbekannt") // free text without date
            .SetInteger($"{Eaton}.2.9.0", 1) // batteryAged
            .SetInteger($"{Eaton}.4.1.0", 40)
            .SetInteger($"{Eaton}.4.2.0", 500) // 0.1 Hz
            .SetInteger($"{Eaton}.4.5.0", 3) // normal
            .SetInteger($"{Eaton}.6.1.0", 24)
            .SetInteger($"{Eaton}.7.1.0", 0)
            .SetInteger($"{Eaton}.8.2.0", 2) // passed
            .SetInteger($"{Eaton}.10.3.0", 5400)
            // Three phases: the highest load counts.
            .SetInteger($"{Eaton}.4.4.1.2.1", 230).SetInteger($"{Eaton}.4.4.1.2.2", 231).SetInteger($"{Eaton}.4.4.1.2.3", 229)
            .SetInteger($"{Eaton}.4.4.1.4.1", 1500).SetInteger($"{Eaton}.4.4.1.4.2", 1600).SetInteger($"{Eaton}.4.4.1.4.3", 900)
            .SetInteger($"{Eaton}.4.4.1.8.1", 40).SetInteger($"{Eaton}.4.4.1.8.2", 83).SetInteger($"{Eaton}.4.4.1.8.3", 25)
            .SetInteger($"{Eaton}.4.4.1.3.1", 7).SetInteger($"{Eaton}.4.4.1.3.2", 8).SetInteger($"{Eaton}.4.4.1.3.3", 4)
            .SetInteger($"{Eaton}.3.1.0", 499) // 0.1 Hz
            .SetInteger($"{Eaton}.3.4.1.2.1", 232)
            // Decoys right after the read load column 4.4.1.8 (GETBULK overshoot) and in the test start.
            .SetText($"{Eaton}.5.1.0", DecoyText)
            .SetInteger(DecoyEatonTest, 2);

    /// <summary>UPS MIB only (e.g. Generex or older cards), vendor tree unknown.</summary>
    private static SnmpTestAgent RfcUps() =>
        SnmpCollectorTests.MinimalAgent(bridgeMac: false)
            .SetOid(SysObjectId, "1.3.6.1.4.1.99999.1")
            .SetText($"{Rfc}.1.1.0", "zzzqa Hersteller")
            .SetText($"{Rfc}.1.2.0", "zzzqa USV 3000")
            .SetText($"{Rfc}.1.3.0", "2.1")
            .SetInteger($"{Rfc}.2.1.0", 3) // batteryLow
            .SetInteger($"{Rfc}.2.3.0", 7) // minutes
            .SetInteger($"{Rfc}.2.4.0", 35)
            .SetInteger($"{Rfc}.2.5.0", 545) // 0.1 V
            .SetInteger($"{Rfc}.4.1.0", 5) // battery
            .SetInteger($"{Rfc}.4.2.0", 499)
            .SetGauge32($"{Rfc}.6.1.0", 2)
            .SetInteger($"{Rfc}.7.3.0", 3) // doneError
            .SetText($"{Rfc}.7.4.0", "zzzqa Batterietest fehlgeschlagen")
            .SetInteger($"{Rfc}.9.5.0", 3000)
            .SetInteger($"{Rfc}.9.6.0", 2700)
            .SetInteger($"{Rfc}.3.3.1.2.1", 500).SetInteger($"{Rfc}.3.3.1.3.1", 0)
            .SetInteger($"{Rfc}.4.4.1.2.1", 229).SetInteger($"{Rfc}.4.4.1.3.1", 54).SetInteger($"{Rfc}.4.4.1.4.1", 1100).SetInteger($"{Rfc}.4.4.1.5.1", 41)
            .SetOid($"{Rfc}.6.2.1.2.1", "1.3.6.1.2.1.33.1.6.3.2") // OnBattery
            .SetOid($"{Rfc}.6.2.1.2.2", "1.3.6.1.2.1.33.1.6.3.8") // OutputOverload
            .SetOid($"{Rfc}.6.2.1.2.3", "1.3.6.1.2.1.33.1.6.3.24") // TestInProgress (state only)
            .SetText($"{Rfc}.8.1.0", DecoyText); // upsControl: blocked

    private static async Task<(JsonObject Snmp, CollectorOutput Output)> Read(SnmpTestAgent agent, UpsThresholds? thresholds = null,
        CredentialProfile? credential = null)
    {
        var (ctx, output) = SnmpCollectorTests.Context(credential ?? SnmpCollectorTests.V2());
        ctx = new CollectContext(ctx.Target, ctx.Credential, ctx.Transport, output, _ => { }, Ct) { Ups = thresholds ?? new UpsThresholds() };
        await new SnmpCollector { Port = agent.Port }.CollectAsync(ctx, Ct);
        return ((JsonObject)output.Data["snmp"]!, output);
    }

    private static void AssertNotRequested(SnmpTestAgent agent, params string[] prefixes) =>
        Assert.DoesNotContain(agent.Requests.SelectMany(r => r.Oids), o => prefixes.Any(p => o == p || o.StartsWith(p + ".", StringComparison.Ordinal)));

    [Fact]
    public async Task Apc_ups_is_read_with_vendor_values_first()
    {
        await using var agent = ApcUps();
        var (snmp, output) = await Read(agent);

        Assert.Equal(CollectStatus.Ok, output.Status);
        Assert.Empty(output.Warnings);
        Assert.Equal("ups", (string?)snmp["class"]);
        var ups = snmp["ups"]!;
        Assert.Equal(["PowerNet-MIB", "UPS-MIB"], ups["sources"]!.AsArray().Select(n => (string?)n));
        Assert.Equal(("APC", "zzzqa Smart-UPS 1500", "ZZZQA-UPS1"), ((string?)ups["manufacturer"], (string?)ups["model"], (string?)ups["serial"]));
        Assert.Equal(("UPS 09.3", "zzzqa NMC 7.0"), ((string?)ups["firmware"], (string?)ups["agentFirmware"]));
        Assert.Equal(1500L, (long?)ups["ratedVa"]);
        // TimeTicks → minutes; the UPS MIB value (99) is not used.
        Assert.Equal(8L, (long?)ups["runtimeMinutes"]);
        Assert.Equal((100L, 85L), ((long?)ups["capacityPercent"], (long?)ups["loadPercent"]));
        Assert.Equal("normal (online)", (string?)ups["outputSource"]);
        Assert.True((bool?)ups["replaceBattery"]);
        Assert.Contains("Batterie tauschen", ups["deviceProblems"]!.AsArray().Select(n => (string?)n));
        // Battery age from the replacement date (not from the older manufacture date).
        var age = ups["batteryAge"]!;
        Assert.Equal("Tausch der Batterie", (string?)age["basis"]);
        Assert.Equal(Today.DayNumber - Today.AddYears(-5).AddDays(-10).DayNumber, (int?)age["days"]);
        Assert.Equal(("bestanden", "10/01/26"), ((string?)ups["test"]!["result"], (string?)ups["test"]!["date"]));
        Assert.Equal(231L, (long?)ups["input"]![0]!["voltage"]);

        // UPS: no network tables, nothing from blocked areas.
        // (The bridge MAC 17.1.1 belongs to the system query and goes to every device.)
        AssertNotRequested(agent, IfTable, "1.3.6.1.2.1.17.1.4", "1.3.6.1.2.1.17.4", "1.3.6.1.2.1.17.7", "1.3.6.1.2.1.4", "1.3.6.1.4.1.318.1.1.1.5", "1.3.6.1.4.1.318.2");
        Assert.DoesNotContain(DecoyText, snmp.ToJsonString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Eaton_ups_uses_seconds_and_the_highest_phase_load()
    {
        await using var agent = EatonUps();
        var (snmp, output) = await Read(agent);

        Assert.Equal(CollectStatus.Ok, output.Status);
        var ups = snmp["ups"]!;
        Assert.Equal(["XUPS-MIB"], ups["sources"]!.AsArray().Select(n => (string?)n));
        Assert.Equal(("EATON", "zzzqa 9PX 6000", "ZZZQA-EATON1"), ((string?)ups["manufacturer"], (string?)ups["model"], (string?)ups["serial"]));
        Assert.Equal(21L, (long?)ups["runtimeMinutes"]); // 1260 s
        Assert.Equal(83L, (long?)ups["loadPercent"]); // highest phase, not xupsOutputLoad (40)
        Assert.Equal(3, ups["output"]!.AsArray().Count);
        Assert.Equal(5400L, (long?)ups["ratedWatts"]);
        Assert.Equal(50.0, (double?)ups["outputFrequencyHz"]);
        Assert.Equal(24L, (long?)ups["ambientTemperatureC"]);
        Assert.Equal("Erhaltungsladung", (string?)ups["batteryStatus"]);
        Assert.True((bool?)ups["replaceBattery"]); // xupsBatteryAged
        // Free text without a readable date: raw value stays, no age.
        Assert.Equal("unbekannt", (string?)ups["batteryReplaced"]);
        Assert.Null(ups["batteryAge"]);
        Assert.Equal("bestanden", (string?)ups["test"]!["result"]);
        Assert.Equal([7.0, 8.0, 4.0], ups["output"]!.AsArray().Select(l => (double?)l!["currentA"]));
        Assert.Equal(49.9, (double?)ups["input"]![0]!["frequencyHz"]);
        AssertNotRequested(agent, "1.3.6.1.4.1.534.1.8.1", "1.3.6.1.4.1.534.1.9", IfTable);
        // Positive control: the decoy behind the load column actually went over the wire as GETBULK overshoot …
        Assert.Contains($"{Eaton}.5.1.0", agent.Served);
        // … and was still not taken over anywhere.
        Assert.DoesNotContain(DecoyText, snmp.ToJsonString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Rfc_only_ups_reads_minutes_tenths_alarms_and_test()
    {
        await using var agent = RfcUps();
        var (snmp, output) = await Read(agent);

        var ups = snmp["ups"]!;
        Assert.Equal(["UPS-MIB"], ups["sources"]!.AsArray().Select(n => (string?)n));
        Assert.Equal(7L, (long?)ups["runtimeMinutes"]);
        Assert.Equal(54.5, (double?)ups["batteryVoltage"]);
        Assert.Equal((3000L, 2700L), ((long?)ups["ratedVa"], (long?)ups["ratedWatts"]));
        Assert.Equal("niedrig", (string?)ups["batteryStatus"]);
        Assert.Equal("Batterie", (string?)ups["outputSource"]);
        Assert.Equal(41L, (long?)ups["loadPercent"]);
        Assert.Equal(5.4, (double?)ups["output"]![0]!["currentA"]);
        Assert.Equal(50.0, (double?)ups["input"]![0]!["frequencyHz"]);
        Assert.Equal(["Betrieb auf Batterie", "Überlast", "Test läuft"], ups["alarms"]!.AsArray().Select(n => (string?)n));
        var problems = ups["deviceProblems"]!.AsArray().Select(n => (string?)n).ToList();
        Assert.Contains("Batterie schwach", problems);
        Assert.Contains("läuft auf Batterie", problems);
        Assert.Contains("Alarm „Überlast“", problems);
        // Battery operation already appears as a state: not again as an alarm. "Test running" is only a state.
        Assert.DoesNotContain("Alarm „Betrieb auf Batterie“", problems);
        Assert.DoesNotContain("Alarm „Test läuft“", problems);
        Assert.Contains("letzter Selbsttest fehlgeschlagen", problems);
        Assert.Equal("zzzqa Batterietest fehlgeschlagen", (string?)ups["test"]!["detail"]);
        AssertNotRequested(agent, "1.3.6.1.2.1.33.1.8", "1.3.6.1.2.1.33.1.7.1");
        // The decoy in upsControl (33.1.8) lies right behind the alarm table: it came along as GETBULK overshoot (positive
        // control), but is neither in the raw data nor in the document.
        Assert.Contains($"{Rfc}.8.1.0", agent.Served);
        Assert.DoesNotContain(DecoyText, snmp.ToJsonString(), StringComparison.Ordinal);
        var doc = DocumentBuilder.Build("ZZZ QA Kunde", [output], DateTimeOffset.Now);
        Assert.DoesNotContain(doc.Sections.Select(Text), t => t.Contains(DecoyText, StringComparison.Ordinal));
    }

    [Fact]
    public async Task Project_thresholds_are_stored_with_the_values()
    {
        await using var agent = RfcUps();
        var (snmp, _) = await Read(agent, new UpsThresholds { RuntimeMinutes = 15, LoadPercent = 70, BatteryAgeYears = 3 });

        var t = snmp["ups"]!["thresholds"]!;
        Assert.Equal((15, 70, 3), ((int)t["runtimeMinutes"]!, (int)t["loadPercent"]!, (int)t["batteryAgeYears"]!));
        Assert.Equal(Today.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture), (string?)snmp["ups"]!["collectedOn"]);
    }

    [Fact]
    public async Task Switch_is_not_taken_for_an_ups()
    {
        // Counter-check: without UPS MIB it stays a network device with ports (and only one UPS probe goes out).
        await using var agent = SnmpCollectorTests.MinimalAgent().SetOid(SysObjectId, "1.3.6.1.4.1.9.1.2695");
        var (snmp, _) = await Read(agent);

        Assert.Null(snmp["class"]);
        Assert.Null(snmp["ups"]);
        Assert.NotNull(snmp["ports"]);
        Assert.Contains(agent.Requests.SelectMany(r => r.Oids), o => o.StartsWith(IfTable, StringComparison.Ordinal));
        Assert.Single(agent.Requests.SelectMany(r => r.Oids), o => o.StartsWith("1.3.6.1.2.1.33", StringComparison.Ordinal));
        AssertNotRequested(agent, "1.3.6.1.4.1.318", "1.3.6.1.4.1.534");
    }

    // ---------- Processing without network ----------

    private static SnmpValue V(string oid, object value, string type = "Integer32") =>
        new(oid, Convert.ToString(value, CultureInfo.InvariantCulture)!, type);

    private static JsonObject Build(params SnmpValue[] values) =>
        UpsReader.Build(["PowerNet-MIB"], values.ToDictionary(v => v.Oid), new UpsReader.Tables(), new DateOnly(2026, 11, 29), new UpsThresholds());

    [Fact]
    public void Apc_placeholder_values_are_not_taken_as_measurements()
    {
        var ups = Build(
            V($"{Apc}.2.1.1.0", 2), // normal
            V($"{Apc}.2.2.1.0", 0, "Gauge32"), // 0% with a normal battery = not supported
            V($"{Apc}.2.2.2.0", 255, "Gauge32"), // no temperature sensor
            V($"{Apc}.2.2.3.0", uint.MaxValue, "TimeTicks"), // not present
            V($"{Apc}.2.2.8.0", -1)); // not supported

        Assert.Null(ups["capacityPercent"]);
        Assert.Null(ups["batteryTemperatureC"]);
        Assert.Null(ups["runtimeMinutes"]);
        Assert.Null(ups["batteryVoltage"]);

        // Counter-check: the same fields with real values.
        var real = Build(V($"{Apc}.2.1.1.0", 3), V($"{Apc}.2.2.1.0", 0, "Gauge32"), V($"{Apc}.2.2.2.0", 31, "Gauge32"),
            V($"{Apc}.2.2.3.0", 120_000, "TimeTicks"), V($"{Apc}.2.2.8.0", 26));
        Assert.Equal((0L, 31L, 20L, 26L), ((long?)real["capacityPercent"], (long?)real["batteryTemperatureC"], (long?)real["runtimeMinutes"],
            (long?)real["batteryVoltage"]));
    }

    [Fact]
    public void Battery_age_falls_back_to_the_manufacturing_date_and_says_so()
    {
        var ups = Build(V($"{Apc}.1.2.2.0", "11/29/21", "OctetString"));
        var age = ups["batteryAge"]!;
        Assert.Equal("Herstellung der USV, kein Tauschdatum bekannt", (string?)age["basis"]);
        Assert.Equal(new DateOnly(2026, 11, 29).DayNumber - new DateOnly(2021, 11, 29).DayNumber, (int?)age["days"]);

        // Counter-check: a readable replacement date takes precedence.
        var replaced = Build(V($"{Apc}.1.2.2.0", "11/29/21", "OctetString"), V($"{Apc}.2.1.3.0", "06/01/2025", "OctetString"));
        Assert.Equal("Tausch der Batterie", (string?)replaced["batteryAge"]!["basis"]);
    }

    [Fact]
    public void Battery_date_in_the_future_falls_back_and_is_reported()
    {
        var ups = Build(V($"{Apc}.1.2.2.0", "11/29/21", "OctetString"), V($"{Apc}.2.1.3.0", "01/15/2027", "OctetString"));

        Assert.Equal("Herstellung der USV, kein Tauschdatum bekannt", (string?)ups["batteryAge"]!["basis"]);
        Assert.Contains("Tauschdatum der Batterie liegt in der Zukunft (Uhr der USV prüfen)", ups["deviceProblems"]!.AsArray().Select(n => (string?)n));
        // Counter-check: a replacement date on the reference day itself counts (age 0) and gives no note.
        var today = Build(V($"{Apc}.1.2.2.0", "11/29/21", "OctetString"), V($"{Apc}.2.1.3.0", "11/29/2026", "OctetString"));
        Assert.Equal(("Tausch der Batterie", 0), ((string?)today["batteryAge"]!["basis"], (int?)today["batteryAge"]!["days"]));
        Assert.Empty(today["deviceProblems"]!.AsArray());
    }

    [Theory]
    [InlineData(2, null)] // onLine
    [InlineData(3, "läuft auf Batterie")]
    [InlineData(5, "Ausgang aus")] // timedSleeping
    [InlineData(7, "Ausgang aus")]
    [InlineData(11, "Ausgang aus")] // sleepingUntilPowerReturn
    [InlineData(9, "Bypass aktiv (Last ungeschützt)")]
    [InlineData(16, "Bypass aktiv (Last ungeschützt)")]
    public void Apc_output_status_gives_the_matching_hint(int status, string? hint)
    {
        var problems = Build(V($"{Apc}.4.1.1.0", status))["deviceProblems"]!.AsArray().Select(n => (string?)n).ToList();
        if (hint is null) Assert.Empty(problems);
        else Assert.Equal([hint], problems);
    }

    [Fact]
    public void Load_above_the_mib_range_is_discarded()
    {
        Assert.Null(Build(V($"{Apc}.4.2.3.0", 1500, "Gauge32"))["loadPercent"]);
        // Counter-check: overload up to 200% is possible per the MIB and stays.
        Assert.Equal(150L, (long?)Build(V($"{Apc}.4.2.3.0", 150, "Gauge32"))["loadPercent"]);
    }

    private static JsonObject BuildWithAlarms(params SnmpValue[] alarms)
    {
        var tables = new UpsReader.Tables();
        tables.Columns[$"{Rfc}.6.2.1.2"] = alarms.Select((a, i) => (Index: (i + 1).ToString(CultureInfo.InvariantCulture), a))
            .ToDictionary(x => x.Index, x => x.a);
        return UpsReader.Build(["UPS-MIB"], new Dictionary<string, SnmpValue>(), tables, new DateOnly(2026, 11, 29), new UpsThresholds());
    }

    [Fact]
    public void Alarm_type_must_be_an_oid()
    {
        // Free text instead of OID: no device text as an assessment in the document.
        var text = BuildWithAlarms(V($"{Rfc}.6.2.1.2.1", DecoyText, "OctetString"));
        Assert.Equal(["unbekannter Alarm"], text["alarms"]!.AsArray().Select(n => (string?)n));
        Assert.DoesNotContain(DecoyText, text.ToJsonString(), StringComparison.Ordinal);

        // Counter-check: the same place as an OID is evaluated (known or vendor-specific).
        var oids = BuildWithAlarms(V($"{Rfc}.6.2.1.2.1", "1.3.6.1.2.1.33.1.6.3.8", "ObjectIdentifier"),
            V($"{Rfc}.6.2.1.2.2", "1.3.6.1.4.1.99999.7.1", "ObjectIdentifier"));
        Assert.Equal(["Überlast", "herstellereigener Alarm (1.3.6.1.4.1.99999.7.1)"], oids["alarms"]!.AsArray().Select(n => (string?)n));
    }

    [Fact]
    public void Alarm_count_without_table_gives_a_hint()
    {
        var ups = UpsReader.Build(["UPS-MIB"], new[] { V($"{Rfc}.6.1.0", 2, "Gauge32") }.ToDictionary(v => v.Oid), new UpsReader.Tables(),
            new DateOnly(2026, 11, 29), new UpsThresholds());
        Assert.Contains("2 Alarm(e) aktiv (Einzelheiten in der Oberfläche der USV)", ups["deviceProblems"]!.AsArray().Select(n => (string?)n));
        // Counter-check: 0 alarms give no note.
        var none = UpsReader.Build(["UPS-MIB"], new[] { V($"{Rfc}.6.1.0", 0, "Gauge32") }.ToDictionary(v => v.Oid), new UpsReader.Tables(),
            new DateOnly(2026, 11, 29), new UpsThresholds());
        Assert.Empty(none["deviceProblems"]!.AsArray());
    }

    [Fact]
    public void Rfc_test_warning_is_its_own_hint()
    {
        Assert.Equal(["letzter Selbsttest mit Warnung"],
            Build(V($"{Rfc}.7.3.0", 2))["deviceProblems"]!.AsArray().Select(n => (string?)n));
        Assert.Equal(["letzter Selbsttest fehlgeschlagen"],
            Build(V($"{Rfc}.7.3.0", 3))["deviceProblems"]!.AsArray().Select(n => (string?)n));
        Assert.Empty(Build(V($"{Rfc}.7.3.0", 1))["deviceProblems"]!.AsArray());
    }

    // ---------- Detection with difficult agents ----------

    [Fact]
    public async Task Silent_ups_probe_leaves_a_switch_untouched()
    {
        // The agent is silent on UPS MIB: that means "no UPS", without warning and without partial result.
        await using var agent = SnmpCollectorTests.MinimalAgent().SetOid(SysObjectId, "1.3.6.1.4.1.9.1.2695");
        agent.DropOids.Add($"{Rfc}.1.2.0");
        var (snmp, output) = await Read(agent);

        Assert.Equal(CollectStatus.Ok, output.Status);
        Assert.Empty(output.Warnings);
        Assert.Null(snmp["class"]);
        Assert.NotNull(snmp["ports"]);
        // Counter-check: the probe really went out and got no answer.
        Assert.Contains(agent.Requests, r => r.Oids.Contains($"{Rfc}.1.2.0") && !r.Answered);
    }

    [Fact]
    public async Task Silent_vendor_probe_still_finds_the_ups_mib()
    {
        await using var agent = ApcUps();
        agent.DropOids.Add($"{Apc}.1.1.1.0");
        var (snmp, _) = await Read(agent);

        Assert.Equal("ups", (string?)snmp["class"]);
        Assert.Equal(["UPS-MIB"], snmp["ups"]!["sources"]!.AsArray().Select(n => (string?)n));
        Assert.Null(snmp["ports"]);
    }

    [Fact]
    public async Task Ups_with_an_empty_model_text_is_still_an_ups()
    {
        await using var agent = RfcUps().SetText($"{Rfc}.1.2.0", "");
        var (snmp, _) = await Read(agent);
        Assert.Equal("ups", (string?)snmp["class"]);
        Assert.Equal(7L, (long?)snmp["ups"]!["runtimeMinutes"]);
    }

    [Fact]
    public async Task Unknown_object_in_a_combined_get_does_not_cost_the_other_values()
    {
        // Old agent: genErr for the whole GET as soon as one object is unknown.
        await using var agent = RfcUps();
        agent.ErrorOids.Add($"{Rfc}.2.7.0"); // upsBatteryTemperature
        var (snmp, output) = await Read(agent);

        var ups = snmp["ups"]!;
        Assert.Null(ups["batteryTemperatureC"]);
        Assert.Equal((7L, 3000L), ((long?)ups["runtimeMinutes"], (long?)ups["ratedVa"]));
        Assert.Equal(CollectStatus.Ok, output.Status);
        // Counter-check: the combined GET really failed, then it was halved down to the unknown object alone.
        var failed = agent.Requests.Where(r => r.Oids.Contains($"{Rfc}.2.7.0")).ToList();
        var first = failed.MaxBy(r => r.Oids.Count)!;
        Assert.True(first.Oids.Count > 4, $"{first.Oids.Count}");
        Assert.Equal(1, failed.Min(r => r.Oids.Count));
        // Budget: halving instead of each object individually (that would be as many requests as objects in the first GET).
        var after = agent.Requests.Count(r => r.Sequence > first.Sequence && r.Oids.All(first.Oids.Contains));
        Assert.True(after <= 2 * (int)Math.Ceiling(Math.Log2(first.Oids.Count)), $"{after} Anfragen für {first.Oids.Count} Objekte");
    }

    [Fact]
    public void Every_oid_the_reader_asks_for_is_allowed()
    {
        var oids = UpsReader.RequestedOids().ToList();
        Assert.True(oids.Count > 50);
        Assert.All(oids, o => Assert.True(SafeSnmp.IsAllowed(o), o));
        // Counter-check: the same check fires for an OID outside.
        Assert.False(SafeSnmp.IsAllowed($"{Eaton}.6.2.0"));
    }

    // ---------- Document ----------

    private static string Text(Section s) =>
        string.Join(Environment.NewLine, s.Blocks.Select(b => b switch
        {
            ParagraphBlock p => p.Text,
            TableBlock t => string.Join(Environment.NewLine, (t.Header ?? []).Concat(t.Rows.SelectMany(r => r))),
            _ => "",
        }).Concat(s.Subsections.Select(Text)));

    private static JsonObject HintInput(long runtime, long load, int ageDays, JsonObject? thresholds = null) => new()
    {
        ["runtimeMinutes"] = runtime,
        ["loadPercent"] = load,
        ["batteryAge"] = new JsonObject { ["basis"] = "Tausch der Batterie", ["date"] = "2021-01-01", ["days"] = ageDays },
        ["deviceProblems"] = new JsonArray(),
        ["thresholds"] = thresholds,
    };

    [Fact]
    public void Hints_follow_the_project_thresholds()
    {
        // Default (10 min, 80%, 4 years): just below or above the limits.
        var hints = DocumentBuilder.UpsHints(HintInput(9, 80, 1462));
        Assert.Equal(3, hints.Count);
        Assert.Contains(hints, h => h.StartsWith("Restlaufzeit 9 Minuten", StringComparison.Ordinal) && h.Contains("unter 10 Minuten", StringComparison.Ordinal));
        Assert.Contains(hints, h => h.StartsWith("Last 80 %", StringComparison.Ordinal) && h.Contains("ab 80 %", StringComparison.Ordinal));
        Assert.Contains(hints, h => h.StartsWith("Batterie etwa 4,0 Jahre", StringComparison.Ordinal) && h.Contains("Tausch der Batterie", StringComparison.Ordinal));

        // Counter-check: exactly on the other side of the limit no note.
        Assert.Empty(DocumentBuilder.UpsHints(HintInput(10, 79, 1460)));

        // Other project thresholds toggle the same values.
        var strict = new JsonObject { ["runtimeMinutes"] = 15, ["loadPercent"] = 70, ["batteryAgeYears"] = 3 };
        Assert.Equal(3, DocumentBuilder.UpsHints(HintInput(10, 79, 1100, strict)).Count);
        var lax = new JsonObject { ["runtimeMinutes"] = 5, ["loadPercent"] = 90, ["batteryAgeYears"] = 5 };
        Assert.Empty(DocumentBuilder.UpsHints(HintInput(9, 80, 1462, lax)));
    }

    [Fact]
    public async Task Ups_gets_its_own_chapter_with_device_hints()
    {
        await using var agent = RfcUps();
        var (_, output) = await Read(agent);

        var doc = DocumentBuilder.Build("ZZZ QA Kunde", [output], DateTimeOffset.Now);

        Assert.DoesNotContain(doc.Sections, s => s.Title == "Netzwerkgeräte (SNMP)");
        var text = Text(doc.Sections.Single(s => s.Title == "USV"));
        Assert.Contains("zzzqa USV 3000", text, StringComparison.Ordinal);
        Assert.Contains("Gerät meldet: Batterie schwach", text, StringComparison.Ordinal);
        Assert.Contains("Restlaufzeit 7 Minuten", text, StringComparison.Ordinal);
        Assert.Contains("3000 VA / 2700 W", text, StringComparison.Ordinal);
        Assert.Contains("54,5 V", text, StringComparison.Ordinal);

        // UPS cards often run with v2c: the security note belongs in the UPS chapter too.
        Assert.Contains("Über SNMPv2c gelesen", text, StringComparison.Ordinal);

        // Counter-check: a switch stays in the network devices chapter, without a UPS chapter.
        await using var sw = SnmpCollectorTests.MinimalAgent();
        var (_, swOutput) = await Read(sw);
        var swDoc = DocumentBuilder.Build("ZZZ QA Kunde", [swOutput], DateTimeOffset.Now);
        Assert.Contains(swDoc.Sections, s => s.Title == "Netzwerkgeräte (SNMP)");
        Assert.DoesNotContain(swDoc.Sections, s => s.Title == "USV");
    }

    [Fact]
    public async Task Ups_read_with_v3_gets_no_v2c_note()
    {
        await using var agent = RfcUps();
        var (_, output) = await Read(agent, credential: SnmpCollectorTests.V3());
        Assert.Equal("v3", (string?)output.Data["snmp"]!["version"]);

        var text = Text(DocumentBuilder.Build("ZZZ QA Kunde", [output], DateTimeOffset.Now).Sections.Single(s => s.Title == "USV"));
        Assert.DoesNotContain("SNMPv2c", text, StringComparison.Ordinal);
        Assert.Contains("zzzqa USV 3000", text, StringComparison.Ordinal);
    }

    [Fact]
    public void Ups_dates_appear_in_german_format()
    {
        var output = new CollectorOutput { Collector = "snmp", Target = "192.0.2.10" };
        output.Data["snmp"] = new JsonObject
        {
            ["class"] = "ups",
            ["system"] = new JsonObject { ["name"] = "zzzqa-usv1" },
            ["ups"] = Build(V($"{Apc}.2.1.3.0", "06/01/2025", "OctetString"), V($"{Apc}.1.2.2.0", "garbage", "OctetString")),
        };
        var text = Text(DocumentBuilder.Build("ZZZ QA Kunde", [output], DateTimeOffset.Now).Sections.Single(s => s.Title == "USV"));

        Assert.Contains("01.06.2025", text, StringComparison.Ordinal);
        Assert.DoesNotContain("06/01/2025", text, StringComparison.Ordinal);
        // Counter-check: an unreadable date remains as text.
        Assert.Contains("garbage", text, StringComparison.Ordinal);
    }

    [Fact]
    public void Ups_marker_without_ups_data_does_not_break_the_document()
    {
        // Canceled run: class set, values missing.
        var output = new CollectorOutput { Collector = "snmp", Target = "192.0.2.11" };
        output.Data["snmp"] = new JsonObject { ["class"] = "ups", ["system"] = new JsonObject { ["name"] = "zzzqa-usv2" } };
        var doc = DocumentBuilder.Build("ZZZ QA Kunde", [output], DateTimeOffset.Now);

        Assert.Contains(doc.Sections.Single(s => s.Title == "USV").Subsections, s => s.Title == "zzzqa-usv2");
        Assert.DoesNotContain(doc.Sections, s => s.Title == "Netzwerkgeräte (SNMP)");
    }
}
