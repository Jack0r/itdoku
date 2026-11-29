using System.Text.Json.Nodes;
using ItDoku.Collectors.Snmp;
using ItDoku.Core.Model;
using ItDoku.Report;
using ItDoku.Tests.Support;
using ItDoku.Transports.Snmp;

namespace ItDoku.Tests;

/// <summary>
/// SNMP-Geräteprofile: Format, Abgleich mit der Freigabe- und Sperrliste der Transport-Schicht, Lesemodi gegen den
/// <see cref="SnmpTestAgent"/>. Die Objekte der Profile sind gegen MIB-Dateien (LibreNMS-Kopien) geprüft, nicht gegen
/// echte Geräte; die Werte im Test-Agenten sind erfunden.
/// </summary>
public sealed class DeviceProfileTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private const string SysObjectId = "1.3.6.1.2.1.1.2.0";
    private const string DecoyText = "zzzqa-geheim-koeder";

    // Wörter, die in keinem gelesenen Objektnamen vorkommen dürfen (Kennwörter, Schlüssel, Communities, Skripte).
    private static readonly string[] ForbiddenWords =
        ["passw", "secret", "communit", "appkey", "licensekey", "privkey", "authkey", "script", "username", "ftpuser"];

    private static IEnumerable<string> ObjectNames(DeviceProfile p) =>
        p.Values.Select(v => v.Object).Concat(p.Tables.Select(t => t.Object)).Concat(p.Tables.SelectMany(t => t.Columns.Select(c => c.Object)));

    // „Description“ enthält „script“, ist aber harmlos.
    private static string? ForbiddenWord(string name) =>
        ForbiddenWords.FirstOrDefault(w => name.Replace("description", "", StringComparison.OrdinalIgnoreCase).Contains(w, StringComparison.OrdinalIgnoreCase));

    /// <summary>OIDs numerisch vergleichen (1.10 nach 1.9).</summary>
    private static int CompareOid(string a, string b)
    {
        var x = a.Split('.').Select(uint.Parse).ToArray();
        var y = b.Split('.').Select(uint.Parse).ToArray();
        for (var i = 0; i < Math.Min(x.Length, y.Length); i++)
            if (x[i] != y[i]) return x[i].CompareTo(y[i]);
        return x.Length.CompareTo(y.Length);
    }

    // ---------- Format ----------

    [Fact]
    public void All_embedded_profiles_load()
    {
        var all = DeviceProfiles.All;
        Assert.True(all.Count >= 15, $"nur {all.Count} Profile eingebettet");
        Assert.Equal(all.Count, all.Select(p => p.Name).Distinct(StringComparer.OrdinalIgnoreCase).Count());
        Assert.All(all, p =>
        {
            Assert.Contains(p.Class, (string[])["network", "storage"]);
            Assert.StartsWith("https://", p.Source, StringComparison.Ordinal);
            Assert.All(p.Values, v => Assert.EndsWith(".0", v.Oid, StringComparison.Ordinal));
            Assert.All(p.Values.Where(v => v.Key is not null), v => Assert.Contains(v.Key, (string[])["model", "serial", "firmware"]));
            Assert.NotEmpty(p.Match.ObjectIds.Concat(p.Match.ProbeGeneric ? ["generic"] : []));
            // Allgemeine Kennungen (Net-SNMP) nur über probeGeneric: Als Präfix würden sie ohne Probe jedes Linux-Gerät treffen.
            Assert.DoesNotContain(p.Match.ObjectIds, o => DeviceProfiles.IsGeneric(o) || o.StartsWith("1.3.6.1.4.1.8072", StringComparison.Ordinal));
        });
    }

    [Fact]
    public void Profile_format_is_strict()
    {
        const string valid = """
            { "vendor": "zzzqa", "mib": "X", "source": "https://example.test", "class": "network",
              "match": { "objectIds": ["1.3.6.1.4.1.99999"] },
              "tables": [ { "title": "T", "entry": "1.3.6.1.4.1.99999.1.1", "object": "e", "read": "sequence",
                            "columns": [ { "column": 2, "label": "L", "object": "c" } ] } ] }
            """;
        Assert.Equal("zzzqa", DeviceProfiles.Parse(valid, "gültig").Vendor);

        // Gegenproben: Tippfehler im Feldnamen, fehlender Lesemodus, unbekannter Modus, walk ohne Anker.
        Assert.Throws<InvalidOperationException>(() => DeviceProfiles.Parse(valid.Replace("\"title\"", "\"titel\""), "tippfehler"));
        Assert.Throws<InvalidOperationException>(() => DeviceProfiles.Parse(valid.Replace("\"read\": \"sequence\",", ""), "ohne-modus"));
        Assert.Throws<InvalidOperationException>(() => DeviceProfiles.Parse(valid.Replace("sequence", "bulk"), "modus"));
        Assert.Throws<InvalidOperationException>(() => DeviceProfiles.Parse(valid.Replace("sequence", "walk"), "ohne-anker"));
    }

    [Fact]
    public void Object_names_avoid_secrets_and_scripts()
    {
        Assert.All(DeviceProfiles.All.SelectMany(p => ObjectNames(p).Select(n => (p.Name, n))),
            x => Assert.True(ForbiddenWord(x.n) is null, $"{x.Name}: {x.n}"));
        // Gegenprobe: die Prüfung erkennt die bekannten Fälle.
        Assert.NotNull(ForbiddenWord("sfosDeviceAppKey"));
        Assert.NotNull(ForbiddenWord("mtxrScriptRunOutput"));
        Assert.Null(ForbiddenWord("mtxrGaugeValue"));
        Assert.Null(ForbiddenWord("lcsDescription"));
        Assert.NotNull(ForbiddenWord("agentScriptDescription"));
    }

    [Fact]
    public void Shared_object_id_prefixes_are_separated_by_probes()
    {
        // Zwei Profile mit demselben Präfix: höchstens eines darf ohne Probe sein (das ist dann der Rückfall).
        var groups = DeviceProfiles.All.SelectMany(p => p.Match.ObjectIds.Select(o => (Oid: o, Profile: p))).GroupBy(x => x.Oid);
        Assert.All(groups, g => Assert.True(g.Count(x => x.Profile.Match.Probe is null) <= 1, $"{g.Key}: mehrere Profile ohne Probe"));
    }

    // ---------- Freigabe und Sperre ----------

    [Fact]
    public void Allowlist_and_profiles_match_in_both_directions()
    {
        var used = DeviceProfiles.All.SelectMany(DeviceProfiles.Oids).ToHashSet(StringComparer.Ordinal);
        var allowed = SafeSnmp.ProfileRoots.ToHashSet(StringComparer.Ordinal);

        Assert.Empty(used.Except(allowed).Where(o => !SafeSnmp.IsAllowed(o)).Order());
        // Jede Profilfreigabe wird von einem Profil gebraucht (sonst wäre sie eine stille Öffnung).
        Assert.Empty(allowed.Except(used).Order());
        Assert.Equal(allowed.Count, SafeSnmp.ProfileRoots.Count);
        // Gegenprobe: eine nicht freigegebene Herstellerspalte fällt auf.
        Assert.False(SafeSnmp.IsAllowed("1.3.6.1.4.1.14988.1.1.18.1.1.2"));
    }

    [Fact]
    public void Profile_denials_are_in_the_transport_and_win()
    {
        var all = DeviceProfiles.All;
        Assert.Contains(all, p => p.Denied.Count > 0);
        Assert.All(all.SelectMany(p => p.Denied.Select(d => (p.Name, d.Oid))),
            x => Assert.True(SafeSnmp.DeniedRoots.Any(r => SafeSnmp.IsUnder(x.Oid, r)), $"{x.Name}: Sperre {x.Oid} fehlt in SafeSnmp"));
        // Kein Profil liest etwas aus einem gesperrten Baum.
        Assert.All(all.SelectMany(DeviceProfiles.Oids), o => Assert.DoesNotContain(SafeSnmp.DeniedRoots, r => SafeSnmp.IsUnder(o, r)));

        // Regel: Sperre geht vor Freigabe; Positivkontrolle derselben OID ohne Sperre.
        Assert.False(SafeSnmp.IsAllowed("1.3.6.1.4.1.8072.1.3.2.3.1.2.1", ["1.3.6.1.4.1.8072"], ["1.3.6.1.4.1.8072.1.3"]));
        Assert.True(SafeSnmp.IsAllowed("1.3.6.1.4.1.8072.1.3.2.3.1.2.1", ["1.3.6.1.4.1.8072"], []));
        Assert.False(SafeSnmp.IsAllowed("1.3.6.1.4.1.8072.1.3.2.3.1.2.1"));
    }

    /// <summary>Ein Walk-Tabelle ist nur zulässig, wenn ihr Anker dahinter liegt und dazwischen kein gesperrter Baum.</summary>
    private static IEnumerable<string> AnchorProblems(DeviceProfile p, IEnumerable<string> denied)
    {
        foreach (var t in p.Tables.Where(t => t.Read == "walk"))
        {
            if (t.Anchor is not { } anchor || p.Values.All(v => v.Oid != anchor)) { yield return $"{t.Object}: Anker fehlt in den Werten"; continue; }
            foreach (var c in t.Columns.Select(c => c.Oid(t)))
            {
                if (CompareOid(anchor, c) <= 0) yield return $"{t.Object}: Anker {anchor} liegt nicht hinter {c}";
                foreach (var d in denied.Where(d => CompareOid(d, c) > 0 && CompareOid(d, anchor) <= 0))
                    yield return $"{t.Object}: gesperrter Baum {d} zwischen {c} und Anker";
            }
        }
    }

    [Fact]
    public void Walk_tables_have_a_safe_anchor()
    {
        Assert.All(DeviceProfiles.All, p => Assert.Empty(AnchorProblems(p, SafeSnmp.DeniedRoots)));
        // Gegenprobe: dasselbe MikroTik-Profil mit einem Anker hinter der Skript-Sperre wird abgelehnt.
        var mikrotik = DeviceProfiles.All.Single(p => p.Vendor == "MikroTik");
        var walk = mikrotik.Tables.Single(t => t.Read == "walk");
        var far = "1.3.6.1.4.1.14988.1.1.19.0";
        var bad = mikrotik with
        {
            Values = [.. mikrotik.Values, new ProfileValue { Label = "x", Oid = far, Object = "x" }],
            Tables = [walk with { Anchor = far }],
        };
        Assert.Contains(AnchorProblems(bad, SafeSnmp.DeniedRoots), m => m.Contains("1.3.6.1.4.1.14988.1.1.18", StringComparison.Ordinal));
    }

    // ---------- Lesen gegen den Test-Agenten ----------

    private const string Mt = "1.3.6.1.4.1.14988.1.1";
    private const string MtScriptRun = "1.3.6.1.4.1.14988.1.1.18.1.1.2.1";

    private static SnmpTestAgent MikroTik(bool anchor)
    {
        var a = SnmpCollectorTests.MinimalAgent()
            .SetOid(SysObjectId, "1.3.6.1.4.1.14988.1")
            .SetText($"{Mt}.7.9.0", "zzzqa RB5009")
            .SetText($"{Mt}.7.3.0", "ZZZQA-MT1")
            .SetText($"{Mt}.7.4.0", "7.15")
            // Sensoren mit Lücke im Index (dünn besetzt: deshalb walk)
            .SetText($"{Mt}.3.100.1.2.1", "zzzqa-temperature").SetInteger($"{Mt}.3.100.1.3.1", 41).SetInteger($"{Mt}.3.100.1.4.1", 1)
            .SetText($"{Mt}.3.100.1.2.17", "zzzqa-fan1").SetInteger($"{Mt}.3.100.1.3.17", 5200).SetInteger($"{Mt}.3.100.1.4.17", 2)
            // Köder: Lesen dieses Objekts führt auf echten Geräten ein Skript aus.
            .SetText(MtScriptRun, DecoyText);
        if (anchor) a.SetText($"{Mt}.4.4.0", "7.15.2");
        return a;
    }

    private static async Task<(JsonObject Snmp, CollectorOutput Output)> Read(SnmpTestAgent agent)
    {
        var (ctx, output) = SnmpCollectorTests.Context(SnmpCollectorTests.V2());
        await new SnmpCollector { Port = agent.Port }.CollectAsync(ctx, Ct);
        return ((JsonObject)output.Data["snmp"]!, output);
    }

    [Fact]
    public async Task MikroTik_sensors_are_walked_only_up_to_the_anchor()
    {
        await using var agent = MikroTik(anchor: true);
        var (snmp, _) = await Read(agent);

        var profile = snmp["profile"]!;
        Assert.Equal(("MikroTik", "zzzqa RB5009", "ZZZQA-MT1"), ((string?)profile["vendor"], (string?)profile["model"], (string?)profile["serial"]));
        var rows = profile["tables"]![0]!["rows"]!.AsArray();
        Assert.Equal(["1", "17"], rows.Select(r => (string?)r!["index"]));
        // Der Walk ging wirklich hinaus (sonst bewiese das Folgende nichts) …
        Assert.Contains(agent.Requests, r => r.Oids.Any(o => o.StartsWith($"{Mt}.3.100.1.", StringComparison.Ordinal)));
        // … und das Skript-Objekt hinter dem Anker hat das Gerät nie hergegeben, auch nicht als Überhang.
        Assert.DoesNotContain(MtScriptRun, agent.Served);
        Assert.DoesNotContain(DecoyText, snmp.ToJsonString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Without_anchor_the_walk_is_skipped()
    {
        await using var agent = MikroTik(anchor: false);
        var (snmp, output) = await Read(agent);

        // Profil und Skalare ja, Tabelle nein (mit Hinweis); kein einziger Walk im MikroTik-Baum.
        Assert.Equal("zzzqa RB5009", (string?)snmp["profile"]!["model"]);
        Assert.Empty(snmp["profile"]!["tables"]!.AsArray());
        Assert.Contains(output.Warnings, w => w.Contains("Ankerobjekt", StringComparison.Ordinal));
        Assert.DoesNotContain(agent.Requests, r => r.Oids.Any(o => o.StartsWith($"{Mt}.3.100", StringComparison.Ordinal)));
        Assert.DoesNotContain(MtScriptRun, agent.Served);
    }

    [Fact]
    public async Task Sequence_tables_use_get_only_and_stop_after_an_empty_block()
    {
        var profile = DeviceProfiles.All.First(p => p.Tables.Any(t => t.Read == "sequence"));
        var table = profile.Tables.First(t => t.Read == "sequence");
        var objectId = profile.Match.ObjectIds[0];
        var agent = SnmpCollectorTests.MinimalAgent().SetOid(SysObjectId, objectId + ".9999");
        if (profile.Match.Probe is { } probe) agent.SetText(probe, "zzzqa");
        // Drei Zeilen; die zweite Spalte (falls vorhanden) mit Zahlen.
        foreach (var row in new[] { 1, 2, 3 })
            foreach (var c in table.Columns)
                agent.SetText($"{c.Oid(table)}.{row}", $"zzzqa-{c.Column}-{row}");
        // Zeile 40: hinter einem ganzen leeren Block, wird nicht mehr gesucht.
        agent.SetText($"{table.Columns[0].Oid(table)}.40", "zzzqa-weit");
        await using (agent)
        {
            var (snmp, _) = await Read(agent);

            var read = snmp["profile"]!["tables"]!.AsArray().Single(t => (string?)t!["title"] == table.Title)!;
            Assert.Equal(["1", "2", "3"], read["rows"]!.AsArray().Select(r => (string?)r!["index"]));
            var entryRequests = agent.Requests.Where(r => r.Oids.Any(o => o.StartsWith(table.Entry + ".", StringComparison.Ordinal))).ToList();
            Assert.NotEmpty(entryRequests);
            Assert.All(entryRequests, r => Assert.Equal(Lextm.SharpSnmpLib.SnmpType.GetRequestPdu, r.PduType));
            // Gegenprobe: Zeile 40 gäbe es, sie wird aber nicht gesucht.
            Assert.DoesNotContain(agent.Requests, r => r.Oids.Contains($"{table.Columns[0].Oid(table)}.40"));
        }
    }

    [Fact]
    public async Task Entity_tables_are_read_by_get_at_the_known_indexes()
    {
        var profile = DeviceProfiles.All.FirstOrDefault(p => p.Tables.Any(t => t.Read == "entity") && p.Match.ObjectIds.Count > 0);
        Assert.NotNull(profile);
        var table = profile.Tables.First(t => t.Read == "entity");
        var agent = SnmpCollectorTests.MinimalAgent().SetOid(SysObjectId, profile.Match.ObjectIds[0] + ".9999");
        if (profile.Match.Probe is { } probe) agent.SetText(probe, "zzzqa");
        // ENTITY-MIB: ein Gehäuse (1) und ein Sensor (1005, Klasse 8).
        const string ent = "1.3.6.1.2.1.47.1.1.1.1";
        agent.SetInteger($"{ent}.5.1", 3).SetInteger($"{ent}.5.1005", 8).SetText($"{ent}.7.1005", "zzzqa-sensor");
        foreach (var c in table.Columns) agent.SetInteger($"{c.Oid(table)}.1005", 1);
        // Köder: dieselbe Spalte an einem Index, den die ENTITY-MIB nicht kennt, und an einem Port (Klasse 10).
        agent.SetText($"{table.Columns[0].Oid(table)}.7777", DecoyText);
        agent.SetInteger($"{ent}.5.2000", 10).SetText($"{table.Columns[0].Oid(table)}.2000", DecoyText);
        await using (agent)
        {
            var (snmp, _) = await Read(agent);

            var read = snmp["profile"]!["tables"]!.AsArray().Single(t => (string?)t!["title"] == table.Title)!;
            Assert.Equal(["1005"], read["rows"]!.AsArray().Select(r => (string?)r!["index"]));
            Assert.DoesNotContain(agent.Requests, r => r.Oids.Contains($"{table.Columns[0].Oid(table)}.2000"));
            // Die Indexliste ist nur ein Zwischenwert.
            Assert.Null(snmp["entityIndexes"]);
            Assert.DoesNotContain(agent.Requests, r => r.PduType == Lextm.SharpSnmpLib.SnmpType.GetBulkRequestPdu
                                                       && r.Oids.Any(o => o.StartsWith(table.Entry, StringComparison.Ordinal)));
            Assert.DoesNotContain(DecoyText, snmp.ToJsonString(), StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task Generic_object_id_is_probed_and_a_silent_probe_ends_probing()
    {
        var generic = DeviceProfiles.All.Where(p => p.Match.ProbeGeneric && p.Match.Probe is not null).ToList();
        Assert.True(generic.Count >= 2, "mindestens zwei Profile mit allgemeiner Kennung nötig");

        // Die zweite Probe antwortet: dieses Profil.
        await using (var agent = SnmpCollectorTests.MinimalAgent().SetOid(SysObjectId, "1.3.6.1.4.1.8072.3.2.10").SetText(generic[1].Match.Probe!, "zzzqa"))
        {
            var (snmp, _) = await Read(agent);
            Assert.Equal(generic[1].Name, (string?)snmp["profile"]!["name"]);
        }

        // Gegenprobe: Schweigt das Gerät zur ersten Probe, wird nicht weiter geprobt: kein Profil, kein Fehler.
        await using (var silent = SnmpCollectorTests.MinimalAgent().SetOid(SysObjectId, "1.3.6.1.4.1.8072.3.2.10").SetText(generic[1].Match.Probe!, "zzzqa"))
        {
            silent.DropOids.Add(generic[0].Match.Probe!);
            var (snmp, output) = await Read(silent);
            Assert.Null(snmp["profile"]);
            Assert.True((bool?)snmp["profileMissing"]);
            Assert.Equal(CollectStatus.Ok, output.Status);
            Assert.DoesNotContain(silent.Requests, r => r.Oids.Contains(generic[1].Match.Probe!));
        }
    }

    [Fact]
    public async Task A_single_candidate_with_probe_is_still_probed()
    {
        // Ein Präfix, das nur ein Profil trifft, das aber eine Probe hat (z. B. FASTPATH-OEMs unter 4413).
        var profile = DeviceProfiles.All.First(p => p.Match.Probe is not null && p.Match.ObjectIds.Count > 0 && p.Values.Count > 0
                                                    && DeviceProfiles.ByObjectId(p.Match.ObjectIds[0] + ".9999").Count == 1);
        var objectId = profile.Match.ObjectIds[0] + ".9999";

        // Gerät kennt den Herstellerbaum nicht: kein Profil, also kein falscher Herstellername.
        await using (var foreign = SnmpCollectorTests.MinimalAgent().SetOid(SysObjectId, objectId))
        {
            var (snmp, _) = await Read(foreign);
            Assert.Null(snmp["profile"]);
            Assert.True((bool?)snmp["profileMissing"]);
            Assert.Contains(foreign.Requests, r => r.Oids.Contains(profile.Match.Probe!));
        }

        // Positivkontrolle: Probe beantwortet → Profil.
        await using (var own = SnmpCollectorTests.MinimalAgent().SetOid(SysObjectId, objectId).SetText(profile.Match.Probe!, "zzzqa"))
        {
            var (snmp, _) = await Read(own);
            Assert.Equal(profile.Name, (string?)snmp["profile"]!["name"]);
        }

        // Schweigt das Gerät zur Probe: kein Profil, und das Gerät gilt nicht als verstummt (keine weitere Abfrage).
        await using (var silent = SnmpCollectorTests.MinimalAgent().SetOid(SysObjectId, objectId).SetText(profile.Values[0].Oid, "zzzqa-wert"))
        {
            silent.DropOids.Add(profile.Match.Probe!);
            var (snmp, output) = await Read(silent);
            Assert.Null(snmp["profile"]);
            Assert.True((bool?)snmp["profileMissing"]);
            Assert.Equal(CollectStatus.Ok, output.Status);
            Assert.DoesNotContain(silent.Requests, r => r.Oids.Contains(profile.Values[0].Oid) && r.Oids[0] != profile.Match.Probe);
        }
    }

    [Fact]
    public async Task A_silent_probe_on_a_shared_prefix_gives_no_profile()
    {
        // 10002.1 teilen sich airOS, EdgeOS und UniFi, alle mit Probe.
        const string objectId = "1.3.6.1.4.1.10002.1.9999";
        var candidates = DeviceProfiles.ByObjectId(objectId);
        Assert.True(candidates.Count(c => c.Match.Probe is not null) >= 2);

        await using (var silent = SnmpCollectorTests.MinimalAgent().SetOid(SysObjectId, objectId))
        {
            silent.DropOids.Add(candidates[0].Match.Probe!);
            foreach (var v in candidates.SelectMany(c => c.Values)) silent.SetText(v.Oid, "zzzqa");
            var (snmp, _) = await Read(silent);
            // Die Reihenfolge entscheidet nicht über den Herstellernamen.
            Assert.Null(snmp["profile"]);
        }

        // Positivkontrolle: Die zweite Probe beantwortet (die erste kennt das Gerät nicht) → das zweite Profil.
        await using (var second = SnmpCollectorTests.MinimalAgent().SetOid(SysObjectId, objectId).SetText(candidates[1].Match.Probe!, "zzzqa"))
        {
            var (snmp, _) = await Read(second);
            Assert.Equal(candidates[1].Name, (string?)snmp["profile"]!["name"]);
        }
    }

    [Fact]
    public async Task Sequence_starts_find_stack_members_counted_by_thousands()
    {
        var cisco = DeviceProfiles.All.Single(p => p.Vendor == "Cisco");
        var temp = cisco.Tables.Single(t => t.Title == "Temperatur");
        Assert.Contains(1000, temp.Starts!);
        var descr = temp.Columns[0].Oid(temp);
        await using var agent = SnmpCollectorTests.MinimalAgent().SetOid(SysObjectId, "1.3.6.1.4.1.9.1.2695")
            .SetText($"{descr}.1005", "zzzqa Mitglied 1").SetText($"{descr}.2005", "zzzqa Mitglied 2")
            // Hinter einem ganzen leeren Block: wird nicht mehr gesucht.
            .SetText($"{descr}.1020", "zzzqa-weit");
        var (snmp, _) = await Read(agent);

        var read = snmp["profile"]!["tables"]!.AsArray().Single(t => (string?)t!["title"] == "Temperatur")!;
        Assert.Equal(["1005", "2005"], read["rows"]!.AsArray().Select(r => (string?)r!["index"]));
        // Gefunden über die Startwerte, nicht durch Weiterzählen: Der Block ab 0 blieb leer und endete dort.
        Assert.DoesNotContain(agent.Requests, r => r.Oids.Contains($"{descr}.8"));
        // Gegenprobe: 1020 liegt hinter einem ganz leeren Block und wird nie gefragt.
        Assert.DoesNotContain(agent.Requests, r => r.Oids.Contains($"{descr}.1020"));
    }

    [Fact]
    public void Build_formats_sizes_names_rows_and_matches_text_states_case_insensitively()
    {
        var profile = DeviceProfiles.Parse("""
            { "vendor": "zzzqa", "mib": "X", "source": "https://example.test", "class": "storage",
              "match": { "objectIds": ["1.3.6.1.4.1.99999"] },
              "values": [ { "label": "Speicher", "oid": "1.3.6.1.4.1.99999.1.0", "object": "m", "format": "kilobytes" } ],
              "tables": [ { "title": "Platten", "entry": "1.3.6.1.4.1.99999.2.1", "object": "e", "read": "sequence",
                            "columns": [ { "column": 2, "label": "Platte", "object": "id", "name": true },
                                         { "column": 3, "label": "Zustand", "object": "s", "problems": [ "Warning" ] },
                                         { "column": 4, "label": "Größe", "object": "c", "format": "bytes" } ] } ] }
            """, "test");
        var col = "1.3.6.1.4.1.99999.2.1";
        static SnmpValue V(string oid, string value, string type = "OctetString") => new(oid, value, type);
        var tables = new Dictionary<string, Dictionary<string, SnmpValue>>
        {
            [$"{col}.2"] = new() { ["0"] = V($"{col}.2.0", "3", "Integer32"), ["1"] = V($"{col}.2.1", "4", "Integer32") },
            [$"{col}.3"] = new() { ["0"] = V($"{col}.3.0", "WARNING"), ["1"] = V($"{col}.3.1", "Good") },
            [$"{col}.4"] = new() { ["0"] = V($"{col}.4.0", "8000000000000", "Counter64") },
        };
        var values = new Dictionary<string, SnmpValue> { ["1.3.6.1.4.1.99999.1.0"] = V("1.3.6.1.4.1.99999.1.0", "2097152", "Integer32") };

        var built = ProfileReader.Build(profile, values, tables);

        Assert.Equal("2 GB", (string?)built["values"]![0]!["value"]);
        var row = built["tables"]![0]!["rows"]![0]!["cells"]!.AsArray().Select(c => (string?)c).ToList();
        Assert.Equal("7,3 TB", row[2]);
        // Großschreibung egal; die Namensspalte ist eine Nummer und bekommt ihre Überschrift.
        Assert.Equal(["Platten Platte 3: Zustand „WARNING“"], built["deviceProblems"]!.AsArray().Select(n => (string?)n));
        // Gegenprobe: „Good“ ist kein Problem; ohne Format bliebe es die Rohzahl.
        var raw = ProfileReader.Build(profile with { Values = [profile.Values[0] with { Format = null }] }, values, tables);
        Assert.Equal("2097152", (string?)raw["values"]![0]!["value"]);
    }

    [Fact]
    public void Profile_format_rejects_unknown_formats_duplicate_columns_and_misplaced_starts()
    {
        const string valid = """
            { "vendor": "zzzqa", "mib": "X", "source": "https://example.test", "class": "network",
              "match": { "objectIds": ["1.3.6.1.4.1.99999"] },
              "tables": [ { "title": "T", "entry": "1.3.6.1.4.1.99999.1.1", "object": "e", "read": "sequence", "starts": [ 0, 1000 ],
                            "columns": [ { "column": 2, "label": "L", "object": "c", "format": "bytes" },
                                         { "column": 3, "label": "M", "object": "d" } ] } ] }
            """;
        Assert.Equal([0, 1000], DeviceProfiles.Parse(valid, "gültig").Tables[0].Starts);
        Assert.Throws<InvalidOperationException>(() => DeviceProfiles.Parse(valid.Replace("\"bytes\"", "\"megabytes\""), "format"));
        Assert.Throws<InvalidOperationException>(() => DeviceProfiles.Parse(valid.Replace("\"column\": 3", "\"column\": 2"), "doppelt"));
        Assert.Throws<InvalidOperationException>(() => DeviceProfiles.Parse(valid.Replace("\"starts\": [ 0, 1000 ]", "\"starts\": [ ]"), "leer"));
        Assert.Throws<InvalidOperationException>(() => DeviceProfiles.Parse(valid.Replace("sequence", "entity"), "starts-ohne-sequence"));
        Assert.Throws<InvalidOperationException>(() => DeviceProfiles.Parse(valid.Replace("[ 0, 1000 ]", "[ -1 ]"), "negativ"));
        Assert.Throws<InvalidOperationException>(() => DeviceProfiles.Parse(valid.Replace("[ 0, 1000 ]", "[ 0, 0 ]"), "doppelter-start"));
        Assert.Throws<InvalidOperationException>(() => DeviceProfiles.Parse(valid.Replace("\"object\": \"c\"", "\"object\": \"c\", \"name\": true")
            .Replace("\"object\": \"d\"", "\"object\": \"d\", \"name\": true"), "zwei-namen"));
        Assert.Throws<InvalidOperationException>(() => DeviceProfiles.Parse(valid.Replace("\"label\": \"M\", \"object\": \"d\"",
            "\"label\": \"M\", \"object\": \"d\", \"states\": { \"1\": \"ok\" }, \"problems\": [ \"2\" ]"), "problem-ohne-zustand"));
        Assert.Throws<InvalidOperationException>(() => DeviceProfiles.Parse(valid.Replace("\"format\": \"bytes\"", "\"format\": \"bytes\", \"unit\": \"GB\""), "format-und-einheit"));
    }

    [Fact]
    public async Task A_device_falling_silent_keeps_what_was_read_and_shows_the_hint()
    {
        // Synology: Eckdaten gelesen, dann verstummt das Gerät bei der Plattentabelle.
        const string syno = "1.3.6.1.4.1.6574";
        static SnmpTestAgent Nas() => SnmpCollectorTests.MinimalAgent()
            .SetOid(SysObjectId, "1.3.6.1.4.1.8072.3.2.10")
            .SetInteger($"{syno}.1.1.0", 1)
            .SetText($"{syno}.1.5.1.0", "zzzqa DS923+")
            .SetText($"{syno}.2.1.1.2.0", "Disk 1");
        await using var agent = Nas();
        agent.DropOids.Add($"{syno}.2.1.1.2.0");
        var (snmp, output) = await Read(agent);

        Assert.Equal("storage", (string?)snmp["class"]);
        Assert.Equal("zzzqa DS923+", (string?)snmp["profile"]!["model"]);
        Assert.Contains(output.Errors.Concat(output.Warnings), m => m.Contains("Geräteprofil", StringComparison.Ordinal) || m.Contains("antwortet nicht", StringComparison.Ordinal));
        var section = DocumentBuilder.Build("ZZZ QA Kunde", [output], DateTimeOffset.Now).Sections.Single(s => s.Title == "Speichersysteme (SNMP)");
        Assert.Contains(section.Subsections, s => s.Title == "Hinweise zur Abfrage");
        Assert.Contains("zzzqa DS923+", Text(section), StringComparison.Ordinal);

        // Gegenprobe: dasselbe Gerät ohne Aussetzer liest die Platte und hat keine Hinweise.
        await using var fine = Nas();
        var (okSnmp, okOutput) = await Read(fine);
        Assert.Empty(okOutput.Errors);
        Assert.Contains(okSnmp["profile"]!["tables"]!.AsArray(), t => (string?)t!["title"] == "Platten");
        var okSection = DocumentBuilder.Build("ZZZ QA Kunde", [okOutput], DateTimeOffset.Now).Sections.Single(s => s.Title == "Speichersysteme (SNMP)");
        Assert.Equal(okOutput.Warnings.Count > 0, okSection.Subsections.Any(s => s.Title == "Hinweise zur Abfrage"));
    }

    // ---------- Dokument ----------

    internal static string Text(Section s) =>
        string.Join(Environment.NewLine, s.Blocks.Select(b => b switch
        {
            ParagraphBlock p => p.Text,
            TableBlock t => string.Join(Environment.NewLine, (t.Header ?? []).Concat(t.Rows.SelectMany(r => r))),
            _ => "",
        }).Concat(s.Subsections.Select(x => x.Title + Environment.NewLine + Text(x))));

    [Fact]
    public async Task Profile_values_appear_in_the_network_chapter_and_a_missing_profile_is_named()
    {
        await using var agent = MikroTik(anchor: true);
        var (_, output) = await Read(agent);
        var text = Text(DocumentBuilder.Build("ZZZ QA Kunde", [output], DateTimeOffset.Now).Sections.Single(s => s.Title == "Netzwerkgeräte (SNMP)"));
        Assert.Contains("zzzqa RB5009", text, StringComparison.Ordinal);
        Assert.Contains("ZZZQA-MT1", text, StringComparison.Ordinal);
        Assert.Contains("Herstellerwerte", text, StringComparison.Ordinal);
        Assert.Contains("zzzqa-fan1", text, StringComparison.Ordinal);
        Assert.DoesNotContain("Profil fehlt", text, StringComparison.Ordinal);

        // Gegenprobe: unbekannter Hersteller → „Profil fehlt“.
        await using var unknown = SnmpCollectorTests.MinimalAgent().SetOid(SysObjectId, "1.3.6.1.4.1.99999.1");
        var (_, other) = await Read(unknown);
        var otherText = Text(DocumentBuilder.Build("ZZZ QA Kunde", [other], DateTimeOffset.Now).Sections.Single(s => s.Title == "Netzwerkgeräte (SNMP)"));
        Assert.Contains("Profil fehlt", otherText, StringComparison.Ordinal);
    }
}
