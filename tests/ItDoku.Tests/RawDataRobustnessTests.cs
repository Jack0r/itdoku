using System.Globalization;
using System.Text.Json.Nodes;
using ItDoku.Core.Model;
using ItDoku.Report;
using ItDoku.Report.Compare;

namespace ItDoku.Tests;

/// <summary>
/// Unerwartete Rohdaten (Liste statt Objekt, Text statt Zahl, Werte außerhalb des Bereichs): Die Lesehilfen liefern „fehlt“
/// statt zu werfen, ein Kapitel mit solchen Daten kostet nur sich selbst, und Vorschläge eines Outputs nur dessen Vorschläge.
/// </summary>
public sealed class RawDataRobustnessTests : IDisposable
{
    private static readonly DateTimeOffset At = new(2026, 7, 14, 10, 0, 0, TimeSpan.FromHours(2));
    private const string FallbackNote = "konnte nicht erzeugt werden";

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "itdoku-rohdaten-" + Guid.NewGuid().ToString("N"));

    public RawDataRobustnessTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        if (Directory.Exists(_dir)) Directory.Delete(_dir, recursive: true);
    }

    // ---------- Fmt ----------

    private static readonly JsonObject Obj = new()
    {
        ["s"] = "ZZZ QA", ["n"] = 12.5m, ["ns"] = "12.5", ["b"] = true, ["d"] = "2026-03-15T10:00:00+01:00",
        ["a"] = new JsonArray("x", null, "y"), ["o"] = new JsonObject { ["k"] = 1 },
    };

    [Fact]
    public void Field_returns_the_member_of_an_object_and_null_for_every_other_node()
    {
        Assert.Equal("ZZZ QA", Fmt.Field(Obj, "s")!.GetValue<string>());
        Assert.IsType<JsonObject>(Fmt.Field(Obj, "o"));
        Assert.Null(Fmt.Field(Obj, "fehlt"));
        Assert.Null(Fmt.Field(null, "s"));
        // Gegenprobe zum Schutz: Der Indexer von JsonNode wirft hier.
        JsonNode array = new JsonArray(1, 2);
        JsonNode value = JsonValue.Create("ZZZ QA");
        Assert.Throws<InvalidOperationException>(() => array["s"]);
        Assert.Throws<InvalidOperationException>(() => value["s"]);
        Assert.Null(Fmt.Field(array, "s"));
        Assert.Null(Fmt.Field(value, "s"));
    }

    public static TheoryData<string> WrongNodes => new() { "array", "string", "number", "bool" };

    private static JsonNode WrongNode(string kind) => kind switch
    {
        "array" => new JsonArray(new JsonObject { ["s"] = "x" }, 1),
        "string" => JsonValue.Create("ZZZ QA")!,
        "number" => JsonValue.Create(42)!,
        _ => JsonValue.Create(true)!,
    };

    [Theory]
    [MemberData(nameof(WrongNodes))]
    public void Readers_never_throw_on_a_node_that_is_not_an_object(string kind)
    {
        var node = WrongNode(kind);
        Assert.Null(Fmt.Str(node, "s"));
        Assert.Null(Fmt.Num(node, "n"));
        Assert.Null(Fmt.Int(node, "n"));
        Assert.Null(Fmt.Bool(node, "b"));
        Assert.Null(Fmt.Date(node, "d"));
        Assert.Empty(Fmt.Rows(node, "a"));
        Assert.Equal("", Fmt.Join(node, "a"));
    }

    [Fact]
    public void Readers_return_normal_values_from_an_object()
    {
        Assert.Equal("ZZZ QA", Fmt.Str(Obj, "s"));
        Assert.Equal(12.5m, Fmt.Num(Obj, "n"));
        Assert.Equal(12.5m, Fmt.Num(Obj, "ns"));
        Assert.True(Fmt.Bool(Obj, "b"));
        Assert.Equal(new DateTimeOffset(2026, 3, 15, 10, 0, 0, TimeSpan.FromHours(1)), Fmt.Date(Obj, "d"));
        Assert.Equal(2, Fmt.Rows(Obj, "a").Count());
        Assert.Equal("x, y", Fmt.Join(Obj, "a"));
        Assert.Equal("ZZZ QA", Fmt.Join(Obj, "s"));
        // Falscher Typ am Feld selbst: kein Wurf, sondern „fehlt“.
        Assert.Null(Fmt.Str(Obj, "o"));
        Assert.Null(Fmt.Num(Obj, "s"));
        Assert.Null(Fmt.Bool(Obj, "s"));
        Assert.Null(Fmt.Date(Obj, "s"));
        Assert.Empty(Fmt.Rows(Obj, "o"));
    }

    [Fact]
    public void Num_of_a_double_outside_the_decimal_range_is_null()
    {
        // Wie im Speicher (aus dem Collector) …
        Assert.Null(Fmt.Num(new JsonObject { ["v"] = 1e300 }, "v"));
        Assert.Null(Fmt.Num(new JsonObject { ["v"] = -1e300 }, "v"));
        Assert.Null(Fmt.Num(new JsonObject { ["v"] = double.NaN }, "v"));
        Assert.Null(Fmt.Num(new JsonObject { ["v"] = double.PositiveInfinity }, "v"));
        // … und wie aus der Datei gelesen.
        Assert.Null(Fmt.Num(JsonNode.Parse("{\"v\":1e300}"), "v"));
        Assert.Null(Fmt.Num(JsonNode.Parse("{\"v\":1e400}"), "v"));
        // Positivkontrolle: normale Werte, auch aus der Datei und als double.
        Assert.Equal(12.5m, Fmt.Num(JsonNode.Parse("{\"v\":12.5}"), "v"));
        Assert.Equal(1e20m, Fmt.Num(new JsonObject { ["v"] = 1e20 }, "v"));
        Assert.Equal(1099511627776m, Fmt.Num(JsonNode.Parse("{\"v\":1099511627776}"), "v"));
    }

    [Theory]
    [InlineData("2147483647", 2147483647)]
    [InlineData("-2147483648", -2147483648)]
    [InlineData("2.0", 2)]
    [InlineData("0", 0)]
    [InlineData("2147483648", null)]
    [InlineData("-2147483649", null)]
    [InlineData("4294967296", null)]
    [InlineData("1.5", null)]
    [InlineData("1e300", null)]
    [InlineData("\"7\"", 7)]
    [InlineData("\"sieben\"", null)]
    public void Int_only_accepts_whole_numbers_in_the_int_range(string json, int? expected)
    {
        Assert.Equal(expected, Fmt.Int(JsonNode.Parse("{\"v\":" + json + "}"), "v"));
    }

    [Fact]
    public void Date_texts_do_not_throw_at_the_edges_of_the_range()
    {
        // Je nach Zeitzone wirft ToLocalTime an genau einem der beiden Ränder; beide müssen gehen.
        Assert.Contains("9999", Fmt.DateText(DateTimeOffset.MaxValue), StringComparison.Ordinal);
        Assert.Contains("9999", Fmt.DateTimeText(DateTimeOffset.MaxValue), StringComparison.Ordinal);
        Assert.NotEqual("", Fmt.DateText(DateTimeOffset.MinValue));
        Assert.NotEqual("", Fmt.DateTimeText(DateTimeOffset.MinValue));
        Assert.Equal("", Fmt.DateText(null));
        // Positivkontrolle in Ortszeit (wie das Dokument).
        var d = new DateTimeOffset(2026, 7, 14, 12, 0, 0, TimeSpan.Zero);
        Assert.Equal(d.ToLocalTime().ToString("dd.MM.yyyy", CultureInfo.InvariantCulture), Fmt.DateText(d));
        Assert.Equal(d.ToLocalTime().ToString("dd.MM.yyyy HH:mm", CultureInfo.InvariantCulture), Fmt.DateTimeText(d));
    }

    [Fact]
    public void Percent_with_overflow_is_empty()
    {
        Assert.Equal("", Fmt.Percent(decimal.MaxValue, 0.0000001m));
        Assert.Equal("", Fmt.Percent(decimal.MinValue, 0.0000001m));
        Assert.Equal("", Fmt.Percent(1, 0));
        Assert.Equal("", Fmt.Percent(null, 4));
        // Positivkontrolle
        Assert.Equal("25 %", Fmt.Percent(1, 4));
        Assert.Equal("150 %", Fmt.Percent(3, 2));
    }

    [Fact]
    public void IsDataProblem_covers_data_errors_but_not_program_errors()
    {
        Assert.True(Fmt.IsDataProblem(new InvalidOperationException()));
        Assert.True(Fmt.IsDataProblem(new FormatException()));
        Assert.True(Fmt.IsDataProblem(new OverflowException()));
        Assert.True(Fmt.IsDataProblem(new InvalidCastException()));
        Assert.True(Fmt.IsDataProblem(new ArgumentException()));
        Assert.True(Fmt.IsDataProblem(new ArgumentOutOfRangeException()));
        Assert.True(Fmt.IsDataProblem(new KeyNotFoundException()));
        Assert.False(Fmt.IsDataProblem(new ObjectDisposedException("x")));
        Assert.False(Fmt.IsDataProblem(new OperationCanceledException()));
        Assert.False(Fmt.IsDataProblem(new NullReferenceException()));
        Assert.False(Fmt.IsDataProblem(new IOException()));
        Assert.False(Fmt.IsDataProblem(new OutOfMemoryException()));
    }

    // ---------- Kapitel ----------

    private static CollectorOutput Windows(string target = "192.0.2.10", string name = "zzzqa-srv01") => new()
    {
        Collector = "windows", Target = target, HostName = name + ".example.invalid", CollectedAt = At,
        Data = new JsonObject
        {
            ["os"] = new JsonObject { ["Caption"] = "Microsoft Windows Server 2022 Standard", ["BuildNumber"] = "20348", ["Version"] = "10.0.20348" },
            ["computerSystem"] = new JsonObject { ["DNSHostName"] = name, ["Domain"] = "zzzqa.example.invalid", ["Manufacturer"] = "Contoso", ["Model"] = "QA Server" },
            ["bios"] = new JsonObject { ["SMBIOSBIOSVersion"] = "2.1.0", ["SerialNumber"] = "ZZZQA-SN-1" },
            ["volumes"] = new JsonArray(new JsonObject { ["DeviceID"] = "C:", ["FreeSpace"] = 10, ["Size"] = 1000 }),
            ["antivirus"] = new JsonObject { ["defender"] = new JsonObject { ["AntivirusEnabled"] = true, ["RealTimeProtectionEnabled"] = true } },
            ["smbServer"] = new JsonObject { ["EnableSMB1Protocol"] = true },
            ["hotfixes"] = new JsonArray(new JsonObject { ["HotFixID"] = "KB0000001", ["InstalledOn"] = "2025-01-01T00:00:00+01:00" }),
            ["services"] = new JsonArray(new JsonObject { ["Name"] = "svc", ["DisplayName"] = "ZZZ QA Dienst", ["State"] = "Running", ["StartMode"] = "Auto" }),
            ["software"] = new JsonArray(new JsonObject { ["name"] = "ZZZ QA Programm", ["version"] = "1.0" }),
            ["certificates"] = new JsonArray(new JsonObject { ["subject"] = "CN=zzzqa.example.invalid", ["store"] = "My", ["notAfter"] = "2026-07-20T00:00:00+02:00" }),
        },
    };

    private static CollectorOutput Ad(JsonNode? domain = null, JsonNode? forest = null) => new()
    {
        Collector = "activedirectory", Target = "192.0.2.11", HostName = "zzzqa-dc01.zzzqa.example.invalid", CollectedAt = At,
        Data = new JsonObject
        {
            ["dc"] = new JsonObject { ["dnsHostName"] = "zzzqa-dc01.zzzqa.example.invalid", ["forestDns"] = "zzzqa.example.invalid", ["domainDns"] = "zzzqa.example.invalid" },
            ["domain"] = domain ?? new JsonObject
            {
                ["dnsName"] = "zzzqa.example.invalid", ["netbios"] = "ZZZQA",
                ["organizationalUnits"] = new JsonArray(new JsonObject { ["path"] = "OU=ZZZ QA,DC=zzzqa,DC=example,DC=invalid", ["name"] = "ZZZ QA" }),
                ["gpos"] = new JsonArray(new JsonObject { ["name"] = "ZZZ QA Richtlinie", ["guid"] = "{00000000-0000-0000-0000-000000000001}" }),
            },
            ["forest"] = forest ?? new JsonObject { ["name"] = "zzzqa.example.invalid", ["sites"] = new JsonArray(new JsonObject { ["name"] = "ZZZ-QA-Standort" }) },
            ["replication"] = new JsonArray(new JsonObject { ["sourceServer"] = "zzzqa-dc02", ["namingContext"] = "DC=zzzqa", ["lastResult"] = 0 }),
        },
    };

    private static CollectorOutput Vcenter(JsonNode? hosts = null) => new()
    {
        Collector = "vcenter", Target = "192.0.2.12", HostName = "zzzqa-vc.example.invalid", CollectedAt = At,
        Data = new JsonObject
        {
            ["vsphere"] = new JsonObject
            {
                ["about"] = new JsonObject { ["fullName"] = "VMware vCenter Server 8.0.2" },
                ["hosts"] = hosts ?? new JsonArray(new JsonObject { ["name"] = "zzzqa-esx01", ["cluster"] = "ZZZ QA Cluster", ["cpuCores"] = 16, ["memoryBytes"] = 274877906944 }),
                ["vms"] = new JsonArray(new JsonObject
                {
                    ["name"] = "zzzqa-vm01", ["host"] = "zzzqa-esx01", ["powerState"] = "poweredOn",
                    ["snapshots"] = new JsonArray(new JsonObject { ["name"] = "vor Update", ["created"] = "2025-01-01T00:00:00+01:00" }),
                }),
                ["datastores"] = new JsonArray(new JsonObject { ["name"] = "ZZZQA-DS1", ["freeBytes"] = 1, ["capacityBytes"] = 1000, ["accessible"] = true }),
            },
        },
    };

    private static CollectorOutput Snmp(JsonNode ifIndex, JsonNode lag, JsonNode addressIfIndex, JsonNode type) => new()
    {
        Collector = "snmp", Target = "192.0.2.30", Category = CollectorCategory.Network, CollectedAt = At,
        Data = new JsonObject
        {
            ["snmp"] = new JsonObject
            {
                ["version"] = "v2c",
                ["system"] = new JsonObject { ["name"] = "zzzqa-sw01", ["bridgeMac"] = "00:00:5e:00:53:01" },
                ["ports"] = new JsonArray(
                    new JsonObject { ["ifIndex"] = ifIndex, ["name"] = "ZZZQA-Po1", ["type"] = 161, ["oper"] = "up" },
                    new JsonObject { ["ifIndex"] = 1, ["name"] = "Gi1/0/1", ["type"] = type, ["oper"] = "up", ["speedMbps"] = 1000, ["lag"] = lag },
                    new JsonObject { ["ifIndex"] = 2, ["name"] = "Vlan10", ["type"] = 53, ["oper"] = "up" }),
                ["addresses"] = new JsonArray(new JsonObject { ["address"] = "192.0.2.30", ["mask"] = "255.255.255.0", ["ifIndex"] = addressIfIndex }),
            },
        },
    };

    private static CollectorOutput NetCli(JsonNode? text) => new()
    {
        Collector = "netcli", Target = "192.0.2.2", HostName = "zzzqa-sw1", CollectedAt = At,
        Data = new JsonObject
        {
            ["netcli"] = new JsonObject
            {
                ["vendor"] = "Cisco", ["family"] = "IOS",
                ["system"] = new JsonObject { ["hostname"] = "ZZZQA-SW1", ["serial"] = "FOCZZZQA0001", ["version"] = "17.9.4", ["model"] = "C9200L" },
                ["config"] = new JsonObject { ["text"] = text },
                ["summary"] = new JsonObject { ["telnet"] = true },
            },
        },
    };

    private static CollectorOutput Veeam(JsonNode veeam) => new()
    {
        Collector = "veeam", Target = "192.0.2.13", HostName = "zzzqa-vbr01", CollectedAt = At,
        Data = new JsonObject { ["veeam"] = veeam },
    };

    private static JsonObject VeeamData() => new()
    {
        ["jobs"] = new JsonArray(new JsonObject { ["name"] = "ZZZ QA Job", ["lastResult"] = "Failed", ["lastRun"] = "2026-07-13T22:00:00+02:00" }),
        ["configBackup"] = new JsonObject { ["enabled"] = true, ["lastSuccess"] = "2026-01-01T00:00:00+01:00" },
    };

    private static DocumentModel Build(params CollectorOutput[] outputs) => DocumentBuilder.Build("ZZZ QA Kunde", outputs, At);

    private static DocumentModel Build(CollectorOutput[] outputs, RedactionInput redaction) =>
        DocumentBuilder.Build("ZZZ QA Kunde", outputs, At, outputs.Select(o => new Target { Address = o.Target }).ToList(), redaction: redaction);

    private static CollectorOutput Linux() => new()
    {
        Collector = "linux", Target = "192.0.2.14", HostName = "zzzqa-lx01", CollectedAt = At,
        Data = new JsonObject
        {
            ["linux"] = new JsonObject
            {
                ["host"] = new JsonObject { ["hostname"] = "zzzqa-lx01", ["fqdn"] = "zzzqa-lx01.example.invalid" },
                ["os"] = new JsonObject { ["prettyName"] = "Debian GNU/Linux 12 (bookworm)" },
                ["filesystems"] = new JsonArray(new JsonObject { ["mount"] = "/", ["sizeBytes"] = 1000, ["freeBytes"] = 10 }),
            },
        },
    };

    private static IEnumerable<string> Texts(Section s) =>
        s.Blocks.OfType<ParagraphBlock>().Select(p => p.Text).Concat(s.Subsections.SelectMany(Texts));

    private static bool IsFallback(Section s) => Texts(s).Any(t => t.Contains(FallbackNote, StringComparison.Ordinal));

    [Fact]
    public void A_chapter_with_unexpected_raw_data_becomes_a_note_and_the_others_stay()
    {
        // domain als Liste: AddDomain liest Felder mit dem Indexer (NotRead) und wirft InvalidOperationException.
        var doc = Build(Windows(), Ad(domain: new JsonArray(1, 2)));
        var ad = Assert.Single(doc.Sections, s => s.Id == DocumentBuilder.Chapters.ActiveDirectory);
        Assert.True(IsFallback(ad));
        Assert.Contains(Texts(ad), t => t.Contains("InvalidOperationException", StringComparison.Ordinal));
        Assert.Equal("Active Directory", ad.Title);
        // Die anderen Kapitel bleiben vollständig.
        var windows = Assert.Single(doc.Sections, s => s.Id == DocumentBuilder.Chapters.Windows);
        Assert.False(IsFallback(windows));
        Assert.Contains("zzzqa-srv01", windows.Subsections.Select(s => s.Title).FirstOrDefault() ?? "", StringComparison.OrdinalIgnoreCase);
        Assert.Contains(doc.Sections, s => s.Id == DocumentBuilder.Chapters.Protocol && !IsFallback(s));

        // Gegenprobe: gültige Domäne ergibt das normale Kapitel mit demselben Titel.
        var valid = Build(Windows(), Ad());
        var normal = Assert.Single(valid.Sections, s => s.Id == DocumentBuilder.Chapters.ActiveDirectory);
        Assert.False(IsFallback(normal));
        Assert.Equal(ad.Title, normal.Title);
        Assert.Contains(Texts(normal), t => t.Contains("Gruppenrichtlinienobjekte", StringComparison.Ordinal));
    }

    [Fact]
    public void A_forest_as_list_costs_only_the_ad_chapter()
    {
        var doc = Build(Windows(), Ad(forest: new JsonArray("x")));
        Assert.True(IsFallback(Assert.Single(doc.Sections, s => s.Id == DocumentBuilder.Chapters.ActiveDirectory)));
        Assert.False(IsFallback(Assert.Single(doc.Sections, s => s.Id == DocumentBuilder.Chapters.Windows)));
    }

    [Fact]
    public void Fallback_titles_match_the_normal_chapter_titles()
    {
        // Die Redaktion zeigt Kapitel mit Titel; ein Ersatzkapitel soll gleich heißen wie das normale.
        var normal = Build(Windows(), Ad(), Vcenter(), Snmp(5, 5, 2, 6), NetCli("hostname ZZZQA-SW1\n"), Veeam(VeeamData()));
        var titles = typeof(DocumentBuilder).GetField("FallbackTitles", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!
            .GetValue(null) as IReadOnlyDictionary<string, string>;
        Assert.NotNull(titles);
        var compared = 0;
        foreach (var s in normal.Sections.Where(s => s.Id is not null && titles!.ContainsKey(s.Id)))
        {
            Assert.True(titles![s.Id!] == s.Title, $"Kapitel {s.Id}: Ersatztitel „{titles[s.Id!]}“, normal „{s.Title}“");
            compared++;
        }
        Assert.True(compared >= 6, $"nur {compared} Kapitel verglichen");
    }

    [Fact]
    public void Vsphere_hosts_as_text_does_not_break_the_document()
    {
        var doc = Build(Windows(), Vcenter(hosts: JsonValue.Create("ZZZ QA kein Array")));
        Assert.False(IsFallback(Assert.Single(doc.Sections, s => s.Id == DocumentBuilder.Chapters.Windows)));
        Assert.DoesNotContain(doc.Sections, s => s.Id != DocumentBuilder.Chapters.Vsphere && IsFallback(s));
    }

    private static CollectorOutput Clone(CollectorOutput o, JsonObject data) => new()
    {
        Collector = o.Collector, Target = o.Target, HostName = o.HostName, Category = o.Category, CollectedAt = o.CollectedAt, Data = data,
    };

    /// <summary>Alle Stellen bis Tiefe 3 (Feld, Unterfeld, erstes Listenelement und dessen Felder) als Pfad mit Setzer.</summary>
    private static IEnumerable<(string Path, Action<JsonObject, JsonNode?> Set)> Slots(JsonObject data)
    {
        foreach (var (k1, v1) in data.ToList())
        {
            yield return (k1, (d, n) => d[k1] = n);
            foreach (var (p, set) in Inner(v1, k1, d => d[k1]))
                yield return (p, set);
        }

        static IEnumerable<(string, Action<JsonObject, JsonNode?>)> Inner(JsonNode? node, string path, Func<JsonObject, JsonNode?> get)
        {
            if (node is JsonObject o)
                foreach (var (k2, v2) in o.ToList())
                {
                    yield return ($"{path}.{k2}", (d, n) => get(d)!.AsObject()[k2] = n);
                    if (v2 is JsonArray a2 && a2.Count > 0 && a2[0] is JsonObject e2)
                        foreach (var k3 in e2.Select(p => p.Key).ToList())
                            yield return ($"{path}.{k2}[0].{k3}", (d, n) => get(d)!.AsObject()[k2]!.AsArray()[0]!.AsObject()[k3] = n);
                }
            else if (node is JsonArray a && a.Count > 0 && a[0] is JsonObject e)
            {
                yield return ($"{path}[0]", (d, n) => get(d)!.AsArray()[0] = n);
                foreach (var k in e.Select(p => p.Key).ToList())
                    yield return ($"{path}[0].{k}", (d, n) => get(d)!.AsArray()[0]!.AsObject()[k] = n);
            }
        }
    }

    private static readonly (string Name, Func<JsonNode?> Make)[] Replacements =
    [
        ("Text", () => JsonValue.Create("ZZZ QA")),
        ("Liste", () => new JsonArray(1, "x", null)),
        ("1e300", () => JsonValue.Create(1e300)),
        ("2^32", () => JsonValue.Create(4294967296L)),
        ("leeres Objekt", () => new JsonObject()),
        ("null", () => null),
    ];

    [Fact]
    public void No_unexpected_raw_data_escapes_Build_or_SuggestFindings()
    {
        var bases = new[] { Windows(), Ad(), Vcenter(), Snmp(5, 5, 2, 6), NetCli("hostname ZZZQA-SW1\n"), Veeam(VeeamData()), Linux() };
        // Mit Redaktion laufen zusätzlich das Wiedererkennen ausgeblendeter Geräte und die Vorschläge im Dokument.
        var redaction = new RedactionInput(new CustomerRedaction
        {
            Customer = "ZZZ QA Kunde",
            HiddenDevices = [new HiddenDevice { Label = "ZZZ QA ausgeblendet", Serials = ["ZZZQA-NIRGENDS"], Addresses = ["192.0.2.250"] }],
        });
        var escaped = new List<string>();
        var fallbacks = new List<string>();
        var tried = 0;
        for (var i = 0; i < bases.Length; i++)
        {
            foreach (var (path, set) in Slots(bases[i].Data))
                foreach (var (name, make) in Replacements)
                {
                    var data = bases[i].Data.DeepClone().AsObject();
                    set(data, make());
                    var outputs = bases.Select((b, j) => j == i ? Clone(b, data) : Clone(b, b.Data.DeepClone().AsObject())).ToArray();
                    tried++;
                    try
                    {
                        var doc = Build(outputs);
                        fallbacks.AddRange(doc.Sections.Where(IsFallback).Select(s => $"{bases[i].Collector}:{path}={name} → Ersatzkapitel {s.Id}"));
                    }
                    catch (Exception ex)
                    {
                        escaped.Add($"Build {bases[i].Collector}:{path}={name}: {ex.GetType().Name}: {ex.Message}");
                    }
                    try
                    {
                        Build(outputs, redaction);
                    }
                    catch (Exception ex)
                    {
                        escaped.Add($"Build mit Redaktion {bases[i].Collector}:{path}={name}: {ex.GetType().Name}: {ex.Message}");
                    }
                    try
                    {
                        DocumentBuilder.SuggestFindings(outputs, new FindingThresholds());
                    }
                    catch (Exception ex)
                    {
                        escaped.Add($"SuggestFindings {bases[i].Collector}:{path}={name}: {ex.GetType().Name}: {ex.Message}");
                    }
                }
        }
        TestContext.Current.TestOutputHelper?.WriteLine($"{tried} Abwandlungen, {fallbacks.Count} Ersatzkapitel:\n" + string.Join("\n", fallbacks.Distinct()));
        Assert.True(tried > 200, $"nur {tried} Abwandlungen");
        Assert.True(escaped.Count == 0, string.Join("\n", escaped.Distinct().Take(40)));
    }

    // ---------- SNMP-Indizes außerhalb von int ----------

    public static TheoryData<string> SnmpOutOfRange => new() { "port-ifIndex", "lag", "address-ifIndex", "type" };

    /// <summary>Ein Wert außerhalb von int je Stelle: ifIndex eines Ports, LAG-Verweis, ifIndex einer Adresse, Porttyp.</summary>
    private static CollectorOutput SnmpWith(string where)
    {
        JsonNode Big(string w) => where == w ? JsonValue.Create(4294967296L) : null!;
        return Snmp(Big("port-ifIndex") ?? 5, Big("lag") ?? 5, Big("address-ifIndex") ?? 2, Big("type") ?? 6);
    }

    [Theory]
    [MemberData(nameof(SnmpOutOfRange))]
    public void Snmp_values_outside_int_keep_the_snmp_chapter_and_the_network_map(string where)
    {
        var doc = Build(Windows(), SnmpWith(where));
        var broken = doc.Sections.Where(IsFallback).Select(s => s.Id).ToList();
        Assert.True(broken.Count == 0, $"{where}: Ersatzkapitel " + string.Join(", ", broken));
        Assert.Contains("Gi1/0/1", Cells(Assert.Single(doc.Sections, s => s.Id == DocumentBuilder.Chapters.Snmp)));
    }

    [Fact]
    public void Snmp_values_in_the_int_range_resolve_the_lag_name()
    {
        // Gegenprobe: LAG-Verweis 5 zeigt den Namen des Ports mit ifIndex 5.
        var ok = Build(Windows(), Snmp(5, 5, 2, 6));
        Assert.DoesNotContain(ok.Sections, IsFallback);
        Assert.Contains("ZZZQA-Po1", Cells(Assert.Single(ok.Sections, s => s.Id == DocumentBuilder.Chapters.Snmp)));
    }

    private static IEnumerable<string> Cells(Section s) =>
        s.Blocks.OfType<TableBlock>().SelectMany(t => t.Rows.SelectMany(r => r)).Concat(s.Subsections.SelectMany(Cells));

    // ---------- Vorschläge ----------

    [Fact]
    public void Unexpected_raw_data_costs_only_the_suggestions_of_that_output()
    {
        var first = Windows("192.0.2.10", "zzzqa-srv01");
        var second = Windows("192.0.2.20", "zzzqa-srv02");
        // veeam als Liste: v["configBackup"] wirft (direkter Indexer).
        var broken = DocumentBuilder.SuggestFindings([first, Veeam(new JsonArray(1, 2)), second], new FindingThresholds());
        Assert.Contains(broken, f => f.Rule == "smb1" && f.Subject == "zzzqa-srv01");
        Assert.Contains(broken, f => f.Rule == "smb1" && f.Subject == "zzzqa-srv02");
        Assert.DoesNotContain(broken, f => f.Rule.StartsWith("veeam", StringComparison.Ordinal));

        // Gegenprobe: dieselben Daten als Objekt liefern auch die Veeam-Vorschläge.
        var valid = DocumentBuilder.SuggestFindings([first, Veeam(VeeamData()), second], new FindingThresholds());
        Assert.Contains(valid, f => f.Rule == "veeam-job-fehler");
        Assert.Contains(valid, f => f.Rule == "veeam-konfiguration");
        Assert.Equal(2, valid.Count(f => f.Rule == "smb1"));
    }

    [Fact]
    public void Suggestions_found_before_the_unexpected_field_stay()
    {
        // Job-Vorschlag steht fest, bevor configBackup als Liste wirft.
        var veeam = VeeamData();
        veeam["configBackup"] = new JsonArray(1);
        veeam["license"] = new JsonArray(1);
        var found = DocumentBuilder.SuggestFindings([Veeam(veeam)], new FindingThresholds());
        Assert.Contains(found, f => f.Rule == "veeam-job-fehler");
    }

    // ---------- Konfiguration der netcli ----------

    public static TheoryData<string> NoTextConfigs => new() { "zahl", "liste", "objekt", "null" };

    private static JsonNode? NoText(string kind) => kind switch
    {
        "zahl" => JsonValue.Create(42),
        "liste" => new JsonArray("hostname ZZZQA-SW1"),
        "objekt" => new JsonObject { ["text"] = "x" },
        _ => null,
    };

    [Theory]
    [MemberData(nameof(NoTextConfigs))]
    public void Config_text_that_is_not_text_is_null_everywhere(string kind)
    {
        var o = NetCli(NoText(kind));
        Assert.Null(DocumentBuilder.ConfigText(o));
        // config selbst als Liste oder netcli als Text: auch kein Wurf.
        Assert.Null(DocumentBuilder.ConfigText(new CollectorOutput { Collector = "netcli", Target = "192.0.2.2", Data = new JsonObject { ["netcli"] = new JsonObject { ["config"] = new JsonArray(1) } } }));
        Assert.Null(DocumentBuilder.ConfigText(new CollectorOutput { Collector = "netcli", Target = "192.0.2.2", Data = new JsonObject { ["netcli"] = "x" } }));
        // Positivkontrolle
        Assert.Equal("hostname ZZZQA-SW1\n", DocumentBuilder.ConfigText(NetCli("hostname ZZZQA-SW1\n")));
    }

    private string RunWith(params CollectorOutput[] outputs)
    {
        using var store = RunStore.Create(_dir, "ZZZ QA Kunde", At);
        store.WriteJson("run.json", new RunInfo("ZZZ QA Kunde", At));
        foreach (var o in outputs) store.WriteRaw(o);
        return store.Directory;
    }

    [Theory]
    [MemberData(nameof(NoTextConfigs))]
    public void ReportWriter_skips_a_config_that_is_not_text(string kind)
    {
        var run = RunWith(NetCli(NoText(kind)));
        var files = ReportWriter.WriteAll(run, "ZZZ QA Kunde", At);
        Assert.True(File.Exists(files.Html));
        var configs = Path.Combine(run, DocumentBuilder.ConfigFolder);
        Assert.True(!Directory.Exists(configs) || !Directory.EnumerateFiles(configs).Any());
    }

    [Fact]
    public void ReportWriter_writes_a_config_that_is_text()
    {
        var run = RunWith(NetCli("hostname ZZZQA-SW1\n"));
        ReportWriter.WriteAll(run, "ZZZ QA Kunde", At);
        var file = Assert.Single(Directory.EnumerateFiles(Path.Combine(run, DocumentBuilder.ConfigFolder)));
        Assert.Contains("hostname ZZZQA-SW1", File.ReadAllText(file), StringComparison.Ordinal);
    }

    private static RunData Side(string folder, DateTimeOffset start, CollectorOutput o) =>
        new(new RunSide(folder, "ZZZ QA Kunde", start, ["192.0.2.0/24"], []), [o], [new Target { Address = o.Target }]);

    [Theory]
    [MemberData(nameof(NoTextConfigs))]
    public void RunComparer_does_not_throw_on_a_config_that_is_not_text(string kind)
    {
        var ct = TestContext.Current.CancellationToken;
        var old = Side("2026-07-01_090000", At.AddDays(-13), NetCli(NoText(kind)));
        var @new = Side("2026-07-14_100000", At, NetCli(NoText(kind)));
        RunComparer.Compare(old, @new, ct: ct);
        // Halb Text, halb nicht: auch kein Wurf.
        RunComparer.Compare(Side("2026-07-01_090000", At.AddDays(-13), NetCli("hostname ZZZQA-SW1\n")), @new, ct: ct);
        RunComparer.Compare(old, Side("2026-07-14_100000", At, NetCli("hostname ZZZQA-SW1\n")), ct: ct);
    }

    [Fact]
    public void RunComparer_still_compares_config_text()
    {
        var ct = TestContext.Current.CancellationToken;
        var old = Side("2026-07-01_090000", At.AddDays(-13), NetCli("hostname ZZZQA-SW1\nvlan 10\n"));
        var same = RunComparer.Compare(old, Side("2026-07-14_100000", At, NetCli("hostname ZZZQA-SW1\nvlan 10\n")), ct: ct);
        var changed = RunComparer.Compare(old, Side("2026-07-14_100000", At, NetCli("hostname ZZZQA-SW1\nvlan 20\n")), ct: ct);
        Assert.True(changed.ChangeCount > same.ChangeCount, $"geändert {changed.ChangeCount}, gleich {same.ChangeCount}");
    }

    // ---------- Obj: nur Objekte ----------

    [Fact]
    public void Obj_returns_only_objects()
    {
        Assert.IsType<JsonObject>(Fmt.Obj(Obj, "o"));
        Assert.Null(Fmt.Obj(Obj, "a"));
        Assert.Null(Fmt.Obj(Obj, "s"));
        Assert.Null(Fmt.Obj(Obj, "fehlt"));
        Assert.Null(Fmt.Obj(new JsonArray(1), "o"));
        Assert.Null(Fmt.Obj(null, "o"));
    }

    private static string? KeyValue(DocumentModel doc, string key) =>
        doc.Sections.SelectMany(AllSections).SelectMany(s => s.Blocks.OfType<TableBlock>().Where(t => t.IsKeyValue))
            .SelectMany(t => t.Rows).FirstOrDefault(r => r.Count == 2 && r[0] == key)?[1];

    private static IEnumerable<Section> AllSections(Section s) => new[] { s }.Concat(s.Subsections.SelectMany(AllSections));

    [Fact]
    public void Smb_server_as_list_is_not_determined_instead_of_off()
    {
        var o = Windows();
        o.Data["smbServer"] = new JsonArray(new JsonObject { ["EnableSMB1Protocol"] = true });
        Assert.Equal("nicht ermittelt", KeyValue(Build(o), "SMB1 (Server)"));

        // Gegenproben: als Objekt „aktiv“ bzw. „aus“.
        Assert.Equal("aktiv", KeyValue(Build(Windows()), "SMB1 (Server)"));
        var off = Windows();
        off.Data["smbServer"] = new JsonObject { ["EnableSMB1Protocol"] = false };
        Assert.Equal("aus", KeyValue(Build(off), "SMB1 (Server)"));
    }

    [Fact]
    public void Defender_as_list_is_unknown_instead_of_inactive()
    {
        var o = Windows();
        o.Data["antivirus"] = new JsonObject { ["defender"] = new JsonArray(new JsonObject { ["AntivirusEnabled"] = true }) };
        Assert.Equal("unbekannt", KeyValue(Build(o), "Virenschutz"));
        Assert.Null(DocumentBuilder.ActiveDefender(o.Data["antivirus"]));

        // Gegenprobe: als Objekt aktiv.
        Assert.Equal("Microsoft Defender (aktiv)", KeyValue(Build(Windows()), "Virenschutz"));
        Assert.NotNull(DocumentBuilder.ActiveDefender(Windows().Data["antivirus"]));
    }

    // ---------- Ausgeblendete Geräte bei unerwarteten Rohdaten ----------

    public static TheoryData<string> BrokenCollectors => new() { "linux-liste", "snmp-zahl", "windows-os-liste", "ad-dc-text" };

    private static CollectorOutput Broken(string kind) => kind switch
    {
        "linux-liste" => new CollectorOutput { Collector = "linux", Target = "192.0.2.40", CollectedAt = At, Data = new JsonObject { ["linux"] = new JsonArray() } },
        "snmp-zahl" => new CollectorOutput { Collector = "snmp", Target = "192.0.2.41", CollectedAt = At, Data = new JsonObject { ["snmp"] = 1 } },
        "windows-os-liste" => new CollectorOutput { Collector = "windows", Target = "192.0.2.42", CollectedAt = At, Data = new JsonObject { ["os"] = new JsonArray(1) } },
        _ => new CollectorOutput { Collector = "activedirectory", Target = "192.0.2.43", CollectedAt = At, Data = new JsonObject { ["dc"] = "x" } },
    };

    private static CustomerRedaction HidingRedaction() => new()
    {
        Customer = "ZZZ QA Kunde",
        HiddenDevices = [new HiddenDevice { Label = "ZZZ QA ausgeblendet", Serials = ["ZZZQA-SN-2"], Names = ["zzzqa-srv02"] }],
    };

    [Theory]
    [MemberData(nameof(BrokenCollectors))]
    public void Unexpected_raw_data_with_a_redaction_does_not_throw(string kind)
    {
        var hidden = Windows("192.0.2.20", "zzzqa-srv02");
        ((JsonObject)hidden.Data["bios"]!)["SerialNumber"] = "ZZZQA-SN-2";
        var outputs = new[] { Windows(), hidden, Broken(kind) };
        var targets = outputs.Select(o => new Target { Address = o.Target }).ToList();
        var redaction = HidingRedaction();

        var doc = DocumentBuilder.Build("ZZZ QA Kunde", outputs, At, targets, redaction: new RedactionInput(redaction));
        var windows = Assert.Single(doc.Sections, s => s.Id == DocumentBuilder.Chapters.Windows);
        Assert.DoesNotContain(AllSections(windows), s => s.Title.Contains("zzzqa-srv02", StringComparison.OrdinalIgnoreCase)); // ausgeblendet wirkt weiter
        Assert.Contains(AllSections(windows), s => s.Title.Contains("zzzqa-srv01", StringComparison.OrdinalIgnoreCase));
        DocumentRedaction.HideDevices(redaction, targets, outputs);

        var run = RunWith(outputs);
        ReportWriter.WriteAll(run, "ZZZ QA Kunde", At, redaction: new RedactionInput(redaction));

        // Vergleich: Die Kopie der Redaktion im neueren Lauf blendet auf beiden Seiten aus.
        var ct = TestContext.Current.CancellationToken;
        RunComparer.Compare(new RunData(new RunSide("alt", "ZZZ QA Kunde", At.AddDays(-7), ["192.0.2.0/24"], []), outputs, targets),
            new RunData(new RunSide("neu", "ZZZ QA Kunde", At, ["192.0.2.0/24"], []), outputs, targets), ct: ct);
        var older = RunWithStart(At.AddDays(-7), outputs);
        CustomerRedactions.WriteCopy(run, redaction, null);
        CompareWriter.Write(older, run, ct);

        // Gegenprobe ohne Redaktion: das ausgeblendete Gerät erscheint.
        var plain = DocumentBuilder.Build("ZZZ QA Kunde", outputs, At, targets);
        Assert.Contains(AllSections(Assert.Single(plain.Sections, s => s.Id == DocumentBuilder.Chapters.Windows)),
            s => s.Title.Contains("zzzqa-srv02", StringComparison.OrdinalIgnoreCase));
    }

    private string RunWithStart(DateTimeOffset start, params CollectorOutput[] outputs)
    {
        using var store = RunStore.Create(_dir, "ZZZ QA Kunde", start);
        store.WriteJson("run.json", new RunInfo("ZZZ QA Kunde", start));
        store.WriteJson("targets.json", outputs.Select(o => new Target { Address = o.Target }).ToArray());
        foreach (var o in outputs) store.WriteRaw(o);
        return store.Directory;
    }
}
