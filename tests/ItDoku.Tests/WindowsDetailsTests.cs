using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;
using ItDoku.Collectors.Engine;
using ItDoku.Collectors.Windows;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Core.Scope;
using ItDoku.Report;
using ItDoku.Transports;
using ItDoku.Transports.Windows;

namespace ItDoku.Tests;

/// <summary>
/// Etappe 1a mit Beispieldaten (anonymisiert, „ZZZ QA“). Echte Hyper-V-, DNS-, SQL- und CA-Server
/// gibt es auf dem Entwicklungsrechner nicht; die Attrappe prüft jede Abfrage wie SafeCim.
/// </summary>
public sealed class WindowsDetailsTests
{
    /// <summary>CIM-Attrappe: Antworten je (Namespace, Klasse); Registry als Pfad → Werte.</summary>
    internal sealed class FakeCim : ICimReader
    {
        public string Computer => "zzzqa-srv01";
        public List<(string Ns, string Class, IReadOnlyList<IReadOnlyDictionary<string, object?>> Rows)> Answers { get; } = [];
        public Dictionary<string, Exception> Failures { get; } = new(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, Dictionary<string, object>> Registry { get; } = new(StringComparer.OrdinalIgnoreCase);
        public List<(string Ns, string Wql)> Queries { get; } = [];
        public List<string> Methods { get; } = [];
        /// <summary>Feste Rückgabewerte je Registry-Schlüssel (z. B. 5 = Zugriff verweigert, null = ohne Rückgabewert).</summary>
        public Dictionary<string, object?> ReturnCodes { get; } = new(StringComparer.OrdinalIgnoreCase);
        /// <summary>Abfragen, deren WQL diesen Teiltext enthält, scheitern (gezielter als <see cref="Failures"/> je Klasse).</summary>
        public Dictionary<string, Exception> FailWhen { get; } = new(StringComparer.Ordinal);

        public void Answer(string ns, string cls, params Dictionary<string, object?>[] rows) =>
            Answers.Add((ns, cls, rows.Select(r => (IReadOnlyDictionary<string, object?>)new Dictionary<string, object?>(r, StringComparer.OrdinalIgnoreCase)).ToArray()));

        public void Key(string path, params (string Name, object Value)[] values)
        {
            var dict = Registry.TryGetValue(path, out var existing) ? existing : Registry[path] = new(StringComparer.OrdinalIgnoreCase);
            foreach (var (n, v) in values) dict[n] = v;
        }

        public IReadOnlyList<IReadOnlyDictionary<string, object?>> Query(string cimNamespace, string wql)
        {
            SafeCim.ValidateQuery(wql); // dieselbe Prüfung wie im echten Transport
            Queries.Add((cimNamespace, wql));
            var cls = System.Text.RegularExpressions.Regex.Match(wql, @"\bFROM\s+(\w+)", System.Text.RegularExpressions.RegexOptions.IgnoreCase).Groups[1].Value;
            if (Failures.TryGetValue(cls, out var failure)) throw failure;
            foreach (var (part, error) in FailWhen)
                if (wql.Contains(part, StringComparison.Ordinal)) throw error;
            // Gleichheitsbedingungen (Name = 'x', RecordNumber = 5) wie WMI auswerten; Bedingungen auf Felder,
            // die die Beispielzeile nicht hat (z. B. EventType), gelten als erfüllt.
            var conditions = System.Text.RegularExpressions.Regex.Matches(wql, @"\b(\w+)\s*=\s*(?:'((?:[^'\\]|\\.)*)'|(\d+))")
                .Select(m => (Field: m.Groups[1].Value, Value: m.Groups[2].Success ? m.Groups[2].Value.Replace(@"\'", "'") : m.Groups[3].Value))
                .ToArray();
            return Answers.Where(a => string.Equals(a.Ns, cimNamespace, StringComparison.OrdinalIgnoreCase) && string.Equals(a.Class, cls, StringComparison.OrdinalIgnoreCase))
                .SelectMany(a => a.Rows)
                .Where(r => conditions.All(c => !r.TryGetValue(c.Field, out var v) || string.Equals(Convert.ToString(v, System.Globalization.CultureInfo.InvariantCulture), c.Value, StringComparison.OrdinalIgnoreCase)))
                .ToArray();
        }

        public IReadOnlyDictionary<string, object?> InvokeReadMethod(string cimNamespace, string className, string methodName, IReadOnlyDictionary<string, object> parameters)
        {
            SafeCim.ValidateMethod(className, methodName, parameters); // dieselbe Prüfung wie im echten Transport
            Methods.Add($"{methodName} {parameters["sSubKeyName"]}");
            var key = (string)parameters["sSubKeyName"];
            var value = parameters.TryGetValue("sValueName", out var v) ? (string)v : null;
            // Fester Rückgabewert je Schlüssel oder je „Schlüssel|Wert“
            if (ReturnCodes.TryGetValue(key, out var rc) || value is not null && ReturnCodes.TryGetValue($"{key}|{value}", out rc))
                return new Dictionary<string, object?> { ["ReturnValue"] = rc };
            var exists = Registry.ContainsKey(key) || Registry.Keys.Any(k => k.StartsWith(key + @"\", StringComparison.OrdinalIgnoreCase));
            var result = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase) { ["ReturnValue"] = exists ? 0u : 2u };
            if (!exists) return result;
            switch (methodName)
            {
                case "EnumKey":
                    result["sNames"] = Registry.Keys.Where(k => k.StartsWith(key + @"\", StringComparison.OrdinalIgnoreCase))
                        .Select(k => k[(key.Length + 1)..].Split('\\')[0]).Distinct(StringComparer.OrdinalIgnoreCase).Cast<object?>().ToArray();
                    break;
                case "EnumValues":
                    result["sNames"] = Registry.TryGetValue(key, out var vals) ? vals.Keys.Cast<object?>().ToArray() : Array.Empty<object?>();
                    break;
                default:
                    if (Registry.TryGetValue(key, out var values) && value is not null && values.TryGetValue(value, out var found))
                        result[methodName is "GetStringValue" or "GetMultiStringValue" or "GetExpandedStringValue" ? "sValue" : "uValue"] = found;
                    else
                        result["ReturnValue"] = 1u; // Wert fehlt
                    break;
            }
            return result;
        }
    }

    internal static Dictionary<string, object?> Row(params (string Key, object? Value)[] values) =>
        values.ToDictionary(v => v.Key, v => v.Value, StringComparer.OrdinalIgnoreCase);

    // ---------- Geplante Aufgaben ----------

    [Fact]
    public void Scheduled_tasks_skip_windows_tasks_and_keep_arguments_unchanged()
    {
        // Entscheidung: keine Maskierung, stattdessen ein Hinweis im Dokument (siehe Document_shows_new_sections).
        var cim = new FakeCim();
        const string ns = @"root\Microsoft\Windows\TaskScheduler";
        cim.Answer(ns, "MSFT_ScheduledTask",
            Row(("TaskPath", @"\Microsoft\Windows\Defrag\"), ("TaskName", "ScheduledDefrag"), ("State", 3u)),
            Row(("TaskPath", @"\"), ("TaskName", "ZZZ QA Sicherung"), ("State", 3u),
                ("Principal", new Dictionary<string, object?> { ["UserId"] = @"ZZZQA\svc-backup", ["RunLevel"] = 1u, ["LogonType"] = 1u }),
                ("Actions", new object?[] { new Dictionary<string, object?> { ["Execute"] = "powershell.exe", ["Arguments"] = "-File sich.ps1 -Password Geheim123" } })),
            Row(("TaskPath", @"\ZZZ QA\"), ("TaskName", "Anmeldung"), ("State", 1u),
                ("Principal", new Dictionary<string, object?> { ["GroupId"] = "Benutzer" }),
                ("Actions", new object?[] { new Dictionary<string, object?> { ["ClassId"] = "{11111111-2222-3333-4444-555555555555}" } })));

        var tasks = WindowsDetails.ReadScheduledTasks(cim);

        Assert.Equal(2, tasks.Count); // ohne die Windows-Aufgabe
        var task = tasks.Single(t => (string?)t!["name"] == "ZZZ QA Sicherung")!;
        Assert.Equal(@"ZZZQA\svc-backup", (string?)task["user"]);
        Assert.Equal(1m, (decimal)task["logonType"]!);
        Assert.Equal("-File sich.ps1 -Password Geheim123", (string?)task["actions"]![0]!["arguments"]);
        var group = tasks.Single(t => (string?)t!["name"] == "Anmeldung")!;
        Assert.Equal("Benutzer", (string?)group["user"]); // Gruppe statt Konto
        Assert.Equal("{11111111-2222-3333-4444-555555555555}", (string?)group["actions"]![0]!["classId"]);
    }

    // ---------- Zertifikate ----------

    private static byte[] CreateCertificate(string cn, DateTimeOffset notAfter, params string[] dnsNames)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest($"CN={cn}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        if (dnsNames.Length > 0)
        {
            var san = new SubjectAlternativeNameBuilder();
            foreach (var n in dnsNames) san.AddDnsName(n);
            request.CertificateExtensions.Add(san.Build());
        }
        using var cert = request.CreateSelfSigned(notAfter.AddYears(-1), notAfter);
        return cert.Export(X509ContentType.Cert);
    }

    /// <summary>Registry-Blob wie Windows ihn schreibt: vor dem Zertifikat stehen andere Eigenschaften.</summary>
    private static byte[] Blob(byte[] der)
    {
        var parts = new List<byte>();
        void Prop(uint id, byte[] data)
        {
            parts.AddRange(BitConverter.GetBytes(id));
            parts.AddRange(BitConverter.GetBytes(1u));
            parts.AddRange(BitConverter.GetBytes((uint)data.Length));
            parts.AddRange(data);
        }
        Prop(0x03, new byte[20]); // SHA1-Hash
        Prop(0x0B, Encoding.Unicode.GetBytes("Anzeigename\0"));
        Prop(0x20, der);
        return [.. parts];
    }

    private const string MyStore = @"SOFTWARE\Microsoft\SystemCertificates\MY\Certificates";

    [Fact]
    public void Certificates_are_read_from_registry_blobs()
    {
        var cim = new FakeCim();
        var notAfter = new DateTimeOffset(2027, 3, 1, 0, 0, 0, TimeSpan.Zero);
        cim.Key($@"{MyStore}\AAAA", ("Blob", Blob(CreateCertificate("zzzqa-srv01.zzzqa.local", notAfter, "zzzqa-srv01.zzzqa.local", "zzzqa-srv01"))));
        cim.Key($@"{MyStore}\BBBB", ("Blob", new byte[] { 1, 2, 3 })); // beschädigt

        var certs = WindowsDetails.ReadCertificates(cim);

        Assert.Equal(2, certs.Count);
        var good = certs.Single(c => c!["subject"] is not null)!;
        Assert.Equal("CN=zzzqa-srv01.zzzqa.local", (string?)good["subject"]);
        Assert.Equal(notAfter, good["notAfter"]!.GetValue<DateTimeOffset>());
        Assert.Equal(["zzzqa-srv01.zzzqa.local", "zzzqa-srv01"], good["dnsNames"]!.AsArray().Select(n => (string?)n));
        Assert.True((bool?)good["selfSigned"]);
        Assert.Equal("MY", (string?)good["store"]);
        Assert.Equal("nicht auswertbar", (string?)certs.Single(c => c!["error"] is not null)!["error"]);
    }

    [Fact]
    public void Missing_certificate_stores_are_not_an_error()
    {
        Assert.Empty(WindowsDetails.ReadCertificates(new FakeCim()));
    }

    [Fact]
    public void Broken_certificate_value_does_not_hide_the_others()
    {
        var cim = new FakeCim();
        var notAfter = new DateTimeOffset(2027, 3, 1, 0, 0, 0, TimeSpan.Zero);
        cim.Key($@"{MyStore}\AAAA", ("Blob", Blob(CreateCertificate("gut.zzzqa.local", notAfter))));
        cim.Key($@"{MyStore}\BBBB", ("Blob", new object?[] { 1, 2, 300 })); // kein Byte: Überlauf
        cim.ReturnCodes[$@"{MyStore}\CCCC"] = 5u; // Zugriff verweigert
        cim.Key($@"{MyStore}\CCCC", ("Blob", Array.Empty<byte>()));

        var certs = WindowsDetails.ReadCertificates(cim);

        Assert.Equal(3, certs.Count);
        Assert.Single(certs, c => (string?)c!["subject"] == "CN=gut.zzzqa.local");
        Assert.Equal(2, certs.Count(c => (string?)c!["error"] == "nicht auswertbar"));
    }

    [Fact]
    public void Certificate_stores_are_capped()
    {
        var cim = new FakeCim();
        for (var i = 0; i < WindowsDetails.MaxCertificatesPerStore + 3; i++)
            cim.Key($@"{MyStore}\{i:X40}", ("Blob", new byte[] { 0 }));

        var certs = WindowsDetails.ReadCertificates(cim);

        Assert.Equal(WindowsDetails.MaxCertificatesPerStore + 1, certs.Count);
        Assert.StartsWith("3 weitere Zertifikate nicht ausgewertet", (string?)certs[^1]!["error"]);
        // Gegenprobe: nicht mehr Registry-Abfragen als die Obergrenze erlaubt
        Assert.Equal(WindowsDetails.MaxCertificatesPerStore, cim.Methods.Count(m => m.StartsWith("GetBinaryValue", StringComparison.Ordinal)));
    }

    // ---------- Registry-Rückgabewerte ----------

    [Fact]
    public void Registry_errors_other_than_missing_are_reported()
    {
        var cim = new FakeCim();
        const string key = @"SOFTWARE\ZZZ QA";
        cim.Key(key, ("Wert", "x"));
        Assert.Equal("x", CimRegistry.String(cim, key, "Wert"));
        Assert.Null(CimRegistry.String(cim, key, "Fehlt")); // Wert fehlt (1)
        Assert.Null(CimRegistry.String(cim, @"SOFTWARE\Gibt es nicht", "Wert")); // Schlüssel fehlt (2)

        cim.ReturnCodes[key] = 5u; // Zugriff verweigert
        Assert.Throws<InvalidOperationException>(() => CimRegistry.String(cim, key, "Wert"));
        Assert.Throws<InvalidOperationException>(() => CimRegistry.Dword(cim, key, "Wert"));
        Assert.Throws<InvalidOperationException>(() => CimRegistry.SubKeys(cim, key));
        cim.ReturnCodes[key] = null; // Antwort ohne Rückgabewert
        Assert.Throws<InvalidOperationException>(() => CimRegistry.String(cim, key, "Wert"));
    }

    [Fact]
    public void Truncated_blob_is_rejected()
    {
        var der = CreateCertificate("x", DateTimeOffset.UtcNow.AddDays(30));
        var blob = Blob(der);
        Assert.NotNull(WindowsDetails.CertificateFromBlob(blob));
        Assert.Null(WindowsDetails.CertificateFromBlob(blob[..^10])); // Längenangabe zeigt über das Ende
    }

    // ---------- Ereignisse ----------

    [Fact]
    public void Events_are_grouped_capped_and_limited_to_seven_days()
    {
        var cim = new FakeCim();
        var now = new DateTimeOffset(2026, 11, 28, 12, 0, 0, TimeSpan.Zero);
        var record = 100;
        Dictionary<string, object?> Event(string log, string source, uint id, DateTimeOffset time, string message) =>
            Row(("Logfile", log), ("SourceName", source), ("EventCode", id), ("TimeGenerated", time.UtcDateTime), ("RecordNumber", (uint)record++), ("Message", message));
        var longMessage = "Anfang " + new string('x', 5000) + " Ende";
        var rows = new List<Dictionary<string, object?>>
        {
            Event("System", "Disk", 7, now.AddDays(-1), "neu\r\n  zweite   Zeile"),
            Event("System", "Disk", 7, now.AddDays(-3), "alt"), // älter, kommt aber später: die jüngste zählt
            Event("Application", "ZZZ QA App", 1000, now.AddHours(-2), longMessage),
        };
        // Mehr Gruppen als die Obergrenze, je einmal
        for (var i = 0; i < WindowsDetails.MaxEventGroups + 5; i++)
            rows.Add(Event("System", $"Quelle{i}", 1, now.AddHours(-i), "kurz"));
        cim.Answer(@"root\cimv2", "Win32_NTLogEvent", rows.ToArray());

        var events = WindowsDetails.ReadEvents(cim, now);

        Assert.Equal(rows.Count, (int)events["total"]!);
        Assert.Equal(WindowsDetails.MaxEventGroups + 7, (int)events["groupCount"]!);
        var groups = events["groups"]!.AsArray();
        Assert.Equal(WindowsDetails.MaxEventGroups, groups.Count);
        var disk = groups.First(g => (string?)g!["source"] == "Disk")!;
        Assert.Equal(2, (int)disk["count"]!);
        Assert.Equal("System", (string?)disk["log"]);
        Assert.Equal("neu\r\n  zweite   Zeile", (string?)disk["message"]); // jüngste Meldung, unverändert
        Assert.Equal(now.AddDays(-3), disk["first"]!.GetValue<DateTimeOffset>());
        // Entscheidung „nichts kürzen“: die lange Meldung steht vollständig in den Rohdaten
        Assert.Equal(longMessage, (string?)groups.First(g => (string?)g!["source"] == "ZZZ QA App")!["message"]);

        // Zählabfrage: nur Fehler, ab genau sieben Tagen vor „jetzt“ (UTC), ohne Meldungstext
        var counting = cim.Queries.Where(q => q.Wql.Contains("TimeGenerated >=")).ToList();
        Assert.Equal(2, counting.Count);
        Assert.All(counting, q =>
        {
            Assert.Contains("EventType = 1", q.Wql);
            Assert.Contains("TimeGenerated >= '20261121120000.000000+000'", q.Wql);
            Assert.DoesNotContain("Message", q.Wql);
        });
        // Meldungen nur für die aufgeführten Gruppen, je eine Abfrage über die Datensatznummer
        var messages = cim.Queries.Where(q => q.Wql.Contains("RecordNumber =")).ToList();
        Assert.Equal(WindowsDetails.MaxEventGroups, messages.Count);
        Assert.Contains(messages, q => q.Wql.Contains("Logfile = 'System' AND RecordNumber = 100"));
    }

    [Fact]
    public void Missing_event_message_keeps_the_counts()
    {
        var cim = new FakeCim();
        var now = new DateTimeOffset(2026, 11, 28, 12, 0, 0, TimeSpan.Zero);
        cim.Answer(@"root\cimv2", "Win32_NTLogEvent",
            Row(("Logfile", "System"), ("SourceName", "Disk"), ("EventCode", 7u), ("TimeGenerated", now.AddDays(-1).UtcDateTime), ("RecordNumber", 1u)));
        // Die Zeile hat kein Message-Feld (inzwischen überschrieben o. Ä.): der Text fehlt, die Gruppe bleibt
        var events = WindowsDetails.ReadEvents(cim, now);
        var group = Assert.Single(events["groups"]!.AsArray())!;
        Assert.Equal(1, (int)group["count"]!);
        Assert.Null(group["message"]);
        Assert.Null(events["messageError"]);
    }

    [Fact]
    public void Message_queries_stop_after_the_first_failure()
    {
        var cim = new FakeCim();
        var now = new DateTimeOffset(2026, 11, 28, 12, 0, 0, TimeSpan.Zero);
        cim.Answer(@"root\cimv2", "Win32_NTLogEvent", Enumerable.Range(0, 10).Select(i =>
            Row(("Logfile", "System"), ("SourceName", $"Quelle{i}"), ("EventCode", 1u), ("TimeGenerated", now.AddHours(-i).UtcDateTime), ("RecordNumber", (uint)i), ("Message", "x"))).ToArray());
        cim.FailWhen["RecordNumber ="] = new TimeoutException("Zeitüberschreitung");

        var events = WindowsDetails.ReadEvents(cim, now);

        Assert.Equal(10, (int)events["total"]!); // Zählung vollständig
        Assert.Equal("Zeitüberschreitung", (string?)events["messageError"]);
        Assert.Single(cim.Queries, q => q.Wql.Contains("RecordNumber =")); // nur ein Versuch
        // Gegenprobe ohne Fehler: je Gruppe eine Abfrage
        cim.FailWhen.Clear();
        cim.Queries.Clear();
        WindowsDetails.ReadEvents(cim, now);
        Assert.Equal(10, cim.Queries.Count(q => q.Wql.Contains("RecordNumber =")));
    }

    [Fact]
    public void Events_without_time_or_record_number_are_still_counted()
    {
        var cim = new FakeCim();
        var now = new DateTimeOffset(2026, 11, 28, 12, 0, 0, TimeSpan.Zero);
        cim.Answer(@"root\cimv2", "Win32_NTLogEvent",
            Row(("Logfile", "System"), ("SourceName", "Disk"), ("EventCode", 7u), ("TimeGenerated", now.AddDays(-1).UtcDateTime), ("RecordNumber", 5u), ("Message", "jung")),
            Row(("Logfile", "System"), ("SourceName", "Disk"), ("EventCode", 7u), ("TimeGenerated", DateTime.MinValue)), // ohne Zeit, ohne Nummer
            Row(("Logfile", "System"), ("SourceName", "Disk"), ("EventCode", 7u), ("TimeGenerated", now.AddDays(-2).UtcDateTime), ("RecordNumber", 3u), ("Message", "alt")));

        var group = Assert.Single(WindowsDetails.ReadEvents(cim, now)["groups"]!.AsArray())!;

        Assert.Equal(3, (int)group["count"]!);
        Assert.Equal(now.AddDays(-1), group["last"]!.GetValue<DateTimeOffset>()); // springt durch ältere Zeilen nicht zurück
        Assert.Equal(now.AddDays(-2), group["first"]!.GetValue<DateTimeOffset>());
        Assert.Equal("jung", (string?)group["message"]);
    }

    [Fact]
    public void Missing_cim_times_become_null()
    {
        Assert.Null(JsonConvert.ToTime(DateTime.MinValue));
        Assert.Null(JsonConvert.ToTime(DateTimeOffset.MinValue));
        Assert.Null(JsonConvert.ToTime(null));
        Assert.Null(JsonConvert.ToNode(DateTime.MinValue));
        // Positivkontrolle
        var t = new DateTime(2026, 11, 28, 12, 0, 0, DateTimeKind.Utc);
        Assert.Equal(new DateTimeOffset(t), JsonConvert.ToTime(t));
        Assert.Equal(new DateTimeOffset(t), JsonConvert.ToNode(t)!.GetValue<DateTimeOffset>());
    }

    // ---------- Software und Neustart (Registry-Fehler) ----------

    private const string Uninstall = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

    [Fact]
    public void Unreadable_software_entry_costs_only_itself()
    {
        var cim = new FakeCim();
        cim.Key($@"{Uninstall}\A", ("DisplayName", "ZZZ QA Programm A"), ("DisplayVersion", "1.0"));
        cim.Key($@"{Uninstall}\B", ("DisplayName", "ZZZ QA Programm B"));
        cim.ReturnCodes[$@"{Uninstall}\B"] = 5u; // Zugriff verweigert
        cim.Key($@"{Uninstall}\C", ("DisplayName", "ZZZ QA Programm C"));
        cim.ReturnCodes[$@"{Uninstall}\C|DisplayVersion"] = 0x80041005u; // Wert mit falschem Typ
        var warnings = new List<string>();

        var software = WindowsCollector.ReadSoftware(cim, warnings);

        Assert.Equal(["ZZZ QA Programm A", "ZZZ QA Programm C"], software.Select(s => (string?)s!["name"]));
        Assert.Null(software[1]!["version"]);
        Assert.Equal(["Installierte Software: 1 Einträge nicht lesbar (Registry SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\B [DisplayName] nicht lesbar (Fehler 5))"], warnings);
    }

    [Fact]
    public void Unreadable_uninstall_root_is_an_error_not_an_empty_list()
    {
        var cim = new FakeCim();
        cim.ReturnCodes[Uninstall] = 5u;
        Assert.Throws<InvalidOperationException>(() => WindowsCollector.ReadSoftware(cim, new List<string>()));
        // Gegenprobe: fehlender Schlüssel ist kein Fehler
        Assert.Empty(WindowsCollector.ReadSoftware(new FakeCim(), new List<string>()));
    }

    [Fact]
    public void Pending_reboot_reports_access_denied_instead_of_no()
    {
        const string cbs = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending";
        var cim = new FakeCim();
        Assert.False((bool)WindowsCollector.ReadPendingReboot(cim)["pending"]!);

        cim.Key($@"{cbs}\x");
        Assert.True((bool)WindowsCollector.ReadPendingReboot(cim)["componentBasedServicing"]!); // Positivkontrolle

        cim.Key(@"SYSTEM\CurrentControlSet\Control\Session Manager", ("PendingFileRenameOperations", new object?[] { @"\??\C:\x.tmp", "" }));
        Assert.True((bool)WindowsCollector.ReadPendingReboot(cim)["pendingFileRename"]!);

        cim.ReturnCodes[cbs] = 5u;
        Assert.Throws<InvalidOperationException>(() => WindowsCollector.ReadPendingReboot(cim));
    }

    // ---------- Sicherheit ----------

    [Fact]
    public void Security_settings_record_only_explicit_tls_values()
    {
        var cim = new FakeCim();
        const string tls = @"SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols";
        cim.Key($@"{tls}\TLS 1.0\Server", ("Enabled", 0u), ("DisabledByDefault", 1u));
        cim.Key($@"{tls}\PCT 1.0\Client", ("Enabled", 1u)); // nicht in einer festen Liste: wird über die Aufzählung gefunden
        cim.Key($@"{tls}\TLS 1.2\Server"); // Schlüssel ohne Werte: Standard
        cim.Key(@"SYSTEM\CurrentControlSet\Control\Terminal Server", ("fDenyTSConnections", 0u));
        cim.Key(@"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp", ("UserAuthentication", 1u), ("PortNumber", 3389u));
        cim.Key(@"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services", ("fDenyTSConnections", 1u));
        cim.Key(@"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate", ("WUServer", "http://zzzqa-wsus:8530"));
        cim.Key(@"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU", ("UseWUServer", 1u));

        var schannel = WindowsDetails.ReadSchannel(cim);

        Assert.Equal(["PCT 1.0 Client", "TLS 1.0 Server"], schannel.Select(p => p.Key));
        Assert.Equal(0u, (uint)schannel["TLS 1.0 Server"]!["enabled"]!);
        Assert.Equal(1u, (uint)WindowsDetails.ReadRdp(cim)["policyDenyConnections"]!);
        Assert.Equal("http://zzzqa-wsus:8530", (string?)WindowsDetails.ReadUpdateSource(cim)["wsusServer"]);
    }

    [Fact]
    public async Task Unreadable_schannel_does_not_hide_rdp_or_update_source()
    {
        var cim = new FakeCim();
        const string tls = @"SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols";
        cim.Key($@"{tls}\TLS 1.0\Server", ("Enabled", 0u));
        cim.ReturnCodes[tls] = 5u; // Zugriff verweigert
        cim.Key(@"SYSTEM\CurrentControlSet\Control\Terminal Server", ("fDenyTSConnections", 0u));
        cim.Key(@"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate", ("WUServer", "http://zzzqa-wsus:8530"));
        var output = ServerWith();

        await WindowsCollector.ReadDetailsAsync(Context(output), cim, productType: 3, DateTimeOffset.Now);

        Assert.Equal(CollectStatus.Partial, output.Status);
        Assert.Contains(output.Warnings, w => w.StartsWith("TLS/SSL-Einstellungen lesen", StringComparison.Ordinal));
        var sec = output.Data["security"]!;
        Assert.Null(sec["schannel"]);
        Assert.Equal(0u, (uint)sec["rdp"]!["denyConnections"]!);
        Assert.Equal("http://zzzqa-wsus:8530", (string?)sec["updateSource"]!["wsusServer"]);

        // Dokument behauptet dann nicht „Standard des Betriebssystems“
        output.Data["os"] = new JsonObject { ["Caption"] = "Windows Server 2022" };
        var text = DocumentBuilder.Build("ZZZ QA Kunde", [output], DateTimeOffset.Now).Sections.SelectMany(Texts).ToList();
        Assert.DoesNotContain(text, t => t.StartsWith("TLS/SSL: keine ausdrücklichen", StringComparison.Ordinal));
        Assert.Contains("erlaubt", text); // RDP steht trotzdem drin
    }

    [Fact]
    public void Smb_and_bitlocker_are_skipped_without_namespace()
    {
        var cim = new FakeCim();
        Assert.Null(WindowsDetails.ReadSmbServer(cim));
        Assert.Null(WindowsDetails.ReadBitLocker(cim));
        Assert.DoesNotContain(cim.Queries, q => q.Wql.Contains("MSFT_SmbServerConfiguration") || q.Wql.Contains("Win32_EncryptableVolume"));

        // Gegenprobe: mit Namespace wird gelesen
        cim.Answer("root", "__NAMESPACE", Row(("Name", "Microsoft")), Row(("Name", "CIMV2")));
        cim.Answer(@"root\Microsoft", "__NAMESPACE", Row(("Name", "Windows")));
        cim.Answer(@"root\Microsoft\Windows", "__NAMESPACE", Row(("Name", "SMB")));
        cim.Answer(@"root\CIMV2", "__NAMESPACE", Row(("Name", "Security")));
        cim.Answer(@"root\CIMV2\Security", "__NAMESPACE", Row(("Name", "MicrosoftVolumeEncryption")));
        cim.Answer(@"root\Microsoft\Windows\SMB", "MSFT_SmbServerConfiguration", Row(("EnableSMB1Protocol", false), ("RequireSecuritySignature", true)));
        cim.Answer(@"root\CIMV2\Security\MicrosoftVolumeEncryption", "Win32_EncryptableVolume", Row(("DriveLetter", "C:"), ("ProtectionStatus", 1u)));
        Assert.True((bool?)WindowsDetails.ReadSmbServer(cim)!["RequireSecuritySignature"]);
        Assert.Equal("C:", (string?)WindowsDetails.ReadBitLocker(cim)![0]!["DriveLetter"]);
    }

    // ---------- Rollen ----------

    private static FakeCim RoleServer()
    {
        var cim = new FakeCim();
        cim.Answer(@"root\MicrosoftDNS", "MicrosoftDNS_Zone", Row(("Name", "zzzqa.local"), ("ZoneType", 1u), ("DsIntegrated", true), ("AllowUpdate", 2u)));
        cim.Answer(@"root\MicrosoftDNS", "MicrosoftDNS_Server", Row(("Forwarders", new object?[] { "192.0.2.53" })));
        const string sql = @"SOFTWARE\Microsoft\Microsoft SQL Server";
        cim.Key($@"{sql}\Instance Names\SQL", ("MSSQLSERVER", "MSSQL16.MSSQLSERVER"));
        cim.Key($@"{sql}\MSSQL16.MSSQLSERVER\Setup", ("Version", "16.0.1000.6"), ("Edition", "Standard Edition"), ("PatchLevel", "16.0.4135.4"));
        cim.Key(@"SYSTEM\CurrentControlSet\Services\CertSvc\Configuration", ("Active", "ZZZQA-CA"));
        cim.Key(@"SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\ZZZQA-CA", ("CAType", 0u));
        return cim;
    }

    private static CollectorOutput ServerWith(params string[] services)
    {
        var output = new CollectorOutput { Collector = "windows", Target = "zzzqa-srv01" };
        output.Data["services"] = new JsonArray(services.Select(s => (JsonNode?)new JsonObject { ["Name"] = s }).ToArray());
        return output;
    }

    [Fact]
    public async Task Role_details_are_read_only_for_present_services()
    {
        var cim = RoleServer();
        var output = ServerWith("DNS", "CertSvc", "DHCPServer", @"MSSQL$ZZZQA");

        await WindowsCollector.ReadDetailsAsync(Context(output), cim, productType: 3, DateTimeOffset.Now);

        var roles = output.Data["roles"]!;
        Assert.Equal("zzzqa.local", (string?)roles["dnsZones"]![0]!["Name"]);
        Assert.Equal("192.0.2.53", (string?)roles["dnsForwarders"]![0]);
        Assert.Equal("16.0.4135.4", (string?)roles["sqlInstances"]![0]!["patchLevel"]);
        Assert.Equal("ZZZQA-CA", (string?)roles["certificateAuthority"]!["name"]);
        Assert.Null(roles["wsus"]);
        Assert.Equal(["DHCP-Server"], roles["notCollected"]!.AsArray().Select(n => (string?)n));
        Assert.Contains(cim.Queries, q => q.Ns.Contains("MicrosoftDNS"));
        Assert.Contains(cim.Methods, m => m.Contains("Microsoft SQL Server", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Absent_roles_cause_no_queries()
    {
        // Ohne DNS- oder SQL-Dienst keine Abfrage (sonst Fehlhinweis „Ungültiger Namespace“ bzw. unnötige Registry-Zugriffe).
        var cim = RoleServer();
        var output = ServerWith("Spooler", "MSSQLFDLauncher"); // Volltextsuche allein ist keine Instanz

        await WindowsCollector.ReadDetailsAsync(Context(output), cim, productType: 3, DateTimeOffset.Now);

        Assert.DoesNotContain(cim.Queries, q => q.Ns.Contains("MicrosoftDNS"));
        Assert.DoesNotContain(cim.Methods, m => m.Contains("Microsoft SQL Server", StringComparison.Ordinal) || m.Contains("CertSvc", StringComparison.Ordinal));
        Assert.Null(output.Data["roles"]!["sqlInstances"]);
        Assert.Empty(output.Data["roles"]!["notCollected"]!.AsArray());
    }

    [Fact]
    public async Task Failing_role_does_not_hide_the_others()
    {
        var cim = RoleServer();
        cim.Failures["MicrosoftDNS_Zone"] = new InvalidOperationException("Zugriff verweigert");
        var output = ServerWith("DNS", "CertSvc", "MSSQLSERVER");

        await WindowsCollector.ReadDetailsAsync(Context(output), cim, productType: 3, DateTimeOffset.Now);

        Assert.Equal(CollectStatus.Partial, output.Status);
        Assert.Contains(output.Warnings, w => w.StartsWith("DNS-Server lesen: Zugriff verweigert", StringComparison.Ordinal));
        Assert.NotNull(output.Data["roles"]!["sqlInstances"]);
        Assert.NotNull(output.Data["roles"]!["certificateAuthority"]);
    }

    // ---------- Hyper-V ----------

    private const string Hv = @"root\virtualization\v2";
    private const string Vm1 = "11111111-1111-1111-1111-111111111111";
    private const string Vm2 = "22222222-2222-2222-2222-222222222222";
    private const string Snap = "33333333-3333-3333-3333-333333333333";
    private const string Switch = "44444444-4444-4444-4444-444444444444";
    private const string Recovery = "55555555-5555-5555-5555-555555555555";

    private static FakeCim HyperVHost()
    {
        var cim = new FakeCim();
        cim.Answer("root", "__NAMESPACE", Row(("Name", "virtualization")));
        cim.Answer(@"root\virtualization", "__NAMESPACE", Row(("Name", "v2")));
        var created = new DateTime(2026, 9, 1, 8, 0, 0, DateTimeKind.Utc);
        cim.Answer(Hv, "Msvm_VirtualSystemSettingData",
            Row(("InstanceID", $"Microsoft:{Vm1}"), ("VirtualSystemIdentifier", Vm1), ("VirtualSystemType", "Microsoft:Hyper-V:System:Realized"),
                ("ElementName", "ZZZQA-DC01"), ("VirtualSystemSubType", "Microsoft:Hyper-V:SubType:2"), ("Version", "10.0"),
                ("Notes", new object?[] { "ZZZ QA Domänencontroller\r\nAnsprechpartner: IT" })),
            Row(("InstanceID", $"Microsoft:{Recovery}"), ("VirtualSystemIdentifier", Vm2), ("VirtualSystemType", "Microsoft:Hyper-V:Snapshot:Recovery"),
                ("ElementName", "ZZZQA-APP01 - Backup"), ("CreationTime", new DateTime(2026, 11, 20, 22, 0, 0, DateTimeKind.Utc))),
            Row(("InstanceID", "Microsoft:Definition"), ("VirtualSystemType", "Microsoft:Hyper-V:System:Planned"), ("ElementName", "geplant")), // keine echte VM
            Row(("InstanceID", $"Microsoft:{Vm2}"), ("VirtualSystemIdentifier", Vm2), ("VirtualSystemType", "Microsoft:Hyper-V:System:Realized"),
                ("ElementName", "ZZZQA-APP01"), ("VirtualSystemSubType", "Microsoft:Hyper-V:SubType:1"), ("Version", "9.0")),
            Row(("InstanceID", $"Microsoft:{Snap}"), ("VirtualSystemIdentifier", Vm1), ("VirtualSystemType", "Microsoft:Hyper-V:Snapshot:Realized"),
                ("ElementName", "vor Update"), ("CreationTime", created)));
        cim.Answer(Hv, "Msvm_ComputerSystem",
            Row(("Name", "ZZZQA-HV01"), ("ElementName", "ZZZQA-HV01"), ("EnabledState", 2u)), // der Host selbst
            Row(("Name", Vm1), ("ElementName", "ZZZQA-DC01"), ("EnabledState", 2u)),
            Row(("Name", Vm2), ("ElementName", "ZZZQA-APP01"), ("EnabledState", 3u)));
        cim.Answer(Hv, "Msvm_ProcessorSettingData",
            Row(("InstanceID", $@"Microsoft:{Vm1}\b637f346-6a0e-4dec-af52-bd70cb80a21d\0"), ("VirtualQuantity", 4UL)),
            Row(("InstanceID", $@"Microsoft:{Snap}\b637f346-6a0e-4dec-af52-bd70cb80a21d\0"), ("VirtualQuantity", 2UL)), // Checkpoint, nicht die VM
            Row(("InstanceID", $@"Microsoft:{Vm2}\b637f346-6a0e-4dec-af52-bd70cb80a21d\0"), ("VirtualQuantity", 2UL)));
        cim.Answer(Hv, "Msvm_MemorySettingData",
            Row(("InstanceID", $@"Microsoft:{Vm1}\4764334d-e001-4176-82ee-5594ec9b530e"), ("VirtualQuantity", 8192UL), ("DynamicMemoryEnabled", false)),
            Row(("InstanceID", $@"Microsoft:{Vm2}\4764334d-e001-4176-82ee-5594ec9b530e"), ("VirtualQuantity", 4096UL), ("DynamicMemoryEnabled", true), ("Reservation", 2048UL), ("Limit", 16384UL)));
        cim.Answer(Hv, "Msvm_StorageAllocationSettingData",
            Row(("InstanceID", $@"Microsoft:{Vm1}\83F8638B\0\0\L"), ("HostResource", new object?[] { @"D:\VMs\ZZZQA-DC01\disk0.vhdx" }), ("ResourceSubType", "Microsoft:Hyper-V:Virtual Hard Disk")),
            Row(("InstanceID", $@"Microsoft:{Vm1}\83F8638B\1\0\L"), ("HostResource", new object?[] { @"D:\ISO\ZZZQA-Setup.iso" }), ("ResourceSubType", "Microsoft:Hyper-V:Virtual CD/DVD Disk")),
            Row(("InstanceID", $@"Microsoft:{Snap}\83F8638B\0\0\L"), ("HostResource", new object?[] { @"D:\VMs\ZZZQA-DC01\disk0_A1B2.avhdx" })));
        cim.Answer(Hv, "Msvm_EthernetPortAllocationSettingData",
            Row(("InstanceID", $@"Microsoft:{Vm1}\C3F5\0"), ("HostResource", new object?[]
            {
                $"\\\\ZZZQA-HV01\\root\\virtualization\\v2:Msvm_VirtualEthernetSwitch.CreationClassName=\"Msvm_VirtualEthernetSwitch\",Name=\"{Switch}\"",
            })));
        cim.Answer(Hv, "Msvm_EthernetSwitchPortVlanSettingData",
            Row(("InstanceID", $@"Microsoft:{Vm1}\C3F5\0\V"), ("OperationMode", 1u), ("AccessVlanId", 20u)));
        cim.Answer(Hv, "Msvm_HeartbeatComponent",
            Row(("SystemName", Vm1), ("EnabledState", 2u), ("OperationalStatus", new object?[] { (ushort)2 })));
        cim.Answer(Hv, "Msvm_VirtualEthernetSwitch", Row(("Name", Switch), ("ElementName", "LAN")));
        cim.Answer(Hv, "Msvm_VirtualSystemManagementServiceSettingData", Row(("DefaultVirtualHardDiskPath", @"D:\VMs")));
        return cim;
    }

    [Fact]
    public void HyperV_lists_vms_with_resources_and_checkpoints()
    {
        var cim = HyperVHost();
        Assert.True(HyperVReader.IsInstalled(cim));

        var hv = HyperVReader.Read(cim);

        var vms = hv["vms"]!.AsArray();
        Assert.Equal(["ZZZQA-APP01", "ZZZQA-DC01"], vms.Select(v => (string?)v!["name"])); // der Host ist keine VM
        var dc = vms.Single(v => (string?)v!["name"] == "ZZZQA-DC01")!;
        Assert.Equal(4m, (decimal)dc["vcpu"]!); // nicht die 2 aus dem Checkpoint
        Assert.Equal(2, (int)dc["generation"]!);
        Assert.Equal([@"D:\VMs\ZZZQA-DC01\disk0.vhdx"], dc["disks"]!.AsArray().Select(n => (string?)n)); // ohne ISO und ohne Checkpoint-Datei
        Assert.Equal([@"D:\ISO\ZZZQA-Setup.iso"], dc["mountedMedia"]!.AsArray().Select(n => (string?)n));
        Assert.Equal("ZZZ QA Domänencontroller\r\nAnsprechpartner: IT", (string?)dc["notes"]![0]); // unverändert
        Assert.Equal(["LAN"], dc["switches"]!.AsArray().Select(n => (string?)n));
        Assert.Equal(20m, (decimal)dc["vlans"]![0]!["AccessVlanId"]!);
        Assert.Equal("vor Update", (string?)dc["checkpoints"]![0]!["name"]);
        Assert.Equal("standard", (string?)dc["checkpoints"]![0]!["type"]);
        var app = vms.Single(v => (string?)v!["name"] == "ZZZQA-APP01")!;
        var recovery = Assert.Single(app["checkpoints"]!.AsArray())!;
        Assert.Equal("recovery", (string?)recovery["type"]); // von einer Sicherung liegengeblieben
        Assert.True((bool?)app["dynamicMemory"]);
        Assert.Null(app["heartbeat"]);
        Assert.Equal(["LAN"], hv["switches"]!.AsArray().Select(n => (string?)n));
    }

    [Theory]
    [InlineData(@"Microsoft:11111111-1111-1111-1111-111111111111\abc\0", "11111111-1111-1111-1111-111111111111")]
    [InlineData("Microsoft:11111111-1111-1111-1111-111111111111", "11111111-1111-1111-1111-111111111111")]
    [InlineData("Microsoft:Definition\\abc", "")]
    public void HyperV_owner_is_taken_from_instance_id(string instanceId, string expected)
    {
        Assert.Equal(expected, HyperVReader.Owner(instanceId));
    }

    // ---------- Zusammenspiel im Collector ----------

    private static CollectContext Context(CollectorOutput output) =>
        new(new Target { Address = "zzzqa-srv01" }, null,
            new TransportSettings(ScopePolicy.Parse(["192.0.2.0/24"]), new MemoryAuditSink()), output, _ => { });

    [Fact]
    public async Task Details_continue_after_a_failing_section_and_skip_absent_hyperv()
    {
        var cim = new FakeCim();
        cim.Failures["MSFT_ScheduledTask"] = new InvalidOperationException("Ungültiger Namespace");
        var output = new CollectorOutput { Collector = "windows", Target = "zzzqa-srv01" };
        output.Data["services"] = new JsonArray(new JsonObject { ["Name"] = "DNS" });

        await WindowsCollector.ReadDetailsAsync(Context(output), cim, productType: 3, DateTimeOffset.Now);

        Assert.Equal(CollectStatus.Partial, output.Status);
        Assert.Contains(output.Warnings, w => w.StartsWith("Geplante Aufgaben lesen", StringComparison.Ordinal));
        Assert.NotNull(output.Data["certificates"]);
        Assert.NotNull(output.Data["events"]);
        Assert.NotNull(output.Data["roles"]);
        Assert.Null(output.Data["hyperV"]); // kein Namespace: kein Abschnitt, kein Hinweis
        Assert.Single(output.Warnings);
    }

    [Fact]
    public async Task Role_details_are_not_read_on_client_windows()
    {
        var cim = new FakeCim();
        var output = new CollectorOutput { Collector = "windows", Target = "zzzqa-pc01" };
        output.Data["services"] = new JsonArray(new JsonObject { ["Name"] = "DNS" });
        await WindowsCollector.ReadDetailsAsync(Context(output), cim, productType: 1, DateTimeOffset.Now);
        Assert.Null(output.Data["roles"]);

        // Gegenprobe: Server
        await WindowsCollector.ReadDetailsAsync(Context(output), cim, productType: 3, DateTimeOffset.Now);
        Assert.NotNull(output.Data["roles"]);
    }

    [Fact]
    public async Task Readers_never_call_blocked_classes_or_write_methods()
    {
        // Die Attrappe prüft jede Abfrage wie SafeCim; ein Verstoß würde den Abschnitt nicht als Hinweis, sondern als Fehler beenden.
        var cim = HyperVHost();
        var output = new CollectorOutput { Collector = "windows", Target = "zzzqa-hv01" };
        output.Data["services"] = new JsonArray(new JsonObject { ["Name"] = "DNS" }, new JsonObject { ["Name"] = "CertSvc" },
            new JsonObject { ["Name"] = "WsusService" }, new JsonObject { ["Name"] = "MSSQLSERVER" });
        await WindowsCollector.ReadDetailsAsync(Context(output), cim, productType: 3, DateTimeOffset.Now);
        Assert.Equal(CollectStatus.Ok, output.Status);
        Assert.NotNull(output.Data["hyperV"]);
        Assert.All(cim.Queries, q => Assert.StartsWith("SELECT ", q.Wql, StringComparison.Ordinal));
        Assert.NotEmpty(cim.Methods);
        Assert.All(cim.Methods, m => Assert.Matches("^(Get|Enum)", m));
    }

    [Fact]
    public async Task Blocked_method_in_a_reader_fails_the_job_instead_of_becoming_a_warning()
    {
        // Gegenprobe zur Attrappe: Sie wendet die Sperren wirklich an, und eine Sperre wird nicht als Hinweis geschluckt.
        var cim = new FakeCim();
        var output = new CollectorOutput { Collector = "windows", Target = "zzzqa-srv01" };
        await Assert.ThrowsAsync<ReadOnlyViolationException>(() => Context(output).SectionAsync("Test",
            () => CimRegistry.Call(cim, "SetStringValue", @"SOFTWARE\ZZZ QA", "x")));
        await Assert.ThrowsAsync<ReadOnlyViolationException>(() => Context(output).SectionAsync("Test",
            () => CimRegistry.String(cim, @"SECURITY\Policy\Secrets", "x")));
        await Assert.ThrowsAsync<ReadOnlyViolationException>(() => Context(output).SectionAsync("Test",
            () => cim.Query(@"root\cimv2", "SELECT * FROM Win32_Product")));
        Assert.Empty(output.Warnings);
        Assert.Empty(cim.Methods); // gesperrt, bevor etwas „gesendet“ wurde
    }

    // ---------- Dokument ----------

    internal static IEnumerable<string> Texts(Section s) =>
        s.Blocks.SelectMany(b => b switch
        {
            ParagraphBlock p => [p.Text],
            TableBlock t => (t.Header ?? []).Concat(t.Rows.SelectMany(r => r)).Append(t.Caption ?? ""),
            _ => [],
        }).Append(s.Title).Concat(s.Subsections.SelectMany(Texts));

    [Fact]
    public async Task Document_shows_new_sections()
    {
        var cim = HyperVHost();
        var collected = new DateTimeOffset(2026, 11, 28, 12, 0, 0, TimeSpan.Zero);
        var output = new CollectorOutput { Collector = "windows", Target = "zzzqa-hv01", CollectedAt = collected };
        output.Data["os"] = new JsonObject { ["Caption"] = "Windows Server 2022" };
        output.Data["services"] = new JsonArray();
        cim.Key($@"{MyStore}\AAAA", ("Blob", Blob(CreateCertificate("abgelaufen.zzzqa.local", collected.AddDays(-3)))));
        cim.Key(@"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services", ("fDenyTSConnections", 1u));
        cim.Answer(@"root\Microsoft\Windows\TaskScheduler", "MSFT_ScheduledTask",
            Row(("TaskPath", @"\"), ("TaskName", "ZZZ QA Sicherung"), ("State", 3u),
                ("Actions", new object?[] { new Dictionary<string, object?> { ["Execute"] = "backup.exe", ["Arguments"] = "/pwd:Geheim123" } })));
        await WindowsCollector.ReadDetailsAsync(Context(output), cim, productType: 3, collected);

        var doc = DocumentBuilder.Build("ZZZ QA Kunde", [output], collected);
        var text = doc.Sections.SelectMany(Texts).ToList();

        Assert.Contains("Hyper-V", text);
        Assert.Contains("ZZZQA-DC01", text);
        Assert.Contains("vor Update", text);
        Assert.Contains("88", text); // Checkpoint vom 01.09. ist am 28.11. 88 Tage alt
        Assert.Contains("-3", text); // abgelaufenes Zertifikat
        Assert.Contains(text, t => t.Contains("per Gruppenrichtlinie"));
        Assert.Contains("LAN (VLAN 20)", text);
        Assert.Contains("8 GB", text);
        Assert.Contains("Keine Fehler oder kritischen Ereignisse in den Protokollen System und Anwendung.", text);
        Assert.Contains("Heartbeat", text);
        Assert.Contains("Sicherung (Recovery)", text);
        Assert.Contains(text, t => t.Contains(@"eingelegt: D:\ISO\ZZZQA-Setup.iso", StringComparison.Ordinal));
        Assert.Contains("ZZZ QA Domänencontroller Ansprechpartner: IT", text); // Notiz, nur Zeilenumbruch zusammengefasst
        Assert.Contains("SMB1 (Server)", text);
        Assert.Contains("nicht ermittelt", text); // kein SMB-Namespace in den Beispieldaten
        // Entscheidung: Parameter unverändert, aber deutlich gekennzeichnet (Aufgaben und VM-Notizen)
        Assert.Contains("backup.exe /pwd:Geheim123", text);
        Assert.Contains(text, t => t.StartsWith("Aufrufparameter und Beschreibungen der Aufgaben sind unverändert", StringComparison.Ordinal));
        Assert.Contains(text, t => t.StartsWith("Die VM-Notizen sind unverändert", StringComparison.Ordinal));
        Assert.DoesNotContain(text, t => t.Contains("***", StringComparison.Ordinal));
        // ohne Ereignisse kein Ereignis-Hinweis (Gegenprobe zu Document_marks_event_messages_as_unchanged)
        Assert.DoesNotContain(text, t => t.StartsWith("Die Ereignismeldungen", StringComparison.Ordinal));
    }

    [Fact]
    public void Document_marks_event_messages_as_unchanged()
    {
        var collected = new DateTimeOffset(2026, 11, 28, 12, 0, 0, TimeSpan.Zero);
        var output = new CollectorOutput { Collector = "windows", Target = "zzzqa-srv01", CollectedAt = collected };
        output.Data["os"] = new JsonObject { ["Caption"] = "Windows Server 2022" };
        var message = "Dienst ZZZ QA\r\nkonnte nicht starten. " + new string('x', 2000);
        output.Data["events"] = new JsonObject
        {
            ["since"] = collected.AddDays(-7), ["total"] = 1, ["groupCount"] = 1,
            ["groups"] = new JsonArray(new JsonObject
            {
                ["log"] = "System", ["source"] = "Service Control Manager", ["eventId"] = 7000, ["count"] = 1, ["last"] = collected.AddHours(-1), ["message"] = message,
            }),
        };

        var text = DocumentBuilder.Build("ZZZ QA Kunde", [output], collected).Sections.SelectMany(Texts).ToList();

        Assert.Contains("Dienst ZZZ QA konnte nicht starten. " + new string('x', 2000), text); // vollständig, nur Leerraum zusammengefasst
        Assert.Contains(text, t => t.StartsWith("Die Ereignismeldungen sind unverändert", StringComparison.Ordinal));
    }
}
