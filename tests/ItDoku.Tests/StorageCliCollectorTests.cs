using System.Text.RegularExpressions;
using ItDoku.Collectors.Engine;
using ItDoku.Collectors.StorageCli;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Transports.Ssh;
using static ItDoku.Tests.StorageCliFixtures;

namespace ItDoku.Tests;

/// <summary>
/// Ablauf des Speicher-Collectors nach der Anmeldung: nachgespielte MSA (Geräte-Shell mit Prompt „#“ und Pager), Nimble
/// (Exec je Befehl) und ETERNUS (Prompt „CLI&gt;“); nur die festen Befehle, Ablehnungen, dasselbe System nur einmal.
/// </summary>
public sealed class StorageCliCollectorTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static readonly StoragePlatform Msa = StoragePlatforms.Find(StoragePlatforms.HpeMsa)!;
    private static readonly StoragePlatform Nimble = StoragePlatforms.Find(StoragePlatforms.Nimble)!;
    private static readonly StoragePlatform Eternus = StoragePlatforms.Find(StoragePlatforms.Eternus)!;

    private static Dictionary<string, string> Answers(StoragePlatform platform, Dictionary<string, string> byKey) =>
        platform.Reads.ToDictionary(r => r.Command, r => byKey.GetValueOrDefault(r.Key, ""), StringComparer.Ordinal);

    /// <summary>Ein System mit Geräte-Shell: Echo, Ausgabe, Prompt; „show disks“ kommt in zwei Seiten mit MSA-Pager.</summary>
    private sealed class ShellSystem(StoragePlatform platform, Dictionary<string, string> answers, string prompt)
    {
        public DeviceShellTests.FakeDevice Fake { get; } = new();
        public HashSet<string> Reject { get; init; } = [];

        public async Task<Func<string, CancellationToken, Task<CliReply>>> OpenAsync(CancellationToken ct)
        {
            string? rest = null;
            Fake.Respond = line =>
            {
                if (line == " " && rest is not null)
                {
                    var r = rest;
                    rest = null;
                    return r + "\r\n" + prompt + " ";
                }
                if (Reject.Contains(line)) return line + "\r\nError: The command is not recognized.\r\n" + prompt + " ";
                if (!answers.TryGetValue(line, out var text)) return null;
                text = text.Replace("\n", "\r\n", StringComparison.Ordinal);
                if (line == "show disks" && platform.Id == StoragePlatforms.HpeMsa)
                {
                    // Erste Seite bis zur zweiten Laufwerkszeile, dann „Press any key“.
                    var cut = text.IndexOf("1.3 ", StringComparison.Ordinal);
                    rest = text[cut..];
                    return line + "\r\n" + text[..cut] + MsaPager;
                }
                return line + "\r\n" + text + "\r\n" + prompt + " ";
            };
            Fake.Emit("\r\nHPE MSA Storage MSA 2060 SAS\r\nSystem Name: ZZZ-QA-MSA01\r\n" + prompt + " ");
            var shell = new DeviceShell(Fake, new MemoryAuditSink(), "192.0.2.50", SshCommandPolicy.Compile(platform.AllowPatterns),
                TimeSpan.FromSeconds(5), promptPattern: platform.PromptRegex)
            {
                SettleTime = TimeSpan.FromMilliseconds(30),
            };
            await shell.StartAsync(ct);
            return async (command, c) => new CliReply(await shell.RunAsync(command, c));
        }
    }

    private static (CollectContext Ctx, CollectorOutput Output) Context(string address, RunShared shared)
    {
        var output = new CollectorOutput { Collector = "storagecli", Target = address, Category = CollectorCategory.Storage };
        var profile = new CredentialProfile
        {
            Name = "ZZZ QA Speicher", Kind = CredentialKind.UserPassword, Purpose = CredentialPurpose.Storage, UserName = "zzzqa",
            Secret = CredentialProfile.ToSecure("zzzqa"),
        };
        return (new CollectContext(new Target { Address = address }, profile, SnmpCollectorTests.Transport(), output, _ => { }, Ct, shared: shared), output);
    }

    [Fact]
    public async Task Msa_shell_reads_all_commands_through_the_pager_and_sends_nothing_else()
    {
        var system = new ShellSystem(Msa, Answers(Msa, StorageCliTests.MsaOutputs), "#");
        var (ctx, output) = Context("192.0.2.50", new RunShared());

        await StorageCliCollector.ReadAsync(ctx, Msa, "eingetragen", "ssh-ed25519 SHA256:zzzqa1", await system.OpenAsync(Ct), Ct);

        var d = output.Data["storagecli"]!;
        Assert.Equal("ZZZ-QA-MSA01", d["system"]!["name"]!.GetValue<string>());
        // Beide Seiten von „show disks“ sind da, der Pager-Text nicht.
        Assert.Equal(4, d["disks"]!.AsArray().Count);
        Assert.DoesNotContain("Press any key", d.ToJsonString(), StringComparison.Ordinal);
        Assert.Equal("eingetragen", d["detectedBy"]!.GetValue<string>());
        // Gesendet: genau die festen Befehle der Plattform und ein Leerzeichen für den Pager – kein „set cli-parameters“.
        Assert.Equal(Msa.Commands.Append(" ").Order(StringComparer.Ordinal), system.Fake.Received.Order(StringComparer.Ordinal));
        // Rohausgaben je beantwortetem Befehl (ports und enclosures hat das nachgespielte System nicht: leere Ausgabe zählt mit).
        Assert.Equal(Msa.Commands.Count, d["outputs"]!.AsArray().Count);
        Assert.Contains(d["outputs"]!.AsArray(), o => o!["command"]!.GetValue<string>() == "show maps"
                                                         && o["text"]!.GetValue<string>().Contains("ZZZQA-Vol01", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Rejected_commands_are_noted_and_skipped_but_nothing_at_all_is_an_error()
    {
        var system = new ShellSystem(Msa, Answers(Msa, StorageCliTests.MsaOutputs), "#") { Reject = ["show events last 50", "show maps"] };
        var (ctx, output) = Context("192.0.2.50", new RunShared());
        await StorageCliCollector.ReadAsync(ctx, Msa, "eingetragen", "k1", await system.OpenAsync(Ct), Ct);
        Assert.Equal(2, output.Warnings.Count(w => w.Contains("nicht ausgeführt", StringComparison.Ordinal)));
        Assert.Empty(output.Data["storagecli"]!["mappings"]!.AsArray());
        Assert.Equal(4, output.Data["storagecli"]!["disks"]!.AsArray().Count); // Gegenprobe: der Rest ist gelesen

        var none = new ShellSystem(Msa, [], "#") { Reject = [.. Msa.Commands] };
        var (ctx2, _) = Context("192.0.2.51", new RunShared());
        var ex = await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await StorageCliCollector.ReadAsync(ctx2, Msa, "eingetragen", "k1", await none.OpenAsync(Ct), Ct));
        Assert.Contains("monitor", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Eternus_shell_with_cli_prompt()
    {
        var system = new ShellSystem(Eternus, Answers(Eternus, StorageCliTests.EternusOutputs), "CLI>");
        var (ctx, output) = Context("192.0.2.55", new RunShared());
        await StorageCliCollector.ReadAsync(ctx, Eternus, "SNMP", "k1", await system.OpenAsync(Ct), Ct);
        var d = output.Data["storagecli"]!;
        Assert.Equal("ET103ACU", d["system"]!["model"]!.GetValue<string>());
        Assert.Equal(2, d["volumes"]!.AsArray().Count);
        Assert.Equal(Eternus.Commands.Order(StringComparer.Ordinal), system.Fake.Received.Order(StringComparer.Ordinal));
    }

    [Fact]
    public async Task Nimble_exec_sends_each_fixed_command_once()
    {
        var answers = Answers(Nimble, StorageCliTests.NimbleOutputs);
        var sent = new List<string>();
        var (ctx, output) = Context("192.0.2.60", new RunShared());
        await StorageCliCollector.ReadAsync(ctx, Nimble, "SNMP", "k1", (command, _) =>
        {
            sent.Add(command);
            return Task.FromResult(new CliReply(answers.GetValueOrDefault(command, "")));
        }, Ct);
        Assert.Equal(Nimble.Commands, sent);
        Assert.Equal("zzzqa-nimble01", output.Data["storagecli"]!["system"]!["name"]!.GetValue<string>());
    }

    [Fact]
    public async Task A_second_address_of_the_same_system_is_covered_but_a_lookalike_is_read()
    {
        var answers = Answers(Nimble, StorageCliTests.NimbleOutputs);
        Func<string, CancellationToken, Task<CliReply>> run = (c, _) => Task.FromResult(new CliReply(answers.GetValueOrDefault(c, "")));
        var shared = new RunShared();
        var (ctx1, out1) = Context("192.0.2.60", shared);
        var (ctx2, out2) = Context("192.0.2.61", shared);
        var (ctx3, out3) = Context("192.0.2.62", shared);
        await StorageCliCollector.ReadAsync(ctx1, Nimble, "SNMP", "ssh-ed25519 SHA256:zzzqa1", run, Ct);
        await StorageCliCollector.ReadAsync(ctx2, Nimble, "SNMP", "ssh-ed25519 SHA256:zzzqa1", run, Ct);
        // Gleiche Seriennummer, aber anderer Host-Schlüssel: ein anderes System (oder ein nachgeahmtes), wird gelesen.
        await StorageCliCollector.ReadAsync(ctx3, Nimble, "SNMP", "ssh-ed25519 SHA256:zzzqa2", run, Ct);

        Assert.NotNull(out1.Data["storagecli"]);
        Assert.Equal(CollectStatus.Covered, out2.Status);
        Assert.Empty(out2.Data);
        Assert.Contains(out2.Warnings, w => w.Contains("192.0.2.60", StringComparison.Ordinal));
        Assert.NotNull(out3.Data["storagecli"]);
    }

    [Fact]
    public async Task Both_controller_addresses_of_one_msa_are_one_system_even_with_two_host_keys()
    {
        // Die MSA meldet ihre Controller unter 192.0.2.51 und .52; jeder Controller hat einen eigenen Host-Schlüssel.
        var answers = Answers(Msa, StorageCliTests.MsaOutputs);
        Func<string, CancellationToken, Task<CliReply>> run = (c, _) => Task.FromResult(new CliReply(answers.GetValueOrDefault(c, "")));
        var shared = new RunShared();
        var (ctxA, outA) = Context("192.0.2.51", shared);
        var (ctxB, outB) = Context("192.0.2.52", shared);
        var (ctxC, outC) = Context("192.0.2.70", shared);
        await StorageCliCollector.ReadAsync(ctxA, Msa, "eingetragen", "ssh-rsa SHA256:zzzqaA", run, Ct);
        await StorageCliCollector.ReadAsync(ctxB, Msa, "eingetragen", "ssh-rsa SHA256:zzzqaB", run, Ct);
        // Gegenprobe: eine Adresse, die das System nicht als eigene meldet, mit anderem Schlüssel wird gelesen.
        await StorageCliCollector.ReadAsync(ctxC, Msa, "eingetragen", "ssh-rsa SHA256:zzzqaC", run, Ct);
        Assert.NotNull(outA.Data["storagecli"]);
        Assert.Equal(CollectStatus.Covered, outB.Status);
        Assert.NotNull(outC.Data["storagecli"]);
    }

    [Fact]
    public async Task Exec_failures_are_not_read_as_empty_success()
    {
        var answers = Answers(Nimble, StorageCliTests.NimbleOutputs);
        var (ctx, output) = Context("192.0.2.60", new RunShared());
        await StorageCliCollector.ReadAsync(ctx, Nimble, "SNMP", "k1", (c, _) => Task.FromResult(c == "partner --list"
            ? StorageCliCollector.FromExec(new SshExecResult("", 1, "ERROR: Not authorized to perform this operation.", false))
            : StorageCliCollector.FromExec(new SshExecResult(answers[c], 0, "", false))), Ct);
        Assert.Contains(output.Warnings, w => w.Contains("„partner --list“ nicht ausgeführt (Exit 1: ERROR: Not authorized", StringComparison.Ordinal));
        Assert.Equal(2, output.Data["storagecli"]!["disks"]!.AsArray().Count(d => d!["status"]!.GetValue<string>() == "in use"));

        // Alle Befehle abgelehnt (Konto ohne CLI-Rechte, leere Ausgabe): ein Fehler, kein leeres „gelesenes“ System.
        var (ctx2, _) = Context("192.0.2.61", new RunShared());
        await Assert.ThrowsAsync<InvalidOperationException>(() => StorageCliCollector.ReadAsync(ctx2, Nimble, "SNMP", "k1",
            (_, _) => Task.FromResult(StorageCliCollector.FromExec(new SshExecResult("", 255, "", false))), Ct));
    }

    [Fact]
    public void Exec_results_map_to_replies()
    {
        Assert.Null(StorageCliCollector.FromExec(new SshExecResult("", 0, "", false)).Problem); // leer, aber erfolgreich
        Assert.Equal("Exit 2: rbash: x", StorageCliCollector.FromExec(new SshExecResult("teil", 2, "rbash: x", false)).Problem);
        Assert.Equal("Exit 1", StorageCliCollector.FromExec(new SshExecResult("", 1, " ", false)).Problem);
        Assert.Equal("Zeitlimit", StorageCliCollector.FromExec(new SshExecResult("teil", null, "", true)).Problem);
    }

    [Fact]
    public async Task Total_output_of_a_system_is_limited()
    {
        var big = new string('x', StorageCliCollector.MaxTotalChars / 4);
        var (ctx, _) = Context("192.0.2.60", new RunShared());
        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => StorageCliCollector.ReadAsync(ctx, Nimble, "SNMP", "k1",
            (_, _) => Task.FromResult(new CliReply(big)), Ct));
        Assert.Contains("zusammen größer", ex.Message, StringComparison.Ordinal);
        // Gegenprobe: knapp darunter (vier Befehle zu je einem Viertel minus eins, Rest leer) geht durch.
        var calls = 0;
        var (ctx2, output2) = Context("192.0.2.61", new RunShared());
        await StorageCliCollector.ReadAsync(ctx2, Nimble, "SNMP", "k1",
            (_, _) => Task.FromResult(new CliReply(++calls <= 4 ? big[1..] : "")), Ct);
        Assert.NotNull(output2.Data["storagecli"]);
    }

    [Fact]
    public async Task Secrets_in_outputs_and_event_texts_are_redacted()
    {
        var answers = Answers(Msa, StorageCliTests.MsaOutputs);
        answers["show system"] += "\nSNMP community: zzzqa-ZZZCANARY1\nCHAP Secret     [zzzqa-ZZZCANARY2]";
        answers["show events last 50"] = "2026-11-28 09:00:00 [101] #A101: Controller A WARNING Login failed, password: zzzqa-ZZZCANARY3";
        var (ctx, output) = Context("192.0.2.50", new RunShared());
        await StorageCliCollector.ReadAsync(ctx, Msa, "eingetragen", "k1", (c, _) => Task.FromResult(new CliReply(answers[c])), Ct);
        var json = output.Data.ToJsonString();
        Assert.DoesNotContain("ZZZCANARY", json, StringComparison.Ordinal);
        // Gegenprobe: Harmloses bleibt lesbar.
        Assert.Contains("Midplane Serial Number: ZZZQA00MSA0001", json, StringComparison.Ordinal);
        Assert.Contains("Login failed", json, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("SNMP community: zzzqasecret", "SNMP community")]
    [InlineData("CHAP Secret [zzzqasecret]", "CHAP Secret")]
    [InlineData("  Password = zzzqasecret", "  Password")]
    [InlineData("API Key: zzzqasecret", "API Key")]
    [InlineData("Ablage Kennwort: zzzqasecret", "Ablage Kennwort")]
    public void Storage_redaction_removes_the_value_and_keeps_the_key(string line, string keyPart)
    {
        var redacted = StorageCliCollector.Redact(line);
        Assert.DoesNotContain("zzzqasecret", redacted, StringComparison.Ordinal);
        Assert.StartsWith(keyPart, redacted, StringComparison.Ordinal);
        Assert.Contains("<geschwärzt>", redacted, StringComparison.Ordinal);
    }

    [Fact]
    public void A_huge_line_is_cut_before_redaction_and_its_secret_still_goes()
    {
        // Ohne Kürzung bräuchte die Schwärzung für diese Zeilen Sekunden (bei Millionen Zeichen Minuten); die Länge zeigt es sofort.
        var line = "Password: zzzqasecret " + new string('x', 200_000);
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var plain = "Daten " + new string('x', 200_000);
        var redacted = StorageCliCollector.Redact("Kopf\n" + line + "\n" + plain + "\nFuss");
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(10), $"{sw.Elapsed}");
        Assert.DoesNotContain("zzzqasecret", redacted, StringComparison.Ordinal);
        // Die Kennwortzeile schwärzt bis zum Zeilenende; die harmlose lange Zeile zeigt den Kürzungsvermerk.
        Assert.Contains("\nPassword: <geschwärzt>\nDaten xxx", redacted, StringComparison.Ordinal);
        Assert.Contains("x …(gekürzt)\nFuss", redacted, StringComparison.Ordinal);
        Assert.StartsWith("Kopf\n", redacted, StringComparison.Ordinal);
        Assert.True(redacted.Length < 2 * StorageCliParser.MaxLineChars);
        // Gegenprobe: Zeilen bis zur Grenze bleiben unverändert.
        var normal = "Kopf\n" + new string('y', StorageCliParser.MaxLineChars) + "\nFuss";
        Assert.Same(normal, StorageCliParser.CapLines(normal));
    }

    [Fact]
    public void Auth_key_is_redacted_by_the_config_rule_including_the_word_key()
    {
        // Die Regel der Netzwerk-Konfigurationen („key <Wert>“, z. B. Cisco) greift zuerst und nimmt das Wort „Key“ mit:
        // stärker geschwärzt als nötig, der Wert ist aber sicher weg.
        Assert.Equal("Auth <geschwärzt>", StorageCliCollector.Redact("Auth Key [zzzqasecret]"));
    }

    [Theory]
    [InlineData("System Name: ZZZ-QA")]
    [InlineData("Health Reason [Normal]")]
    [InlineData("Kennwortrichtlinie aktiv")]
    [InlineData("Location Serial Number Vendor Health")]
    public void Storage_redaction_leaves_harmless_lines(string line) => Assert.Equal(line, StorageCliCollector.Redact(line));

    [Fact]
    public async Task Password_goes_only_to_listed_systems_or_known_host_keys()
    {
        Assert.True(StorageCliCollector.PasswordAllowed("eingetragen", hostKeyKnownBeforeRun: false));
        Assert.True(StorageCliCollector.PasswordAllowed("SNMP", hostKeyKnownBeforeRun: true));
        Assert.False(StorageCliCollector.PasswordAllowed("SNMP", hostKeyKnownBeforeRun: false));

        // Nur per SNMP erkannt, Host-Schlüssel unbekannt: übersprungen, bevor eine Verbindung aufgebaut wird.
        var shared = new RunShared();
        shared.Publish(StoragePlatforms.SnmpPublishedKey, "192.0.2.50|" + StoragePlatforms.HpeMsa, "snmp");
        var (ctx, output) = Context("192.0.2.50", shared);
        await new StorageCliCollector().CollectAsync(ctx, Ct);
        Assert.Equal(CollectStatus.Skipped, output.Status);
        Assert.Contains(StorageCliCollector.PasswordWithheld, output.Warnings);
    }

    // ---------- Geräte-Shell mit Plattform-Prompt ----------

    [Fact]
    public async Task A_bare_hash_line_at_a_block_boundary_does_not_end_the_output()
    {
        var fake = new DeviceShellTests.FakeDevice();
        using var shell = new DeviceShell(fake, new MemoryAuditSink(), "192.0.2.50", SshCommandPolicy.Compile(["show disks"]), TimeSpan.FromSeconds(5),
            promptPattern: Msa.PromptRegex)
        {
            SettleTime = TimeSpan.FromMilliseconds(200),
        };
        fake.Respond = l =>
        {
            if (l != "show disks") return null;
            // Zwei Blöcke: Der erste endet genau mit einer Zeile, die nur „#“ ist.
            fake.Emit("show disks\r\nZeile 1\r\n#");
            fake.Emit("\r\nZeile 2\r\n# ");
            return null;
        };
        fake.Emit("# ");
        await shell.StartAsync(Ct);
        Assert.Equal("Zeile 1\n#\nZeile 2\n", await shell.RunAsync("show disks", Ct));
    }

    [Theory]
    [InlineData("#", true)]
    [InlineData("zzzqa-msa01#", true)]
    [InlineData("#####", false)]
    [InlineData("zzzqa msa#", false)]
    public void Msa_prompt_allows_a_name_but_no_banner_line(string line, bool prompt) => Assert.Equal(prompt, Msa.PromptRegex!.IsMatch(line));

    // ---------- Geräte-Shell mit Plattform-Prompt (Start) ----------

    [Theory]
    [InlineData("^#$", "# ")]
    [InlineData("^CLI>$", "CLI> ")]
    public async Task Device_shell_finds_the_platform_prompt(string pattern, string prompt)
    {
        var fake = new DeviceShellTests.FakeDevice();
        using var shell = new DeviceShell(fake, new MemoryAuditSink(), "192.0.2.50", SshCommandPolicy.Compile(["show disks"]), TimeSpan.FromSeconds(5),
            promptPattern: new Regex(pattern, RegexOptions.CultureInvariant))
        {
            SettleTime = TimeSpan.FromMilliseconds(30),
        };
        fake.Respond = l => l == "show disks" ? "show disks\r\nLocation Health\r\n1.1      OK\r\n" + prompt : null;
        fake.Emit("Willkommen ZZZ QA\r\n" + prompt);
        await shell.StartAsync(Ct);
        Assert.Equal(prompt.Trim(), shell.Prompt);
        Assert.Equal("Location Health\n1.1      OK\n", await shell.RunAsync("show disks", Ct));
    }

    [Fact]
    public async Task Without_the_platform_pattern_a_bare_hash_is_no_prompt()
    {
        // Gegenprobe zum MSA-Prompt: Das Switch-Muster verlangt einen Namen vor „#“, sonst wartet die Shell bis zum Zeitlimit.
        var fake = new DeviceShellTests.FakeDevice();
        using var shell = new DeviceShell(fake, new MemoryAuditSink(), "192.0.2.50", SshCommandPolicy.Compile(["show disks"]), TimeSpan.FromMilliseconds(300))
        {
            SettleTime = TimeSpan.FromMilliseconds(30),
        };
        fake.Emit("Willkommen ZZZ QA\r\n# ");
        await Assert.ThrowsAnyAsync<Exception>(() => shell.StartAsync(Ct));
    }
}
