using System.Collections.Concurrent;
using System.Text;
using ItDoku.Core;
using ItDoku.Transports.Ssh;

namespace ItDoku.Tests;

/// <summary>Interaktive Geräte-Shell gegen ein nachgespieltes Gerät: Freigabeliste, Pager, enable, Konfigurationsmodus.</summary>
public sealed class DeviceShellTests
{
    /// <summary>Nachgespieltes Gerät: Jede mit „\r“ abgeschlossene Zeile (oder ein einzelnes Leerzeichen) geht an <see cref="Respond"/>.</summary>
    internal sealed class FakeDevice : Stream
    {
        private readonly BlockingCollection<byte[]> _out = new();
        private byte[] _current = [];
        private int _pos;
        private readonly StringBuilder _line = new();
        public List<string> Received { get; } = [];
        public Func<string, string?> Respond { get; set; } = _ => null;

        public void Emit(string text) => _out.Add(Encoding.UTF8.GetBytes(text));

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (_pos >= _current.Length)
            {
                try
                {
                    _current = _out.Take();
                }
                catch (InvalidOperationException)
                {
                    return 0;
                }
                _pos = 0;
            }
            var n = Math.Min(count, _current.Length - _pos);
            Array.Copy(_current, _pos, buffer, offset, n);
            _pos += n;
            return n;
        }

        public override void Write(byte[] buffer, int offset, int count)
        {
            var text = Encoding.ASCII.GetString(buffer, offset, count);
            if (text == " " && _line.Length == 0)
            {
                Handle(" ");
                return;
            }
            foreach (var c in text)
            {
                if (c == '\r')
                {
                    var line = _line.ToString();
                    _line.Clear();
                    Handle(line);
                }
                else _line.Append(c);
            }
        }

        private void Handle(string line)
        {
            lock (Received) Received.Add(line);
            if (Respond(line) is { } answer) Emit(answer);
        }

        protected override void Dispose(bool disposing)
        {
            _out.CompleteAdding();
            base.Dispose(disposing);
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
    }

    private static readonly string[] Allowed = ["terminal length 0", "show version", "show running-config"];

    private static (DeviceShell Shell, FakeDevice Device, MemoryAuditSink Audit) Create(
        TimeSpan? timeout = null, int maxOutput = 16 * 1024 * 1024, int maxPages = 5000, int maxPending = 1024 * 1024)
    {
        var device = new FakeDevice();
        var audit = new MemoryAuditSink();
        var shell = new DeviceShell(device, audit, "192.0.2.10", SshCommandPolicy.Compile(Allowed), timeout ?? TimeSpan.FromSeconds(5))
        {
            SettleTime = TimeSpan.FromMilliseconds(50),
            MaxOutputChars = maxOutput,
            MaxPagerAnswers = maxPages,
            MaxPendingChars = maxPending,
        };
        return (shell, device, audit);
    }

    private static async Task<(DeviceShell Shell, FakeDevice Device, MemoryAuditSink Audit)> Started(
        string prompt = "sw01#", int maxOutput = 16 * 1024 * 1024, int maxPages = 5000, int maxPending = 1024 * 1024)
    {
        var (shell, device, audit) = Create(maxOutput: maxOutput, maxPages: maxPages, maxPending: maxPending);
        device.Emit(prompt);
        await shell.StartAsync(Ct);
        return (shell, device, audit);
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Start_skips_banner_decoration_answers_press_any_key_and_finds_the_prompt()
    {
        var (shell, device, _) = Create();
        using var _s = shell;
        device.Respond = l => l == " " ? "\x1B[2J\x1B[H\r\nsw01# " : null;
        device.Emit("#########\r\n# Nur fuer Befugte #\r\n#########\r\nPress any key to continue");

        await shell.StartAsync(Ct);

        Assert.Equal("sw01#", shell.Prompt);
        Assert.True(shell.Privileged);
        Assert.Equal([" "], device.Received);
    }

    [Fact]
    public async Task Command_output_comes_without_echo_prompt_and_pager()
    {
        var (shell, device, audit) = Create();
        using var _s = shell;
        device.Emit("sw01#");
        await shell.StartAsync(Ct);
        device.Respond = l => l switch
        {
            "show version" => "show version\r\nZeile 1\r\nZeile 2\r\n --More-- ",
            " " => "\b\b\b\b\b\b\b\b\b\b          \b\b\b\b\b\b\b\b\b\bZeile 3\r\nsw01#",
            _ => null,
        };

        var output = await shell.RunAsync("show version", Ct);

        Assert.Equal("Zeile 1\nZeile 2\nZeile 3\n", output);
        Assert.Equal(["show version", " "], device.Received);
        Assert.Contains(audit.Entries, e => e.Operation == "show version" && e.Outcome == "ok");
    }

    [Theory]
    [InlineData("configure terminal")]
    [InlineData("copy running-config tftp")]
    [InlineData("show running-config | redirect flash:x")]
    [InlineData("show version\rreload")]
    [InlineData("reload")]
    public async Task Commands_outside_the_allowlist_never_reach_the_device(string command)
    {
        var (shell, device, audit) = Create();
        using var _s = shell;
        device.Emit("sw01#");
        await shell.StartAsync(Ct);

        await Assert.ThrowsAsync<ReadOnlyViolationException>(() => shell.RunAsync(command, Ct));
        Assert.Empty(device.Received);
        Assert.Contains(audit.Entries, e => e.Outcome == "blockiert");

        // Gegenprobe: ein freigegebener Befehl geht hinaus.
        device.Respond = l => l == "show running-config" ? "show running-config\r\nhostname sw01\r\nsw01#" : null;
        Assert.Equal("hostname sw01\n", await shell.RunAsync("show running-config", Ct));
        Assert.Equal(["show running-config"], device.Received);
    }

    [Theory]
    [InlineData("sw01(config)#")]
    [InlineData("sw01(config-if)#")]
    [InlineData("[HPE]")]
    [InlineData("[~HUAWEI]")]
    [InlineData("OS10(conf-if-eth1/1/1)#")]
    [InlineData("Router(dhcp-config)#")]
    [InlineData("HP-2920(eth-1)#")]
    public async Task A_configuration_prompt_aborts(string prompt)
    {
        var (shell, device, audit) = Create();
        using var _s = shell;
        device.Emit("sw01#");
        await shell.StartAsync(Ct);
        device.Respond = l => l == "show version" ? $"show version\r\n{prompt}" : null;

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => shell.RunAsync("show version", Ct));
        Assert.Contains("Konfigurationsmodus", ex.Message, StringComparison.Ordinal);
        Assert.Contains(audit.Entries, e => e.Outcome == "abgebrochen");
    }

    [Fact]
    public async Task Output_that_only_looks_like_a_prompt_at_a_block_boundary_does_not_abort()
    {
        var (shell, device, _) = await Started();
        using var _s = shell;
        device.Respond = l =>
        {
            if (l != "show version") return null;
            device.Emit("show version\r\n[Info]");
            device.Emit(" Link up\r\n desc --More-- x");
            device.Emit("yz\r\nsw01#");
            return null;
        };

        var output = await shell.RunAsync("show version", Ct);

        Assert.Equal("[Info] Link up\n desc --More-- xyz\n", output);
        Assert.Equal(["show version"], device.Received); // kein Leerzeichen für das „--More--“ mitten in der Zeile
    }

    [Fact]
    public async Task Invisible_data_after_the_prompt_does_not_stall_the_start()
    {
        var (shell, device, _) = Create(TimeSpan.FromSeconds(10));
        using var _s = shell;
        device.Emit("sw01# ");
        device.Emit("\x1B[?25h");
        var watch = System.Diagnostics.Stopwatch.StartNew();

        await shell.StartAsync(Ct);

        Assert.Equal("sw01#", shell.Prompt);
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(5), $"Start dauerte {watch.Elapsed}");
    }

    [Fact]
    public async Task Terminal_sequences_split_across_blocks_are_removed()
    {
        var (shell, device, _) = await Started();
        using var _s = shell;
        device.Respond = l =>
        {
            if (l != "show version") return null;
            device.Emit("show version\r\nZeile 1X");
            device.Emit("\b\r\nZeile 2\r\n\x1B[24");
            device.Emit(";1Hsw01#");
            return null;
        };

        Assert.Equal("Zeile 1\nZeile 2\n", await shell.RunAsync("show version", Ct));
    }

    [Fact]
    public async Task Comware_pager_erased_with_cursor_left_keeps_the_indentation()
    {
        var (shell, device, _) = await Started("<HPE>");
        using var _s = shell;
        device.Respond = l => l switch
        {
            "show version" => "show version\r\nvlan 1\r\n  ---- More ----",
            " " => "\x1B[16D                \x1B[16D description zzzqa\r\n<HPE>",
            _ => null,
        };

        Assert.Equal("vlan 1\n description zzzqa\n", await shell.RunAsync("show version", Ct));
    }

    [Fact]
    public async Task Limits_for_pages_output_and_unterminated_lines()
    {
        // Seiten: Ein Gerät, das endlos blättert, bricht nach der Grenze ab.
        var (pages, device, _) = await Started(maxPages: 3);
        using (pages)
        {
            device.Respond = _ => "x\r\n --More-- ";
            var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => pages.RunAsync("show version", Ct));
            Assert.Contains("zu viele Seiten", ex.Message, StringComparison.Ordinal);
            Assert.Equal(4, device.Received.Count); // Befehl und drei Leerzeichen
        }

        // Ausgabe größer als die Grenze.
        var (output, device2, _) = await Started(maxOutput: 100);
        using (output)
        {
            device2.Respond = l => l == "show version" ? string.Concat(Enumerable.Repeat("0123456789\r\n", 20)) + "sw01#" : null;
            var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => output.RunAsync("show version", Ct));
            Assert.Contains("größer als", ex.Message, StringComparison.Ordinal);
        }

        // Text ohne Zeilenende füllt nicht den Speicher.
        var (pending, device3, _) = await Started(maxPending: 1000);
        using (pending)
        {
            device3.Respond = l => l == "show version" ? new string('x', 2000) : null;
            var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => pending.RunAsync("show version", Ct));
            Assert.Contains("ohne Zeilenende", ex.Message, StringComparison.Ordinal);
        }

        // Gegenprobe: knapp unter allen Grenzen geht es durch.
        var (fine, device4, _) = await Started(maxOutput: 1000, maxPages: 3, maxPending: 1000);
        using (fine)
        {
            var page = 0;
            device4.Respond = l => l switch
            {
                "show version" => "0123456789\r\n --More-- ",
                " " when ++page < 3 => "0123456789\r\n --More-- ",
                " " => new string('y', 900) + "\r\nsw01#",
                _ => null,
            };
            var text = await fine.RunAsync("show version", Ct);
            Assert.Equal(3, text.Split('\n').Count(l => l == "0123456789"));
        }
    }

    [Fact]
    public async Task A_configuration_prompt_right_after_login_aborts()
    {
        var (shell, device, _) = Create();
        using var _s = shell;
        device.Emit("Willkommen\r\nsw01(config)#");
        await Assert.ThrowsAsync<InvalidOperationException>(() => shell.StartAsync(Ct));
    }

    [Fact]
    public async Task Enable_sends_the_secret_once_on_a_password_prompt()
    {
        var (shell, device, audit) = Create();
        using var _s = shell;
        device.Emit("sw01>");
        await shell.StartAsync(Ct);
        device.Respond = l => l switch
        {
            "enable" => "enable\r\nPassword: ",
            "ZZZgeheim" => "\r\nsw01#",
            _ => null,
        };

        Assert.True(await shell.EnableAsync(() => "ZZZgeheim", Ct));

        Assert.Equal("sw01#", shell.Prompt);
        Assert.Equal(["enable", "ZZZgeheim"], device.Received);
        Assert.DoesNotContain(audit.Entries, e => (e.Operation + e.Outcome + e.Detail).Contains("ZZZgeheim", StringComparison.Ordinal));
        Assert.Contains(audit.Entries, e => e.Operation == "enable" && e.Outcome == "ok");
    }

    [Fact]
    public async Task A_wrong_enable_secret_is_not_sent_twice()
    {
        var (shell, device, audit) = Create();
        using var _s = shell;
        device.Emit("sw01>");
        await shell.StartAsync(Ct);
        device.Respond = l => l switch
        {
            "enable" => "enable\r\nPassword: ",
            _ => "\r\n% Access denied\r\nPassword: ",
        };

        Assert.False(await shell.EnableAsync(() => "ZZZfalsch", Ct));

        Assert.Equal(["enable", "ZZZfalsch"], device.Received);
        Assert.Contains(audit.Entries, e => e.Operation == "enable" && e.Outcome == "abgelehnt");
    }

    [Theory]
    [InlineData("Passwört")]
    [InlineData("abc\rreload")]
    [InlineData("")]
    public async Task Enable_secrets_outside_printable_ascii_are_never_sent(string secret)
    {
        var (shell, device, audit) = await Started("sw01>");
        using var _s = shell;
        device.Respond = l => l == "enable" ? "enable\r\nPassword: " : null;

        Assert.False(await shell.EnableAsync(() => secret, Ct));
        Assert.Empty(device.Received);
        Assert.Contains(audit.Entries, e => e.Operation == "enable" && e.Outcome == "nicht gesendet");
        Assert.True(DeviceShell.IsSendableSecret("Abc-123!~ x")); // Gegenprobe
    }

    [Fact]
    public async Task Enable_never_answers_a_user_name_prompt()
    {
        // ProCurve fragt bei enable nach Benutzer und Kennwort: Das Kennwort gehört nicht in das Feld „Username“.
        var (shell, device, _) = Create();
        using var _s = shell;
        device.Emit("HP-2920#".Replace('#', '>'));
        await shell.StartAsync(Ct);
        device.Respond = l => l == "enable" ? "enable\r\nUsername: " : null;

        Assert.False(await shell.EnableAsync(() => "ZZZgeheim", Ct));
        Assert.Equal(["enable"], device.Received);
    }

    [Fact]
    public async Task Enable_is_not_tried_on_comware_or_when_already_privileged()
    {
        var (comware, device, _) = Create();
        using (comware)
        {
            device.Emit("<HPE>");
            await comware.StartAsync(Ct);
            Assert.False(await comware.EnableAsync(() => "ZZZgeheim", Ct));
            Assert.Empty(device.Received);
        }

        var (privileged, device2, _) = Create();
        using (privileged)
        {
            device2.Emit("sw01#");
            await privileged.StartAsync(Ct);
            Assert.True(await privileged.EnableAsync(() => "ZZZgeheim", Ct));
            Assert.Empty(device2.Received);
        }
    }

    [Fact]
    public async Task A_silent_device_runs_into_the_timeout()
    {
        var (shell, device, _) = Create(TimeSpan.FromMilliseconds(300));
        using var _s = shell;
        device.Emit("sw01#");
        await shell.StartAsync(Ct);

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => shell.RunAsync("show version", Ct));
        Assert.Contains("Zeitlimit", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Clean_removes_terminal_sequences_and_applies_backspace()
    {
        Assert.Equal("abc\nde", DeviceShell.Clean("\x1B[1;24r\x1B[24;1Habc\r\n\x1B[?25lde\x1B[K"));
        Assert.Equal("ab", DeviceShell.Clean("abX\b"));
        // Gegenprobe: normaler Text bleibt.
        Assert.Equal("interface Gi1/0/1\n description Uplink", DeviceShell.Clean("interface Gi1/0/1\r\n description Uplink"));
    }
}
