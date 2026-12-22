using System.Text;
using System.Text.RegularExpressions;
using ItDoku.Core;

namespace ItDoku.Transports.Ssh;

/// <summary>
/// Interactive device shell (switches, routers), read-only. Many devices have no usable exec channel, page their output or
/// change the privilege level only within the same session (enable). Hence one shell, but tightly controlled:
/// - every command line sent goes through the allow list of the device profile (<see cref="SshCommandPolicy"/>),
/// - apart from commands the shell sends only: a space in reply to "continue" prompts (pager, "Press any key") and exactly once
/// the enable password in reply to a password prompt after "enable",
/// - a prompt in configuration mode ("(config…", "(conf-if…", Comware "[name]") aborts immediately.
/// Works on any data stream so that tests can replay a device.
/// </summary>
public sealed partial class DeviceShell : IDisposable
{
    /// <summary>Upper limit per command (a large running-config has a few MB).</summary>
    internal int MaxOutputChars { get; init; } = 16 * 1024 * 1024;
    /// <summary>Upper limit for pager prompts per command: a device that shows "--More--" endlessly does not hold up the
    /// run.</summary>
    internal int MaxPagerAnswers { get; init; } = 5000;
    /// <summary>Upper limit for a line without line break: a device that never sends "\n" does not fill the memory.</summary>
    internal int MaxPendingChars { get; init; } = 1024 * 1024;
    /// <summary>How long no further data may arrive after a possible prompt before it counts during logon.</summary>
    internal TimeSpan SettleTime { get; init; } = TimeSpan.FromMilliseconds(400);

    private readonly Stream _stream;
    private readonly IAuditSink _audit;
    private readonly IReadOnlyList<Regex> _allowed;
    private readonly TimeSpan _timeout;
    private readonly IDisposable? _owner;
    /// <summary>Prompt pattern of the platform (e.g. MSA "#", ETERNUS "CLI&gt;"); null: switch prompts "name#", "name&gt;",
    /// "&lt;name&gt;".</summary>
    private readonly Regex? _promptPattern;
    private readonly byte[] _buffer = new byte[65536];
    private readonly Decoder _decoder = new UTF8Encoding(false).GetDecoder();
    private readonly StringBuilder _text = new();
    /// <summary>Started control sequence at the end of a block; cleaned up with the next block.</summary>
    private string _carry = "";
    private Task<int>? _pendingRead;
    private bool _closed;

    public string Host { get; }

    /// <summary>Last seen prompt without trailing whitespace, e.g. "sw01#" or "&lt;HPE&gt;".</summary>
    public string Prompt { get; private set; } = "";

    /// <summary>Prompt ends with "#": privileged level (Cisco, Aruba, Dell); meaningless with Comware.</summary>
    public bool Privileged => Prompt.EndsWith('#');

    internal DeviceShell(Stream stream, IAuditSink audit, string host, IReadOnlyList<Regex> allowed, TimeSpan timeout, IDisposable? owner = null,
        Regex? promptPattern = null)
    {
        _promptPattern = promptPattern;
        _stream = stream;
        _audit = audit;
        Host = host;
        _allowed = allowed;
        _timeout = timeout;
        _owner = owner;
    }

    /// <summary>Waits for the first prompt; answers "Press any key" (ProCurve) with a space meanwhile.</summary>
    public async Task StartAsync(CancellationToken ct)
    {
        var answers = 0;
        var needRead = true;
        while (true)
        {
            if (needRead) await ReadMoreAsync(ct).ConfigureAwait(false);
            needRead = true;
            var last = LastLine();
            if (IsContinuePrompt(last))
            {
                if (++answers > 3) throw Abort(Tr("Device repeatedly asks for a keypress"));
                Consume();
                await SendRawAsync(" ", ct).ConfigureAwait(false);
                continue;
            }
            if ((_promptPattern ?? PromptPattern()).IsMatch(last.TrimEnd()))
            {
                if (!await MoreDataWithinAsync(SettleTime, ct).ConfigureAwait(false))
                {
                    SetPrompt(LastLine());
                    Consume();
                    _audit.Record(Host, "SSH", Tr("Device shell"), "ok", $"Prompt {Prompt}");
                    return;
                }
                // Something still arrived (banner line or only invisible control sequences): check the buffer again without
                // waiting again.
                needRead = false;
            }
            if (_text.Length > 64 * 1024) throw Abort(Tr("no prompt detected after logon"));
        }
    }

    /// <summary>
    /// Switches to the privileged level with "enable" (Cisco IOS). The password goes out exactly once and only in reply to a
    /// password prompt. If the device asks for a user name, asks for the password again or reports an error, the previous level
    /// remains; the caller must then close the session (the prompt is still open).
    /// </summary>
    /// <returns>true if the prompt ends with "#" afterwards.</returns>
    public async Task<bool> EnableAsync(Func<string> secret, CancellationToken ct)
    {
        if (Privileged) return true;
        if (!Prompt.EndsWith('>') || Prompt.StartsWith('<')) return false;
        // Printable ASCII only: a line break in the password would send the rest as an unchecked command line, umlauts would
        // arrive as "?" (certain failed attempt, possibly a lockout).
        if (!IsSendableSecret(secret()))
        {
            _audit.Record(Host, "SSH", "enable", Tr("not sent"), Tr("enable password contains non-ASCII characters"));
            return false;
        }
        await SendRawAsync("enable\r", ct).ConfigureAwait(false);
        var sent = false;
        var deadline = DateTime.UtcNow + _timeout;
        while (DateTime.UtcNow < deadline)
        {
            await ReadMoreAsync(ct).ConfigureAwait(false);
            var last = LastLine().TrimEnd();
            if (IsPrompt(last))
            {
                SetPrompt(last);
                Consume();
                var ok = Privileged;
                _audit.Record(Host, "SSH", "enable", ok ? "ok" : Tr("rejected"));
                return ok;
            }
            if (EnablePasswordPrompt().IsMatch(last))
            {
                if (sent)
                {
                    // Second prompt: the password was wrong. Do not send it again (lockout, alarm).
                    _audit.Record(Host, "SSH", "enable", Tr("rejected"));
                    return false;
                }
                Consume();
                sent = true;
                await SendRawAsync(secret() + "\r", ct, audit: false).ConfigureAwait(false);
                continue;
            }
            if (UserNamePrompt().IsMatch(last))
            {
                _audit.Record(Host, "SSH", "enable", Tr("rejected"), Tr("Device asks for a username"));
                return false;
            }
        }
        throw Abort(Tr("Timeout during enable"));
    }

    /// <summary>Whether a password can be sent like this: not empty, printable ASCII only (0x20–0x7E).</summary>
    public static bool IsSendableSecret(string? secret) => !string.IsNullOrEmpty(secret) && secret.All(c => c is >= ' ' and <= '~');

    /// <summary>Runs an allowed command and returns its output without echo and prompt.</summary>
    public async Task<string> RunAsync(string command, CancellationToken ct)
    {
        string checkedCommand;
        try
        {
            checkedCommand = SshCommandPolicy.Validate(command, _allowed);
        }
        catch (ReadOnlyViolationException ex)
        {
            _audit.Record(Host, "SSH", Tr("(rejected command)"), Tr("blocked"), ex.Message);
            throw;
        }
        if (Prompt.Length == 0) throw new InvalidOperationException(Tr("Device shell not started"));
        Consume();
        await SendRawAsync(checkedCommand + "\r", ct, audit: false).ConfigureAwait(false);
        var output = new StringBuilder();
        var answers = 0;
        var needRead = true;
        while (true)
        {
            // The time limit applies to silence (in ReadMoreAsync), not to long output.
            if (needRead) await ReadMoreAsync(ct).ConfigureAwait(false);
            needRead = true;
            // Take over complete lines; the last (incomplete) one stays for prompt detection.
            var lastBreak = LastIndexOf(_text, '\n');
            if (lastBreak >= 0)
            {
                output.Append(_text, 0, lastBreak + 1);
                _text.Remove(0, lastBreak + 1);
                if (output.Length > MaxOutputChars) throw Abort(Tr($"Output of \"{checkedCommand}\" larger than {MaxOutputChars:N0} "
                                                                   + $"characters"));
            }
            var trimmed = _text.ToString().TrimEnd();
            if (IsContinuePrompt(trimmed))
            {
                if (++answers > MaxPagerAnswers) throw Abort(Tr($"too many pages for \"{checkedCommand}\""));
                _text.Clear();
                await SendRawAsync(" ", ct, audit: false).ConfigureAwait(false);
                continue;
            }
            if (ConfigPrompt(trimmed))
            {
                // An output line such as "[Info]" can end exactly at a block boundary: only a prompt after which the device is
                // silent counts.
                if (await MoreDataWithinAsync(SettleTime, ct).ConfigureAwait(false))
                {
                    needRead = false;
                    continue;
                }
                throw Abort(Tr($"Device reports configuration mode ({Shown(trimmed)})"));
            }
            if (trimmed == Prompt)
            {
                // A platform prompt such as "#" (MSA) can also be an output line that ends exactly at a block boundary: it
                // counts only if the device is silent afterwards.
                if (_promptPattern is not null && await MoreDataWithinAsync(SettleTime, ct).ConfigureAwait(false))
                {
                    needRead = false;
                    continue;
                }
                _text.Clear();
                _audit.Record(Host, "SSH", checkedCommand, "ok");
                return StripEcho(output.ToString(), checkedCommand);
            }
        }
    }

    // ---------- Detection ----------

    /// <summary>
    /// Prompt after logon: "name&gt;", "name#" (Cisco, Aruba, Dell) or "&lt;name&gt;" (Comware). Starts with a letter or digit,
    /// without spaces; so decorative lines of a banner ("#####") do not count.
    /// </summary>
    [GeneratedRegex(@"^(?:[A-Za-z0-9][\w.\-/:@~()]{0,63}[>#]|<[A-Za-z0-9][\w.\-/:@~]{0,63}>)$", RegexOptions.CultureInvariant)]
    private static partial Regex PromptPattern();

    [GeneratedRegex(@"^(?:enable\s+)?(?:password|passwort|kennwort)\s*:$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex EnablePasswordPrompt();

    [GeneratedRegex(@"^(?:user\s*name|username|login|benutzer(?:name)?)\s*:$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex UserNamePrompt();

    /// <summary>
    /// Pager and key prompts at the start of a line: Cisco/Dell "--More--", Comware "---- More ----", ProCurve "-- MORE --,
    /// next page…". Anchored so that "--more--" in the middle of a description triggers no space and discards no line.
    /// </summary>
    [GeneratedRegex(@"^\s*(?:-{2,}\s*more\s*-{2,}.*|press any key to continue.*)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ContinuePattern();

    internal static bool IsContinuePrompt(string line) => line.Length < 200 && ContinuePattern().IsMatch(line);

    /// <summary>
    /// Configuration mode: a prompt with parentheses ("sw01(config)#", "sw01(config-if)#", Dell "OS10(conf-if-eth1/1/1)#",
    /// Cisco "(dhcp-config)#", ProCurve "HP-2920(eth-1)#") or Comware/Huawei system view "[HPE]", "[~HUAWEI]". In execution
    /// mode none of the platforms has parentheses in the prompt.
    /// </summary>
    internal static bool ConfigPrompt(string line) =>
        line.Length <= 80 && (ParenthesisPrompt().IsMatch(line) || ComwareSystemView().IsMatch(line));

    [GeneratedRegex(@"^[^\s()]+\([^\s]*\)[#>]$", RegexOptions.CultureInvariant)]
    private static partial Regex ParenthesisPrompt();

    [GeneratedRegex(@"^\[[^\]\s]{1,78}\]$", RegexOptions.CultureInvariant)]
    private static partial Regex ComwareSystemView();

    /// <summary>Keep device text in messages short: it ends up unredacted in the audit log and notes.</summary>
    private static string Shown(string text) => TextLimit.Shorten(text, 40);

    /// <summary>A prompt of the same device (same name, other level), e.g. after enable "sw01#" instead of "sw01&gt;".</summary>
    private bool IsPrompt(string line)
    {
        if (ConfigPrompt(line)) throw Abort(Tr("Device reports configuration mode"));
        if (!PromptPattern().IsMatch(line)) return false;
        return PromptName(line) == PromptName(Prompt);
    }

    /// <summary>Device name from a prompt: "sw01#", "sw01&gt;" and "&lt;sw01&gt;" give "sw01".</summary>
    public static string PromptName(string prompt) => prompt.Trim().TrimEnd('>', '#').TrimStart('<');

    private void SetPrompt(string line)
    {
        var p = line.TrimEnd();
        if (ConfigPrompt(p)) throw Abort(Tr($"Device reports configuration mode ({Shown(p)})"));
        Prompt = p;
    }

    /// <summary>Remove the echo of the command line (first line ending with the command).</summary>
    internal static string StripEcho(string output, string command)
    {
        var lines = output.Split('\n');
        var start = 0;
        if (lines.Length > 0 && lines[0].TrimEnd().EndsWith(command, StringComparison.Ordinal)) start = 1;
        return string.Join('\n', lines[start..]).TrimEnd('\n') + (lines.Length > start ? "\n" : "");
    }

    // ---------- Reading and writing ----------

    /// <summary>Last (still incomplete) line of the buffer.</summary>
    private string LastLine()
    {
        var i = LastIndexOf(_text, '\n');
        return _text.ToString(i + 1, _text.Length - i - 1);
    }

    private static int LastIndexOf(StringBuilder sb, char c)
    {
        for (var i = sb.Length - 1; i >= 0; i--)
            if (sb[i] == c) return i;
        return -1;
    }

    private void Consume() => _text.Clear();

    /// <summary>Reads the next block (waits at most the time limit) and appends it cleaned.</summary>
    private async Task ReadMoreAsync(CancellationToken ct)
    {
        if (!await WaitForDataAsync(_timeout, ct).ConfigureAwait(false)) throw Abort(Tr("Timeout: device does not respond"));
        _pendingRead = null;
        var n = await _pendingReadDone!.ConfigureAwait(false);
        _pendingReadDone = null;
        if (n <= 0)
        {
            _closed = true;
            throw Abort(Tr("Device ended the session"));
        }
        var chars = new char[_decoder.GetCharCount(_buffer, 0, n)];
        _decoder.GetChars(_buffer, 0, n, chars, 0);
        var chunk = _carry + new string(chars);
        _carry = "";
        // Hold back a control sequence cut off at the block end, otherwise "[24;1H" would remain as text.
        var esc = chunk.LastIndexOf('\x1B');
        if (esc >= 0 && IncompleteSequence().IsMatch(chunk[esc..]))
        {
            _carry = chunk[esc..];
            chunk = chunk[..esc];
        }
        AppendClean(_text, chunk);
        if (_text.Length > MaxPendingChars) throw Abort(Tr("Device sends text without a line ending"));
    }

    private Task<int>? _pendingReadDone;

    /// <summary>Waits at most <paramref name="wait"/> for the running (or a new) read operation.</summary>
    /// <returns>true if data (or the end of the session) is there; the operation is then in <see
    /// cref="_pendingReadDone"/>.</returns>
    private async Task<bool> WaitForDataAsync(TimeSpan wait, CancellationToken ct)
    {
        var read = _pendingRead ??= ReadOnceAsync();
        // Cancel the wait timer after reading: otherwise with many small blocks a timer would keep running per block.
        using var delay = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var done = await Task.WhenAny(read, Task.Delay(wait, delay.Token)).ConfigureAwait(false);
        delay.Cancel();
        ct.ThrowIfCancellationRequested();
        if (done != read) return false;
        _pendingReadDone = read;
        return true;
    }

    /// <summary>Whether further data arrives within the time (then the supposed prompt was part of a banner).</summary>
    private async Task<bool> MoreDataWithinAsync(TimeSpan wait, CancellationToken ct)
    {
        if (!await WaitForDataAsync(wait, ct).ConfigureAwait(false)) return false;
        await ReadMoreAsync(ct).ConfigureAwait(false);
        return true;
    }

    // Separate task: SSH.NET reads blocking; a time limit ends the waiting, the caller closes the session.
    private Task<int> ReadOnceAsync() => Task.Run(() => _stream.Read(_buffer, 0, _buffer.Length));

    private async Task SendRawAsync(string text, CancellationToken ct, bool audit = false)
    {
        if (_closed) throw Abort(Tr("Session is closed"));
        var bytes = Encoding.ASCII.GetBytes(text);
        await _stream.WriteAsync(bytes, ct).ConfigureAwait(false);
        await _stream.FlushAsync(ct).ConfigureAwait(false);
        if (audit) _audit.Record(Host, "SSH", text.Trim(), Tr("sent"));
    }

    /// <summary>Remove terminal control sequences (colors, cursor, line erasing) and control characters except line break and
    /// tab.</summary>
    internal static string Clean(string raw)
    {
        var sb = new StringBuilder(raw.Length);
        AppendClean(sb, raw);
        return sb.ToString();
    }

    /// <summary>
    /// Appends cleaned text. Backspace and "cursor left" (ESC[nD, Comware erases "---- More ----" this way) delete characters
    /// of the current line, including those from an earlier block; other control sequences are dropped.
    /// </summary>
    private static void AppendClean(StringBuilder sb, string raw)
    {
        var pos = 0;
        foreach (Match m in AnsiSequence().Matches(raw))
        {
            AppendPlain(sb, raw, pos, m.Index);
            pos = m.Index + m.Length;
            if (m.Groups["left"].Success)
                Backspace(sb, m.Groups["n"].Length > 0 && int.TryParse(m.Groups["n"].ValueSpan, out var n) ? Math.Min(n, 1000) : 1);
        }
        AppendPlain(sb, raw, pos, raw.Length);
    }

    private static void AppendPlain(StringBuilder sb, string raw, int from, int to)
    {
        for (var i = from; i < to; i++)
        {
            var c = raw[i];
            if (c == '\r') continue;
            if (c == '\b') Backspace(sb, 1);
            else if (c == '\n' || c == '\t' || c >= ' ' && c != '\x7F') sb.Append(c);
        }
    }

    private static void Backspace(StringBuilder sb, int count)
    {
        for (var i = 0; i < count && sb.Length > 0 && sb[^1] != '\n'; i++) sb.Length--;
    }

    /// <summary>CSI (with "cursor left" as a separate group), OSC (window title) and short ESC sequences.</summary>
    [GeneratedRegex(@"\x1B(?:\[(?<left>(?<n>[0-9]*)D)|\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1B]*(?:\x07|\x1B\\)|[()][A-Za-z0-9]|[=>78DEMc])", RegexOptions.CultureInvariant)]
    private static partial Regex AnsiSequence();

    /// <summary>Start of a control sequence whose rest is still missing (at the end of a block).</summary>
    [GeneratedRegex(@"^\x1B(?:\[[0-9;?]*[ -/]*|\][^\x07\x1B]{0,200}|[()])?$", RegexOptions.CultureInvariant)]
    private static partial Regex IncompleteSequence();

    private InvalidOperationException Abort(string reason)
    {
        _audit.Record(Host, "SSH", Tr("Device shell"), Tr("aborted"), reason);
        return new InvalidOperationException($"{Host}: {reason}");
    }

    public void Dispose()
    {
        _closed = true;
        // The blocking read ends when the data stream is closed; its exception is expected.
        _pendingRead?.ContinueWith(t => _ = t.Exception, TaskScheduler.Default);
        _stream.Dispose();
        _owner?.Dispose();
    }
}
