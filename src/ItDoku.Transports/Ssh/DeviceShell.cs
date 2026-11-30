using System.Text;
using System.Text.RegularExpressions;
using ItDoku.Core;

namespace ItDoku.Transports.Ssh;

/// <summary>
/// Interaktive Geräte-Shell (Switches, Router) nur lesend. Viele Geräte haben keinen brauchbaren Exec-Kanal, blättern
/// seitenweise oder wechseln die Rechtestufe nur in derselben Sitzung (enable). Deshalb eine Shell, aber eng geführt:
/// - jede gesendete Befehlszeile geht durch die Freigabeliste des Geräteprofils (<see cref="SshCommandPolicy"/>),
/// - außer Befehlen sendet die Shell nur: ein Leerzeichen auf „weiter“-Abfragen (Pager, „Press any key“) und genau
///   einmal das enable-Kennwort auf eine Kennwortabfrage nach „enable“,
/// - ein Prompt im Konfigurationsmodus („(config…“, „(conf-if…“, Comware „[name]“) bricht sofort ab.
/// Arbeitet auf einem beliebigen Datenstrom, damit Tests ein Gerät nachspielen können.
/// </summary>
public sealed partial class DeviceShell : IDisposable
{
    /// <summary>Obergrenze je Befehl (eine große running-config hat wenige MB).</summary>
    internal int MaxOutputChars { get; init; } = 16 * 1024 * 1024;
    /// <summary>Obergrenze für Blätter-Abfragen je Befehl: Ein Gerät, das endlos „--More--“ zeigt, hält den Lauf nicht auf.</summary>
    internal int MaxPagerAnswers { get; init; } = 5000;
    /// <summary>Obergrenze für eine Zeile ohne Zeilenumbruch: Ein Gerät, das nie „\n“ sendet, füllt nicht den Speicher.</summary>
    internal int MaxPendingChars { get; init; } = 1024 * 1024;
    /// <summary>Wie lange nach einem möglichen Prompt keine weiteren Daten kommen dürfen, bevor er beim Anmelden gilt.</summary>
    internal TimeSpan SettleTime { get; init; } = TimeSpan.FromMilliseconds(400);

    private readonly Stream _stream;
    private readonly IAuditSink _audit;
    private readonly IReadOnlyList<Regex> _allowed;
    private readonly TimeSpan _timeout;
    private readonly IDisposable? _owner;
    /// <summary>Prompt-Muster der Plattform (z. B. MSA „#“, ETERNUS „CLI&gt;“); null: Switch-Prompts „name#“, „name&gt;“, „&lt;name&gt;“.</summary>
    private readonly Regex? _promptPattern;
    private readonly byte[] _buffer = new byte[65536];
    private readonly Decoder _decoder = new UTF8Encoding(false).GetDecoder();
    private readonly StringBuilder _text = new();
    /// <summary>Angefangene Steuerfolge am Ende eines Blocks; wird mit dem nächsten Block bereinigt.</summary>
    private string _carry = "";
    private Task<int>? _pendingRead;
    private bool _closed;

    public string Host { get; }

    /// <summary>Zuletzt gesehener Prompt ohne Leerraum am Ende, z. B. „sw01#“ oder „&lt;HPE&gt;“.</summary>
    public string Prompt { get; private set; } = "";

    /// <summary>Prompt endet auf „#“: privilegierte Stufe (Cisco, Aruba, Dell); bei Comware ohne Bedeutung.</summary>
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

    /// <summary>Wartet auf den ersten Prompt; beantwortet dabei „Press any key“ (ProCurve) mit einem Leerzeichen.</summary>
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
                if (++answers > 3) throw Abort("Gerät fragt wiederholt nach einer Taste");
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
                    _audit.Record(Host, "SSH", "Geräte-Shell", "ok", $"Prompt {Prompt}");
                    return;
                }
                // Es kam noch etwas (Banner-Zeile oder nur unsichtbare Steuerfolgen): Puffer neu prüfen, ohne erneut zu warten.
                needRead = false;
            }
            if (_text.Length > 64 * 1024) throw Abort("kein Prompt nach der Anmeldung erkannt");
        }
    }

    /// <summary>
    /// Wechselt mit „enable“ in die privilegierte Stufe (Cisco IOS). Das Kennwort geht genau einmal hinaus und nur auf eine
    /// Kennwortabfrage. Fragt das Gerät nach einem Benutzernamen, erneut nach dem Kennwort oder meldet einen Fehler, bleibt es
    /// bei der bisherigen Stufe; der Aufrufer muss die Sitzung dann schließen (die Abfrage steht noch offen).
    /// </summary>
    /// <returns>true, wenn der Prompt danach auf „#“ endet.</returns>
    public async Task<bool> EnableAsync(Func<string> secret, CancellationToken ct)
    {
        if (Privileged) return true;
        if (!Prompt.EndsWith('>') || Prompt.StartsWith('<')) return false;
        // Nur druckbares ASCII: Ein Zeilenumbruch im Kennwort schickte den Rest als ungeprüfte Befehlszeile,
        // Umlaute kämen als „?“ an (sicherer Fehlversuch, womöglich Sperre).
        if (!IsSendableSecret(secret()))
        {
            _audit.Record(Host, "SSH", "enable", "nicht gesendet", "enable-Kennwort enthält Zeichen außerhalb von ASCII");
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
                _audit.Record(Host, "SSH", "enable", ok ? "ok" : "abgelehnt");
                return ok;
            }
            if (EnablePasswordPrompt().IsMatch(last))
            {
                if (sent)
                {
                    // Zweite Abfrage: Das Kennwort war falsch. Nicht noch einmal senden (Sperre, Alarm).
                    _audit.Record(Host, "SSH", "enable", "abgelehnt");
                    return false;
                }
                Consume();
                sent = true;
                await SendRawAsync(secret() + "\r", ct, audit: false).ConfigureAwait(false);
                continue;
            }
            if (UserNamePrompt().IsMatch(last))
            {
                _audit.Record(Host, "SSH", "enable", "abgelehnt", "Gerät fragt nach Benutzername");
                return false;
            }
        }
        throw Abort("Zeitlimit bei enable");
    }

    /// <summary>Ob ein Kennwort so hinausgehen kann: nicht leer, nur druckbares ASCII (0x20–0x7E).</summary>
    public static bool IsSendableSecret(string? secret) => !string.IsNullOrEmpty(secret) && secret.All(c => c is >= ' ' and <= '~');

    /// <summary>Führt einen freigegebenen Befehl aus und liefert seine Ausgabe ohne Echo und Prompt.</summary>
    public async Task<string> RunAsync(string command, CancellationToken ct)
    {
        string checkedCommand;
        try
        {
            checkedCommand = SshCommandPolicy.Validate(command, _allowed);
        }
        catch (ReadOnlyViolationException ex)
        {
            _audit.Record(Host, "SSH", "(abgelehnter Befehl)", "blockiert", ex.Message);
            throw;
        }
        if (Prompt.Length == 0) throw new InvalidOperationException("Geräte-Shell nicht gestartet");
        Consume();
        await SendRawAsync(checkedCommand + "\r", ct, audit: false).ConfigureAwait(false);
        var output = new StringBuilder();
        var answers = 0;
        var needRead = true;
        while (true)
        {
            // Das Zeitlimit gilt für Stille (in ReadMoreAsync), nicht für lange Ausgaben.
            if (needRead) await ReadMoreAsync(ct).ConfigureAwait(false);
            needRead = true;
            // Vollständige Zeilen übernehmen; die letzte (unvollständige) bleibt für die Prompt-Erkennung stehen.
            var lastBreak = LastIndexOf(_text, '\n');
            if (lastBreak >= 0)
            {
                output.Append(_text, 0, lastBreak + 1);
                _text.Remove(0, lastBreak + 1);
                if (output.Length > MaxOutputChars) throw Abort($"Ausgabe von „{checkedCommand}“ größer als {MaxOutputChars:N0} Zeichen");
            }
            var trimmed = _text.ToString().TrimEnd();
            if (IsContinuePrompt(trimmed))
            {
                if (++answers > MaxPagerAnswers) throw Abort($"zu viele Seiten bei „{checkedCommand}“");
                _text.Clear();
                await SendRawAsync(" ", ct, audit: false).ConfigureAwait(false);
                continue;
            }
            if (ConfigPrompt(trimmed))
            {
                // Eine Ausgabezeile wie „[Info]“ kann genau an einer Blockgrenze enden: Nur ein Prompt, nach dem das Gerät schweigt, zählt.
                if (await MoreDataWithinAsync(SettleTime, ct).ConfigureAwait(false))
                {
                    needRead = false;
                    continue;
                }
                throw Abort($"Gerät meldet Konfigurationsmodus ({Shown(trimmed)})");
            }
            if (trimmed == Prompt)
            {
                // Ein Plattform-Prompt wie „#“ (MSA) kann auch eine Ausgabezeile sein, die genau an einer Blockgrenze endet:
                // Er zählt erst, wenn das Gerät danach schweigt.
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

    // ---------- Erkennung ----------

    /// <summary>
    /// Prompt nach der Anmeldung: „name&gt;“, „name#“ (Cisco, Aruba, Dell) oder „&lt;name&gt;“ (Comware). Beginnt mit Buchstabe
    /// oder Ziffer, ohne Leerzeichen; so zählen Zierzeilen eines Banners („#####“) nicht.
    /// </summary>
    [GeneratedRegex(@"^(?:[A-Za-z0-9][\w.\-/:@~()]{0,63}[>#]|<[A-Za-z0-9][\w.\-/:@~]{0,63}>)$", RegexOptions.CultureInvariant)]
    private static partial Regex PromptPattern();

    [GeneratedRegex(@"^(?:enable\s+)?(?:password|passwort|kennwort)\s*:$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex EnablePasswordPrompt();

    [GeneratedRegex(@"^(?:user\s*name|username|login|benutzer(?:name)?)\s*:$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex UserNamePrompt();

    /// <summary>
    /// Pager und Tastenabfragen am Zeilenanfang: Cisco/Dell „--More--“, Comware „---- More ----“, ProCurve „-- MORE --, next
    /// page…“. Verankert, damit „--more--“ mitten in einer Beschreibung kein Leerzeichen auslöst und keine Zeile verwirft.
    /// </summary>
    [GeneratedRegex(@"^\s*(?:-{2,}\s*more\s*-{2,}.*|press any key to continue.*)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ContinuePattern();

    internal static bool IsContinuePrompt(string line) => line.Length < 200 && ContinuePattern().IsMatch(line);

    /// <summary>
    /// Konfigurationsmodus: ein Prompt mit Klammer („sw01(config)#“, „sw01(config-if)#“, Dell „OS10(conf-if-eth1/1/1)#“,
    /// Cisco „(dhcp-config)#“, ProCurve „HP-2920(eth-1)#“) oder Comware/Huawei-Systemansicht „[HPE]“, „[~HUAWEI]“.
    /// Im Ausführungsmodus hat keine der Plattformen eine Klammer im Prompt.
    /// </summary>
    internal static bool ConfigPrompt(string line) =>
        line.Length <= 80 && (ParenthesisPrompt().IsMatch(line) || ComwareSystemView().IsMatch(line));

    [GeneratedRegex(@"^[^\s()]+\([^\s]*\)[#>]$", RegexOptions.CultureInvariant)]
    private static partial Regex ParenthesisPrompt();

    [GeneratedRegex(@"^\[[^\]\s]{1,78}\]$", RegexOptions.CultureInvariant)]
    private static partial Regex ComwareSystemView();

    /// <summary>Geräte-Text in Meldungen kurz halten: Er landet ungeschwärzt in Audit-Log und Hinweisen.</summary>
    private static string Shown(string text) => text.Length <= 40 ? text : text[..40] + "…";

    /// <summary>Ein Prompt desselben Geräts (gleicher Name, andere Stufe), z. B. nach enable „sw01#“ statt „sw01&gt;“.</summary>
    private bool IsPrompt(string line)
    {
        if (ConfigPrompt(line)) throw Abort("Gerät meldet Konfigurationsmodus");
        if (!PromptPattern().IsMatch(line)) return false;
        return PromptName(line) == PromptName(Prompt);
    }

    /// <summary>Gerätename aus einem Prompt: „sw01#“, „sw01&gt;“ und „&lt;sw01&gt;“ ergeben „sw01“.</summary>
    public static string PromptName(string prompt) => prompt.Trim().TrimEnd('>', '#').TrimStart('<');

    private void SetPrompt(string line)
    {
        var p = line.TrimEnd();
        if (ConfigPrompt(p)) throw Abort($"Gerät meldet Konfigurationsmodus ({Shown(p)})");
        Prompt = p;
    }

    /// <summary>Echo der Befehlszeile (erste Zeile, die auf den Befehl endet) entfernen.</summary>
    internal static string StripEcho(string output, string command)
    {
        var lines = output.Split('\n');
        var start = 0;
        if (lines.Length > 0 && lines[0].TrimEnd().EndsWith(command, StringComparison.Ordinal)) start = 1;
        return string.Join('\n', lines[start..]).TrimEnd('\n') + (lines.Length > start ? "\n" : "");
    }

    // ---------- Lesen und Schreiben ----------

    /// <summary>Letzte (noch unvollständige) Zeile des Puffers.</summary>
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

    /// <summary>Liest den nächsten Block (wartet höchstens das Zeitlimit) und hängt ihn bereinigt an.</summary>
    private async Task ReadMoreAsync(CancellationToken ct)
    {
        if (!await WaitForDataAsync(_timeout, ct).ConfigureAwait(false)) throw Abort("Zeitlimit: Gerät antwortet nicht");
        _pendingRead = null;
        var n = await _pendingReadDone!.ConfigureAwait(false);
        _pendingReadDone = null;
        if (n <= 0)
        {
            _closed = true;
            throw Abort("Gerät hat die Sitzung beendet");
        }
        var chars = new char[_decoder.GetCharCount(_buffer, 0, n)];
        _decoder.GetChars(_buffer, 0, n, chars, 0);
        var chunk = _carry + new string(chars);
        _carry = "";
        // Eine am Blockende abgeschnittene Steuerfolge zurückhalten, sonst bliebe „[24;1H“ als Text stehen.
        var esc = chunk.LastIndexOf('\x1B');
        if (esc >= 0 && IncompleteSequence().IsMatch(chunk[esc..]))
        {
            _carry = chunk[esc..];
            chunk = chunk[..esc];
        }
        AppendClean(_text, chunk);
        if (_text.Length > MaxPendingChars) throw Abort("Gerät sendet Text ohne Zeilenende");
    }

    private Task<int>? _pendingReadDone;

    /// <summary>Wartet höchstens <paramref name="wait"/> auf den laufenden (oder einen neuen) Lesevorgang.</summary>
    /// <returns>true, wenn Daten (oder das Ende der Sitzung) da sind; der Vorgang liegt dann in <see cref="_pendingReadDone"/>.</returns>
    private async Task<bool> WaitForDataAsync(TimeSpan wait, CancellationToken ct)
    {
        var read = _pendingRead ??= ReadOnceAsync();
        // Den Wartezeit-Timer nach dem Lesen abbrechen: Sonst liefe bei vielen kleinen Blöcken je Block ein Timer weiter.
        using var delay = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var done = await Task.WhenAny(read, Task.Delay(wait, delay.Token)).ConfigureAwait(false);
        delay.Cancel();
        ct.ThrowIfCancellationRequested();
        if (done != read) return false;
        _pendingReadDone = read;
        return true;
    }

    /// <summary>Ob innerhalb der Zeit weitere Daten kommen (dann war der vermeintliche Prompt Teil eines Banners).</summary>
    private async Task<bool> MoreDataWithinAsync(TimeSpan wait, CancellationToken ct)
    {
        if (!await WaitForDataAsync(wait, ct).ConfigureAwait(false)) return false;
        await ReadMoreAsync(ct).ConfigureAwait(false);
        return true;
    }

    // Eigener Task: SSH.NET liest blockierend; ein Zeitlimit beendet das Warten, die Sitzung schließt der Aufrufer.
    private Task<int> ReadOnceAsync() => Task.Run(() => _stream.Read(_buffer, 0, _buffer.Length));

    private async Task SendRawAsync(string text, CancellationToken ct, bool audit = false)
    {
        if (_closed) throw Abort("Sitzung ist geschlossen");
        var bytes = Encoding.ASCII.GetBytes(text);
        await _stream.WriteAsync(bytes, ct).ConfigureAwait(false);
        await _stream.FlushAsync(ct).ConfigureAwait(false);
        if (audit) _audit.Record(Host, "SSH", text.Trim(), "gesendet");
    }

    /// <summary>Terminal-Steuerfolgen (Farben, Cursor, Zeilenlöschen) und Steuerzeichen außer Zeilenumbruch und Tab entfernen.</summary>
    internal static string Clean(string raw)
    {
        var sb = new StringBuilder(raw.Length);
        AppendClean(sb, raw);
        return sb.ToString();
    }

    /// <summary>
    /// Hängt bereinigten Text an. Rücktaste und „Cursor nach links“ (ESC[nD, Comware löscht so „---- More ----“) löschen
    /// Zeichen der aktuellen Zeile, auch solche aus einem früheren Block; andere Steuerfolgen fallen weg.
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

    /// <summary>CSI (mit „Cursor nach links“ als eigener Gruppe), OSC (Fenstertitel) und kurze ESC-Folgen.</summary>
    [GeneratedRegex(@"\x1B(?:\[(?<left>(?<n>[0-9]*)D)|\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1B]*(?:\x07|\x1B\\)|[()][A-Za-z0-9]|[=>78DEMc])", RegexOptions.CultureInvariant)]
    private static partial Regex AnsiSequence();

    /// <summary>Anfang einer Steuerfolge, deren Rest noch fehlt (am Ende eines Blocks).</summary>
    [GeneratedRegex(@"^\x1B(?:\[[0-9;?]*[ -/]*|\][^\x07\x1B]{0,200}|[()])?$", RegexOptions.CultureInvariant)]
    private static partial Regex IncompleteSequence();

    private InvalidOperationException Abort(string reason)
    {
        _audit.Record(Host, "SSH", "Geräte-Shell", "abgebrochen", reason);
        return new InvalidOperationException($"{Host}: {reason}");
    }

    public void Dispose()
    {
        _closed = true;
        // Der blockierende Lesevorgang endet mit dem Schließen des Datenstroms; seine Ausnahme ist erwartet.
        _pendingRead?.ContinueWith(t => _ = t.Exception, TaskScheduler.Default);
        _stream.Dispose();
        _owner?.Dispose();
    }
}
