using System.Collections.Concurrent;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using ItDoku.Core;
using Renci.SshNet;
using Renci.SshNet.Common;

namespace ItDoku.Transports.Ssh;

/// <summary>
/// Host-Schlüssel nach "Trust on first use" je Projekt: Der erste Kontakt wird gespeichert,
/// ein später abweichender Schlüssel führt zum Abbruch (möglicher Mittelsmann).
/// Liegt im Projektordner, nicht im Benutzerprofil.
/// </summary>
public sealed class SshHostKeyStore
{
    public const string FileName = "ssh-hostkeys.json";

    private readonly string? _path;
    private readonly ConcurrentDictionary<string, string> _keys;
    /// <summary>Hosts, deren Schlüssel schon vor diesem Lauf gespeichert war (nur diese gelten als bestätigt).</summary>
    private readonly HashSet<string> _before;
    private readonly Lock _lock = new();

    /// <remarks>
    /// Ein Schlüssel je Host, mit seinem Typ: Bietet der Server später einen anderen Typ an, gilt das als Abweichung
    /// (sonst könnte ein Mittelsmann mit einem anderen Typ als „neu“ durchgehen). Eine unlesbare Datei bricht ab, statt
    /// still ohne die gespeicherten Schlüssel weiterzumachen.
    /// </remarks>
    public SshHostKeyStore(string? path)
    {
        _path = path;
        _keys = path is not null && File.Exists(path)
            ? new(JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(path)) ?? [])
            : new();
        _before = [.. _keys.Keys];
    }

    /// <summary>
    /// Ob der Schlüssel dieses Hosts schon vor diesem Lauf bekannt war. Ein im Lauf eben erst gespeicherter (erster Kontakt,
    /// z. B. beim vorigen Profil) zählt nicht: Er ist nicht bestätigt.
    /// </summary>
    public bool KnownBeforeRun(string host) => _before.Contains(host);

    /// <returns>true, wenn der Schlüssel bekannt oder neu ist; false bei Abweichung.</returns>
    public bool Verify(string host, string fingerprint)
    {
        var stored = _keys.GetOrAdd(host, fingerprint);
        if (stored != fingerprint) return false;
        Save();
        return true;
    }

    private void Save()
    {
        if (_path is null) return;
        lock (_lock)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(_path))!);
            // Erst vollständig schreiben, dann ersetzen: Ein Abbruch mittendrin hinterlässt keine halbe Datei.
            var temp = _path + ".neu";
            File.WriteAllText(temp, JsonSerializer.Serialize(_keys, new JsonSerializerOptions { WriteIndented = true }));
            File.Move(temp, _path, overwrite: true);
        }
    }
}

/// <summary>Ergebnis eines Befehls im eigenen Kanal: Ausgabe, Exit-Status (null bei Zeitlimit) und Anfang der Fehlerausgabe.</summary>
public sealed record SshExecResult(string Output, int? ExitStatus, string Error, bool TimedOut);

/// <summary>
/// SSH nur lesend:
/// - Befehle an Geräte nur aus der Freigabeliste des Geräteprofils (<see cref="SshCommandPolicy"/>),
/// - Linux: ausschließlich mitgelieferte Skripte (<see cref="RemoteScript"/>) per "sh -s",
/// - Verbindung nur zur geprüften IP, Host-Schlüssel per TOFU.
/// </summary>
public sealed partial class SafeSsh : IDisposable
{
    private readonly SshClient _client;
    private readonly TransportSettings _ctx;
    private readonly IReadOnlyList<Regex> _allowed;
    public string Host { get; }

    /// <summary>Der Host-Schlüssel war schon vor dieser Verbindung bekannt (und stimmte); false beim ersten Kontakt.</summary>
    public bool HostKeyKnown { get; }

    /// <summary>Fingerabdruck des Host-Schlüssels („ssh-ed25519 SHA256:…“), z. B. um mehrere Adressen desselben Geräts zu erkennen.</summary>
    public string? HostKeyFingerprint { get; private init; }

    private SafeSsh(SshClient client, TransportSettings ctx, string host, IReadOnlyList<Regex> allowed, bool hostKeyKnown)
    {
        _client = client;
        _ctx = ctx;
        Host = host;
        _allowed = allowed;
        HostKeyKnown = hostKeyKnown;
    }

    public static async Task<SafeSsh> ConnectAsync(TransportSettings ctx, string host, int port, CredentialProfile credential,
        IReadOnlyList<Regex> allowedCommands, SshHostKeyStore hostKeys, CancellationToken ct)
    {
        AuthErrors.EnsureUsable(credential);
        var ip = await ScopedResolver.ResolveAllowedAsync(host, ctx.Scope, ct).ConfigureAwait(false);
        var user = credential.UserName ?? throw new ArgumentException("SSH-Profil ohne Benutzername");
        AuthenticationMethod[] auth = credential.Kind switch
        {
            CredentialKind.SshKey when credential.KeyFile is not null =>
            [
                new PrivateKeyAuthenticationMethod(user, credential.Secret is null || credential.Secret.Length == 0
                    ? new PrivateKeyFile(credential.KeyFile)
                    : new PrivateKeyFile(credential.KeyFile, credential.RevealSecret())),
            ],
            // Viele Server fragen das Kennwort nur über „keyboard-interactive“ (PAM) ab.
            CredentialKind.UserPassword => [PasswordMethod(user, credential), KeyboardInteractive(user, credential)],
            _ => throw new ArgumentException($"Profil {credential.Name} ist für SSH nicht geeignet"),
        };
        // Verbunden wird mit der geprüften IP, nicht erneut über den Namen.
        var info = new ConnectionInfo(ip.ToString(), port, user, auth) { Timeout = ctx.Timeout };
        var client = new SshClient(info);
        var known = hostKeys.KnownBeforeRun(host);
        string? mismatch = null;
        string? seen = null;
        client.HostKeyReceived += (_, e) =>
        {
            var fp = $"{e.HostKeyName} SHA256:{e.FingerPrintSHA256}";
            seen = fp;
            e.CanTrust = hostKeys.Verify(host, fp);
            if (!e.CanTrust) mismatch = fp;
        };
        try
        {
            await client.ConnectAsync(ct).ConfigureAwait(false);
        }
        catch (SshAuthenticationException ex)
        {
            client.Dispose();
            ctx.Audit.Record(host, "SSH", "Verbindung", "Anmeldung abgelehnt");
            throw AuthErrors.Fail(credential, host, "SSH", ex);
        }
        catch (Exception) when (mismatch is not null)
        {
            client.Dispose();
            ctx.Audit.Record(host, "SSH", "Verbindung", "abgebrochen", $"Host-Schlüssel weicht ab: {mismatch}");
            throw new InvalidOperationException($"{host}: SSH-Host-Schlüssel hat sich geändert ({mismatch}). Abbruch wegen möglichem Mittelsmann.");
        }
        catch
        {
            client.Dispose();
            throw;
        }
        ctx.Audit.Record(host, "SSH", "Verbindung", "ok", known ? "Host-Schlüssel bekannt" : "Host-Schlüssel neu gespeichert");
        return new SafeSsh(client, ctx, host, allowedCommands, known) { HostKeyFingerprint = seen };
    }

    /// <summary>
    /// Antwortet mit dem Kennwort nur auf eine verdeckte Abfrage, die nach einem Kennwort fragt. Eine andere Abfrage (Einmalcode,
    /// Rückfrage) bekommt eine leere Antwort: Das Kennwort soll nicht in einem Feld landen, das etwas anderes erwartet.
    /// </summary>
    private static KeyboardInteractiveAuthenticationMethod KeyboardInteractive(string user, CredentialProfile credential)
    {
        var method = new KeyboardInteractiveAuthenticationMethod(user);
        var changing = false;
        method.AuthenticationPrompt += (_, e) =>
        {
            // Nennt eine Runde einen Kennwortwechsel (PAM: „Password expired“), bekommt ab da keine Abfrage mehr das Kennwort.
            if (IsPasswordChangeText(e.Instruction) || e.Prompts.Any(p => IsPasswordChangeText(PromptText(p.Request)))) changing = true;
            foreach (var prompt in e.Prompts)
                prompt.Response = !changing && IsPasswordPrompt(prompt.Request, prompt.IsEchoed) ? credential.RevealSecret() : "";
        };
        return method;
    }

    /// <summary>
    /// Kennwort-Methode ohne Kennwortwechsel: Meldet der Server das Kennwort als abgelaufen, bricht die Anmeldung ab, statt
    /// SSH.NET einen Wechsel anfragen zu lassen (das wäre Schreiben).
    /// </summary>
    private static PasswordAuthenticationMethod PasswordMethod(string user, CredentialProfile credential)
    {
        var method = new PasswordAuthenticationMethod(user, credential.RevealSecret());
        method.PasswordExpired += (_, _) => throw new SshAuthenticationException("Kennwort abgelaufen; ITDoku ändert es nicht.");
        return method;
    }

    /// <summary>
    /// Verdeckte Abfrage nach dem Anmeldekennwort. Geprüft wird nur der Text hinter „…'s“ (Benutzer und Host wie in
    /// „neumann@srv's password:“ zählen nicht), Wörter als ganze Wörter. Fragen nach einem neuen Kennwort (abgelaufen) oder
    /// dem aktuellen für einen Wechsel bekommen nie das Kennwort.
    /// </summary>
    internal static bool IsPasswordPrompt(string? request, bool echoed)
    {
        if (echoed || request is null) return false;
        var text = PromptText(request);
        return PasswordWord().IsMatch(text) && !IsPasswordChangeText(text);
    }

    private static string PromptText(string? request)
    {
        if (request is null) return "";
        var owner = request.LastIndexOf("'s ", StringComparison.Ordinal);
        return owner >= 0 ? request[(owner + 3)..] : request;
    }

    internal static bool IsPasswordChangeText(string? text) => text is not null && PasswordChangeWord().IsMatch(text);

    [GeneratedRegex(@"\b(password|passwort|kennwort|passphrase)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PasswordWord();

    [GeneratedRegex(@"\b(new|neu|neue[sn]?|retype|re-enter|again|repeat|wiederholen|erneut|expired|abgelaufen|change|ändern|current|aktuelle[sn]?|old|alte[sn]?)\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PasswordChangeWord();

    /// <summary>
    /// Führt einen freigegebenen Befehl in einem eigenen Kanal aus (Nimble). Liefert Ausgabe, Exit-Status und den Anfang der
    /// Fehlerausgabe: Eine abgelehnte Abfrage kommt dort meist mit leerer Ausgabe und Exit ungleich 0 zurück. Ein Zeitlimit
    /// bricht nur diesen Befehl ab (Teilausgabe bleibt).
    /// </summary>
    public async Task<SshExecResult> RunAsync(string command, CancellationToken ct)
    {
        string checkedCommand;
        try
        {
            checkedCommand = SshCommandPolicy.Validate(command, _allowed);
        }
        catch (ReadOnlyViolationException ex)
        {
            _ctx.Audit.Record(Host, "SSH", "(abgelehnter Befehl)", "blockiert", ex.Message);
            throw;
        }
        using var cmd = _client.CreateCommand(checkedCommand);
        cmd.CommandTimeout = _ctx.Timeout;
        var execution = cmd.ExecuteAsync(ct);
        // Wie beim Skript: Ausgabe mit Obergrenze lesen, sonst pufferte SSH.NET alles, was ein Gerät schickt.
        var output = new MemoryStream();
        var errors = new MemoryStream();
        var stdout = CopyLimitedAsync(cmd.OutputStream, output, MaxScriptOutputBytes, ct);
        var stderr = CopyLimitedAsync(cmd.ExtendedOutputStream, errors, MaxScriptErrorBytes, ct);
        try
        {
            await FirstFailureAsync([execution, stdout, stderr]).ConfigureAwait(false);
        }
        catch (InvalidDataException ex)
        {
            _ctx.Audit.Record(Host, "SSH", checkedCommand, "abgebrochen", ex.Message);
            await TryCancelAsync(cmd).ConfigureAwait(false);
            throw new InvalidOperationException($"{Host}: {ex.Message}; Abfrage abgebrochen.", ex);
        }
        catch (SshOperationTimeoutException)
        {
            _ctx.Audit.Record(Host, "SSH", checkedCommand, "Zeitlimit");
            await TryCancelAsync(cmd).ConfigureAwait(false);
            lock (output) lock (errors) return new SshExecResult(Decode(output), null, ErrorHead(errors), TimedOut: true);
        }
        int? exit = cmd.ExitStatus;
        _ctx.Audit.Record(Host, "SSH", checkedCommand, $"Exit {exit}");
        return new SshExecResult(Decode(output), exit, ErrorHead(errors), TimedOut: false);
    }

    /// <summary>Anfang der Fehlerausgabe, für Hinweise; Gerätetext, deshalb kurz.</summary>
    private static string ErrorHead(MemoryStream errors)
    {
        var text = Decode(errors).Trim();
        return text.Length <= 120 ? text : text[..120] + "…";
    }

    /// <summary>
    /// Öffnet eine interaktive Geräte-Shell (Switches, Router) mit derselben Freigabeliste wie <see cref="RunAsync"/>.
    /// Breites Terminal, damit lange Zeilen (Beschreibungen, Konfiguration) nicht umbrechen.
    /// </summary>
    /// <param name="promptPattern">Prompt der Plattform, wenn er nicht wie bei Switches aussieht (MSA „#“, ETERNUS „CLI&gt;“).</param>
    public async Task<DeviceShell> OpenDeviceShellAsync(CancellationToken ct, Regex? promptPattern = null)
    {
        if (_allowed.Count == 0) throw new ReadOnlyViolationException("Geräte-Shell ohne freigegebene Befehle");
        var stream = _client.CreateShellStream("vt100", 511, 200, 0, 0, 65536);
        var shell = new DeviceShell(stream, _ctx.Audit, Host, _allowed, _ctx.Timeout, promptPattern: promptPattern);
        try
        {
            await shell.StartAsync(ct).ConfigureAwait(false);
        }
        catch
        {
            shell.Dispose();
            throw;
        }
        return shell;
    }

    /// <summary>Erlaubte Schalter für mitgelieferte Skripte (als $1): nur Kleinbuchstaben, kein Leerraum, keine Shell-Zeichen.</summary>
    private static readonly Regex ScriptArgument = new("^[a-z]{1,16}$", RegexOptions.CultureInvariant);

    /// <summary>
    /// Überträgt ein mitgeliefertes Skript per stdin an "sh -s" (Linux-Collector); <paramref name="argument"/> wird zu $1.
    /// Der Befehl selbst ist fest: Es gibt keinen Weg, eigenen Text als Befehl auszuführen.
    /// </summary>
    public async Task<string> RunScriptAsync(RemoteScript script, CancellationToken ct, string? argument = null, TimeSpan? timeout = null)
    {
        if (argument is not null && !ScriptArgument.IsMatch(argument))
        {
            _ctx.Audit.Record(Host, "SSH", $"Skript {script.Name}", "blockiert", "unzulässiger Schalter");
            throw new ReadOnlyViolationException($"Unzulässiger Schalter für {script.Name}");
        }
        // Wie bei PowerShell: Jedes Skript wird vor dem Senden geprüft, zusätzlich zur Prüfsumme im Collector.
        if (ShellScriptSafety.Analyze(script.ShellText) is { Count: > 0 } findings)
        {
            _ctx.Audit.Record(Host, "SSH", $"Skript {script.Name}", "blockiert", string.Join("; ", findings.Take(3)));
            throw new ReadOnlyViolationException($"Skript {script.Name} nicht freigegeben: {findings[0]}");
        }
        using var cmd = _client.CreateCommand(argument is null ? "sh -s" : $"sh -s -- {argument}");
        cmd.CommandTimeout = timeout ?? _ctx.Timeout * 4;
        var execution = cmd.ExecuteAsync(ct);
        // Ausgabe schon während des Laufs mit Obergrenze lesen: Ein fremder Server könnte sonst bis zum Zeitlimit Daten
        // schicken, die SSH.NET vollständig im Speicher puffert. Fehlerausgabe wird nur gezählt und verworfen.
        var output = new MemoryStream();
        var stdout = CopyLimitedAsync(cmd.OutputStream, output, MaxScriptOutputBytes, ct);
        var stderr = CopyLimitedAsync(cmd.ExtendedOutputStream, null, MaxScriptErrorBytes, ct);
        var label = $"Skript {script.Name}{(argument is null ? "" : " " + argument)}";
        try
        {
            await using (var input = cmd.CreateInputStream())
            {
                var bytes = Encoding.UTF8.GetBytes(script.ShellText);
                await input.WriteAsync(bytes, ct).ConfigureAwait(false);
            }
            // Der erste Fehler (Obergrenze, Zeitlimit) beendet das Warten, nicht erst das Ende des Befehls.
            await FirstFailureAsync([execution, stdout, stderr]).ConfigureAwait(false);
        }
        catch (InvalidDataException ex)
        {
            _ctx.Audit.Record(Host, "SSH", label, "abgebrochen", ex.Message);
            await TryCancelAsync(cmd).ConfigureAwait(false);
            throw new InvalidOperationException($"{Host}: {ex.Message}; Abfrage abgebrochen.", ex);
        }
        catch (SshOperationTimeoutException)
        {
            // Teilausgabe behalten: Der Collector erkennt am fehlenden Endabschnitt, dass sie unvollständig ist.
            _ctx.Audit.Record(Host, "SSH", label, "Zeitlimit", $"SHA256 {script.ShellSha256}");
            await TryCancelAsync(cmd).ConfigureAwait(false);
            lock (output) return Decode(output);
        }
        _ctx.Audit.Record(Host, "SSH", label, $"Exit {cmd.ExitStatus}", $"SHA256 {script.ShellSha256}");
        return Decode(output);
    }

    private static string Decode(MemoryStream output) => Encoding.UTF8.GetString(output.GetBuffer(), 0, (int)output.Length);

    /// <summary>CancelAsync ist trotz des Namens synchron und wartet höchstens kurz auf die Antwort des Servers.</summary>
    private static Task TryCancelAsync(SshCommand cmd)
    {
        try { cmd.CancelAsync(forceKill: true, millisecondsTimeout: 2000); }
        catch (Exception) { /* Die Verbindung wird ohnehin gleich geschlossen. */ }
        return Task.CompletedTask;
    }

    /// <summary>Wartet auf alle Aufgaben; scheitert eine, sofort mit deren Fehler.</summary>
    internal static async Task FirstFailureAsync(IEnumerable<Task> tasks)
    {
        var pending = tasks.ToList();
        while (pending.Count > 0)
        {
            var done = await Task.WhenAny(pending).ConfigureAwait(false);
            pending.Remove(done);
            await done.ConfigureAwait(false);
        }
    }

    /// <summary>Obergrenzen für die Ausgabe eines Skripts (das Linux-Skript liefert typisch unter 1 MB).</summary>
    internal const int MaxScriptOutputBytes = 16 * 1024 * 1024;
    internal const int MaxScriptErrorBytes = 1024 * 1024;

    /// <summary>
    /// Kopiert bis zum Ende, höchstens <paramref name="max"/> Bytes, nach <paramref name="sink"/> (null = verwerfen);
    /// darüber <see cref="InvalidDataException"/>. Schreibt unter Sperre auf das Ziel, damit eine Teilausgabe lesbar bleibt.
    /// </summary>
    internal static async Task CopyLimitedAsync(Stream stream, MemoryStream? sink, int max, CancellationToken ct)
    {
        var chunk = new byte[81920];
        long total = 0;
        int n;
        while ((n = await stream.ReadAsync(chunk, ct).ConfigureAwait(false)) > 0)
        {
            total += n;
            if (total > max) throw new InvalidDataException($"Ausgabe größer als {max / (1024 * 1024)} MB");
            if (sink is not null)
                lock (sink) sink.Write(chunk, 0, n);
        }
    }

    public void Dispose()
    {
        if (_client.IsConnected) _client.Disconnect();
        _client.Dispose();
    }
}
