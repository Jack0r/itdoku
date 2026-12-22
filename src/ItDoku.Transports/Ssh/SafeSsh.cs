using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using ItDoku.Core;
using Renci.SshNet;
using Renci.SshNet.Common;

namespace ItDoku.Transports.Ssh;

/// <summary>Host keys by "trust on first use" per customer, one entry per host (see <see cref="TofuStore"/>).</summary>
public sealed class SshHostKeyStore(string? path) : TofuStore(path)
{
    public const string FileName = "ssh-hostkeys.json";

    /// <summary>The customer's file (folder with their run folders).</summary>
    public static string PathIn(string customerDirectory) => Path.Combine(customerDirectory, FileName);
}

/// <summary>Result of a command in its own channel: output, exit status (null on time limit) and start of the error
/// output.</summary>
public sealed record SshExecResult(string Output, int? ExitStatus, string Error, bool TimedOut);

/// <summary>
/// SSH read-only:
/// - Commands to devices only from the allow list of the device profile (<see cref="SshCommandPolicy"/>),
/// - Linux: exclusively shipped scripts (<see cref="RemoteScript"/>) via "sh -s",
/// - connection only to the checked IP, host key via TOFU.
/// </summary>
public sealed partial class SafeSsh : IDisposable
{
    private readonly SshClient _client;
    private readonly TransportSettings _ctx;
    private readonly IReadOnlyList<Regex> _allowed;
    public string Host { get; }

    /// <summary>The host key was already known before this connection (and matched); false on first contact.</summary>
    public bool HostKeyKnown { get; }

    /// <summary>Fingerprint of the host key ("ssh-ed25519 SHA256:…"), e.g. to recognize several addresses of the same
    /// device.</summary>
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
        var user = credential.UserName ?? throw new ArgumentException(Tr("SSH profile without a username"));
        AuthenticationMethod[] auth = credential.Kind switch
        {
            CredentialKind.SshKey when credential.KeyFile is not null =>
            [
                new PrivateKeyAuthenticationMethod(user, credential.Secret is null || credential.Secret.Length == 0
                    ? new PrivateKeyFile(credential.KeyFile)
                    : new PrivateKeyFile(credential.KeyFile, credential.RevealSecret())),
            ],
            // Many servers ask for the password only via "keyboard-interactive" (PAM).
            CredentialKind.UserPassword => [PasswordMethod(user, credential), KeyboardInteractive(user, credential)],
            _ => throw new ArgumentException(Tr($"Profile {credential.Name} is not suitable for SSH")),
        };
        // The connection goes to the checked IP, not via the name again.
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
            ctx.Audit.Record(host, "SSH", Tr("Connection"), Tr("Logon rejected"));
            throw AuthErrors.Fail(credential, host, "SSH", ex);
        }
        catch (Exception) when (mismatch is not null)
        {
            client.Dispose();
            ctx.Audit.Record(host, "SSH", Tr("Connection"), Tr("aborted"), Tr($"Host key differs: {mismatch}"));
            throw new IdentityChangedException(Tr($"{host}: the SSH host key has changed ({mismatch}). Canceled because of a possible "
                                                  + $"man-in-the-middle. If the change is expected (reinstallation, firmware update), "
                                                  + $"forget the stored key under \"Advanced\" or with itdoku-cli forget."));
        }
        catch
        {
            client.Dispose();
            throw;
        }
        ctx.Audit.Record(host, "SSH", Tr("Connection"), "ok", known ? Tr("Host key known") : Tr("Host key newly stored"));
        return new SafeSsh(client, ctx, host, allowedCommands, known) { HostKeyFingerprint = seen };
    }

    /// <summary>
    /// Answers with the password only to a hidden prompt that asks for a password. Any other prompt (one-time code,
    /// confirmation) gets an empty answer: the password must not end up in a field that expects something else.
    /// </summary>
    private static KeyboardInteractiveAuthenticationMethod KeyboardInteractive(string user, CredentialProfile credential)
    {
        var method = new KeyboardInteractiveAuthenticationMethod(user);
        var changing = false;
        method.AuthenticationPrompt += (_, e) =>
        {
            // If a round mentions a password change (PAM: "Password expired"), no prompt gets the password from then on.
            if (IsPasswordChangeText(e.Instruction) || e.Prompts.Any(p => IsPasswordChangeText(PromptText(p.Request)))) changing = true;
            foreach (var prompt in e.Prompts)
                prompt.Response = !changing && IsPasswordPrompt(prompt.Request, prompt.IsEchoed) ? credential.RevealSecret() : "";
        };
        return method;
    }

    /// <summary>
    /// Password method without password change: if the server reports the password as expired, the logon is aborted instead of
    /// letting SSH.NET request a change (that would be writing).
    /// </summary>
    private static PasswordAuthenticationMethod PasswordMethod(string user, CredentialProfile credential)
    {
        var method = new PasswordAuthenticationMethod(user, credential.RevealSecret());
        method.PasswordExpired += (_, _) => throw new SshAuthenticationException(Tr("Password expired; ITDoku does not change it."));
        return method;
    }

    /// <summary>
    /// Hidden prompt for the logon password. Only the text after "…'s" is checked (user and host as in "newman@srv's password:"
    /// do not count), words as whole words. Questions for a new password (expired) or for the current one for a change never
    /// get the password.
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
    /// Runs an allowed command in its own channel (Nimble). Returns output, exit status and the start of the error output: a
    /// rejected query usually comes back there with empty output and a non-zero exit. A time limit cancels only this command
    /// (partial output is kept).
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
            _ctx.Audit.Record(Host, "SSH", Tr("(rejected command)"), Tr("blocked"), ex.Message);
            throw;
        }
        using var cmd = _client.CreateCommand(checkedCommand);
        cmd.CommandTimeout = _ctx.Timeout;
        var execution = cmd.ExecuteAsync(ct);
        // As for the script: read output with a limit, otherwise SSH.NET would buffer everything a device sends.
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
            _ctx.Audit.Record(Host, "SSH", checkedCommand, Tr("aborted"), ex.Message);
            await TryCancelAsync(cmd).ConfigureAwait(false);
            throw new InvalidOperationException(Tr($"{Host}: {ex.Message}; query canceled."), ex);
        }
        catch (SshOperationTimeoutException)
        {
            _ctx.Audit.Record(Host, "SSH", checkedCommand, Tr("timeout"));
            await TryCancelAsync(cmd).ConfigureAwait(false);
            lock (output) lock (errors) return new SshExecResult(Decode(output), null, ErrorHead(errors), TimedOut: true);
        }
        int? exit = cmd.ExitStatus;
        _ctx.Audit.Record(Host, "SSH", checkedCommand, $"Exit {exit}");
        return new SshExecResult(Decode(output), exit, ErrorHead(errors), TimedOut: false);
    }

    /// <summary>Start of the error output, for hints; device text, therefore short.</summary>
    private static string ErrorHead(MemoryStream errors)
    {
        var text = Decode(errors).Trim();
        return TextLimit.Shorten(text, 120);
    }

    /// <summary>
    /// Opens an interactive device shell (switches, routers) with the same allow list as <see cref="RunAsync"/>.
    /// Wide terminal so that long lines (descriptions, configuration) do not wrap.
    /// </summary>
    /// <param name="promptPattern">Prompt of the platform if it does not look like that of switches (MSA "#", ETERNUS
    /// "CLI&gt;").</param>
    public async Task<DeviceShell> OpenDeviceShellAsync(CancellationToken ct, Regex? promptPattern = null)
    {
        if (_allowed.Count == 0) throw new ReadOnlyViolationException(Tr("Device shell without permitted commands"));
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

    /// <summary>Allowed switches for shipped scripts (as $1): lowercase letters only, no whitespace, no shell
    /// characters.</summary>
    private static readonly Regex ScriptArgument = new("^[a-z]{1,16}$", RegexOptions.CultureInvariant);

    /// <summary>
    /// Sends a shipped script via stdin to "sh -s" (Linux collector); <paramref name="argument"/> becomes $1.
    /// The command itself is fixed: there is no way to run own text as a command.
    /// </summary>
    public async Task<string> RunScriptAsync(RemoteScript script, CancellationToken ct, string? argument = null, TimeSpan? timeout = null)
    {
        if (argument is not null && !ScriptArgument.IsMatch(argument))
        {
            _ctx.Audit.Record(Host, "SSH", Tr($"Script {script.Name}"), Tr("blocked"), Tr("switch not permitted"));
            throw new ReadOnlyViolationException(Tr($"Switch not permitted for {script.Name}"));
        }
        // As with PowerShell: every script is checked before sending, in addition to the checksum in the collector.
        if (ShellScriptSafety.Analyze(script.ShellText) is { Count: > 0 } findings)
        {
            _ctx.Audit.Record(Host, "SSH", Tr($"Script {script.Name}"), Tr("blocked"), string.Join("; ", findings.Take(3)));
            throw new ReadOnlyViolationException(Tr($"Script {script.Name} not permitted: {findings[0]}"));
        }
        using var cmd = _client.CreateCommand(argument is null ? "sh -s" : $"sh -s -- {argument}");
        cmd.CommandTimeout = timeout ?? _ctx.Timeout * 4;
        var execution = cmd.ExecuteAsync(ct);
        // Read output with a limit already while it runs: a foreign server could otherwise send data until the time limit,
        // which SSH.NET buffers completely in memory. Error output is only counted and discarded.
        var output = new MemoryStream();
        var stdout = CopyLimitedAsync(cmd.OutputStream, output, MaxScriptOutputBytes, ct);
        var stderr = CopyLimitedAsync(cmd.ExtendedOutputStream, null, MaxScriptErrorBytes, ct);
        var label = Tr($"Script {script.Name}{(argument is null ? "" : " " + argument)}");
        try
        {
            await using (var input = cmd.CreateInputStream())
            {
                var bytes = Encoding.UTF8.GetBytes(script.ShellText);
                await input.WriteAsync(bytes, ct).ConfigureAwait(false);
            }
            // The first error (limit, time limit) ends the waiting, not only the end of the command.
            await FirstFailureAsync([execution, stdout, stderr]).ConfigureAwait(false);
        }
        catch (InvalidDataException ex)
        {
            _ctx.Audit.Record(Host, "SSH", label, Tr("aborted"), ex.Message);
            await TryCancelAsync(cmd).ConfigureAwait(false);
            throw new InvalidOperationException(Tr($"{Host}: {ex.Message}; query canceled."), ex);
        }
        catch (SshOperationTimeoutException)
        {
            // Keep partial output: the collector recognizes from the missing end section that it is incomplete.
            _ctx.Audit.Record(Host, "SSH", label, Tr("timeout"), $"SHA256 {script.ShellSha256}");
            await TryCancelAsync(cmd).ConfigureAwait(false);
            lock (output) return Decode(output);
        }
        _ctx.Audit.Record(Host, "SSH", label, $"Exit {cmd.ExitStatus}", $"SHA256 {script.ShellSha256}");
        return Decode(output);
    }

    private static string Decode(MemoryStream output) => Encoding.UTF8.GetString(output.GetBuffer(), 0, (int)output.Length);

    /// <summary>Despite its name CancelAsync is synchronous and waits at most briefly for the server's reply.</summary>
    private static Task TryCancelAsync(SshCommand cmd)
    {
        try { cmd.CancelAsync(forceKill: true, millisecondsTimeout: 2000); }
        catch (Exception) { /* The connection is about to be closed anyway. */ }
        return Task.CompletedTask;
    }

    /// <summary>Waits for all tasks; if one fails, fails immediately with its error.</summary>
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

    /// <summary>Limits for the output of a script (the Linux script typically delivers under 1 MB).</summary>
    internal const int MaxScriptOutputBytes = 16 * 1024 * 1024;
    internal const int MaxScriptErrorBytes = 1024 * 1024;

    /// <summary>
    /// Copies to the end, at most <paramref name="max"/> bytes, to <paramref name="sink"/> (null = discard); beyond that <see
    /// cref="InvalidDataException"/>. Writes to the target under a lock so that a partial output stays readable.
    /// </summary>
    internal static async Task CopyLimitedAsync(Stream stream, MemoryStream? sink, int max, CancellationToken ct)
    {
        var chunk = new byte[81920];
        long total = 0;
        int n;
        while ((n = await stream.ReadAsync(chunk, ct).ConfigureAwait(false)) > 0)
        {
            total += n;
            if (total > max) throw new InvalidDataException(Tr($"Output larger than {max / (1024 * 1024)} MB"));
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
