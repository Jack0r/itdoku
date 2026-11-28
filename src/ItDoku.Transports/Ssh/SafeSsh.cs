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
    private readonly string? _path;
    private readonly ConcurrentDictionary<string, string> _keys;
    private readonly Lock _lock = new();

    public SshHostKeyStore(string? path)
    {
        _path = path;
        _keys = path is not null && File.Exists(path)
            ? new(JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(path)) ?? [])
            : new();
    }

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
            File.WriteAllText(_path, JsonSerializer.Serialize(_keys, new JsonSerializerOptions { WriteIndented = true }));
        }
    }
}

/// <summary>
/// SSH nur lesend:
/// - Befehle an Geräte nur aus der Freigabeliste des Geräteprofils (<see cref="SshCommandPolicy"/>),
/// - Linux: ausschließlich mitgelieferte Skripte (<see cref="RemoteScript"/>) per "sh -s",
/// - Verbindung nur zur geprüften IP, Host-Schlüssel per TOFU.
/// </summary>
public sealed class SafeSsh : IDisposable
{
    private readonly SshClient _client;
    private readonly TransportSettings _ctx;
    private readonly IReadOnlyList<Regex> _allowed;
    public string Host { get; }

    private SafeSsh(SshClient client, TransportSettings ctx, string host, IReadOnlyList<Regex> allowed)
    {
        _client = client;
        _ctx = ctx;
        Host = host;
        _allowed = allowed;
    }

    public static async Task<SafeSsh> ConnectAsync(TransportSettings ctx, string host, int port, CredentialProfile credential,
        IReadOnlyList<Regex> allowedCommands, SshHostKeyStore hostKeys, CancellationToken ct)
    {
        AuthErrors.EnsureUsable(credential);
        var ip = await ScopedResolver.ResolveAllowedAsync(host, ctx.Scope, ct).ConfigureAwait(false);
        var user = credential.UserName ?? throw new ArgumentException("SSH-Profil ohne Benutzername");
        AuthenticationMethod auth = credential.Kind switch
        {
            CredentialKind.SshKey when credential.KeyFile is not null => new PrivateKeyAuthenticationMethod(user,
                credential.Secret is null ? new PrivateKeyFile(credential.KeyFile) : new PrivateKeyFile(credential.KeyFile, credential.RevealSecret())),
            CredentialKind.UserPassword => new PasswordAuthenticationMethod(user, credential.RevealSecret()),
            _ => throw new ArgumentException($"Profil {credential.Name} ist für SSH nicht geeignet"),
        };
        // Verbunden wird mit der geprüften IP, nicht erneut über den Namen.
        var info = new ConnectionInfo(ip.ToString(), port, user, auth) { Timeout = ctx.Timeout };
        var client = new SshClient(info);
        string? mismatch = null;
        client.HostKeyReceived += (_, e) =>
        {
            var fp = $"{e.HostKeyName} SHA256:{e.FingerPrintSHA256}";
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
        ctx.Audit.Record(host, "SSH", "Verbindung", "ok");
        return new SafeSsh(client, ctx, host, allowedCommands);
    }

    /// <summary>Führt einen freigegebenen Befehl aus und liefert die Ausgabe.</summary>
    public async Task<string> RunAsync(string command, CancellationToken ct)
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
        await cmd.ExecuteAsync(ct).ConfigureAwait(false);
        _ctx.Audit.Record(Host, "SSH", checkedCommand, $"Exit {cmd.ExitStatus}");
        return cmd.Result;
    }

    /// <summary>Überträgt ein mitgeliefertes Skript per stdin an "sh -s" (Linux-Collector).</summary>
    public async Task<string> RunScriptAsync(RemoteScript script, CancellationToken ct)
    {
        using var cmd = _client.CreateCommand("sh -s");
        cmd.CommandTimeout = _ctx.Timeout * 4;
        var execution = cmd.ExecuteAsync(ct);
        await using (var input = cmd.CreateInputStream())
        {
            var bytes = Encoding.UTF8.GetBytes(script.Text.Replace("\r\n", "\n"));
            await input.WriteAsync(bytes, ct).ConfigureAwait(false);
        }
        await execution.ConfigureAwait(false);
        _ctx.Audit.Record(Host, "SSH", $"Skript {script.Name}", $"Exit {cmd.ExitStatus}", $"SHA256 {script.Sha256}");
        return cmd.Result;
    }

    public void Dispose()
    {
        if (_client.IsConnected) _client.Disconnect();
        _client.Dispose();
    }
}
