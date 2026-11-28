using System.Management.Automation;
using System.Management.Automation.Remoting;
using System.Management.Automation.Runspaces;
using ItDoku.Core;

namespace ItDoku.Transports.Windows;

/// <summary>
/// Führt ein mitgeliefertes, lesendes PowerShell-Skript auf einem Windows-Zielsystem aus
/// (WinRM, Kerberos/Negotiate, ohne Proxy). Das Skript läuft auf dem Ziel im Endpunkt
/// "Microsoft.PowerShell" (Windows PowerShell 5.1) und liefert JSON als Text zurück.
/// Für Tests ohne WinRM kann es auch lokal laufen.
/// </summary>
public static class SafePsRemoting
{
    public sealed record ScriptResult(string Json, IReadOnlyList<string> Warnings);

    public static async Task<ScriptResult> RunAsync(TransportSettings ctx, string computer, RemoteScript script, CredentialProfile? credential, CancellationToken ct)
    {
        AuthErrors.EnsureUsable(credential);
        // Zweite Verteidigungslinie: Auch eingebettete Skripte werden vor jeder Ausführung geprüft.
        var problems = ScriptSafety.Analyze(script.Text);
        if (problems.Count > 0)
        {
            ctx.Audit.Record(computer, "PS-Remoting", $"Skript {script.Name}", "blockiert", string.Join("; ", problems));
            throw new ReadOnlyViolationException($"Skript {script.Name} ist nicht rein lesend: {string.Join("; ", problems)}");
        }

        Runspace runspace;
        if (ScopedResolver.IsLocalName(computer))
        {
            runspace = RunspaceFactory.CreateRunspace(InitialSessionState.CreateDefault2());
        }
        else
        {
            await ScopedResolver.EnsureAllAddressesAllowedAsync(computer, ctx.Scope, ct).ConfigureAwait(false);
            PSCredential? psCred = null;
            if (credential is { Kind: CredentialKind.UserPassword, Secret: not null })
                psCred = new PSCredential(credential.UserName ?? "", credential.Secret);
            var info = new WSManConnectionInfo(
                new Uri($"http://{computer}:5985/wsman"),
                "http://schemas.microsoft.com/powershell/Microsoft.PowerShell",
                psCred)
            {
                AuthenticationMechanism = AuthenticationMechanism.Default,
                ProxyAccessType = ProxyAccessType.NoProxyServer,
                OpenTimeout = (int)ctx.Timeout.TotalMilliseconds,
                OperationTimeout = (int)ctx.Timeout.TotalMilliseconds * 4,
            };
            runspace = RunspaceFactory.CreateRunspace(info);
        }

        using (runspace)
        {
            try
            {
                await Task.Run(runspace.Open, ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (AuthErrors.IsAuthFailure(ex))
            {
                ctx.Audit.Record(computer, "PS-Remoting", $"Skript {script.Name}", "Anmeldung abgelehnt");
                throw AuthErrors.Fail(credential, computer, "WinRM", ex);
            }

            using var ps = PowerShell.Create();
            ps.Runspace = runspace;
            ps.AddScript(script.Text);
            // BeginStop statt Stop: Stop() blockiert den Thread, der den Abbruch auslöst (z. B. Strg+C).
            using var reg = ct.Register(() => ps.BeginStop(null, null));
            try
            {
                var output = await ps.InvokeAsync().ConfigureAwait(false);
                var json = string.Concat(output.Select(o => o?.BaseObject?.ToString()));
                var warnings = ps.Streams.Error.Select(e => e.ToString())
                    .Concat(ps.Streams.Warning.Select(w => w.Message))
                    .ToArray();
                ctx.Audit.Record(computer, "PS-Remoting", $"Skript {script.Name}", warnings.Length == 0 ? "ok" : $"ok, {warnings.Length} Hinweise",
                    $"SHA256 {script.Sha256}");
                return new ScriptResult(json, warnings);
            }
            catch (Exception ex)
            {
                ctx.Audit.Record(computer, "PS-Remoting", $"Skript {script.Name}", ct.IsCancellationRequested ? "abgebrochen" : "Fehler", ex.GetType().Name);
                // Ein gestoppter Pipeline-Lauf wirft PipelineStoppedException; als Abbruch weitergeben.
                ct.ThrowIfCancellationRequested();
                throw;
            }
        }
    }
}
