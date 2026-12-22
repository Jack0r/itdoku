using System.Management.Automation;
using System.Management.Automation.Remoting;
using System.Management.Automation.Runspaces;
using ItDoku.Core;

namespace ItDoku.Transports.Windows;

/// <summary>
/// Runs a shipped read-only PowerShell script on a Windows target system (WinRM, Kerberos/Negotiate, without proxy). The script
/// runs on the target in the endpoint "Microsoft.PowerShell" (Windows PowerShell 5.1) and returns JSON as text.
/// For tests without WinRM it can also run locally.
/// </summary>
public static class SafePsRemoting
{
    public sealed record ScriptResult(string Json, IReadOnlyList<string> Warnings);

    public static async Task<ScriptResult> RunAsync(TransportSettings ctx, string computer, RemoteScript script, CredentialProfile? credential, CancellationToken ct)
    {
        AuthErrors.EnsureUsable(credential);
        // Second line of defense: embedded scripts are also checked before every execution.
        var problems = ScriptSafety.Analyze(script.Text);
        if (problems.Count > 0)
        {
            ctx.Audit.Record(computer, "PS-Remoting", Tr($"Script {script.Name}"), Tr("blocked"), string.Join("; ", problems));
            throw new ReadOnlyViolationException(Tr($"Script {script.Name} is not strictly read-only: {string.Join("; ", problems)}"));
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
                ctx.Audit.Record(computer, "PS-Remoting", Tr($"Script {script.Name}"), Tr("Logon rejected"));
                throw AuthErrors.Fail(credential, computer, "WinRM", ex);
            }

            using var ps = PowerShell.Create();
            ps.Runspace = runspace;
            ps.AddScript(script.Text);
            // BeginStop instead of Stop: Stop() blocks the thread that triggers the cancellation (e.g. Ctrl+C).
            using var reg = ct.Register(() => ps.BeginStop(null, null));
            try
            {
                var output = await ps.InvokeAsync().ConfigureAwait(false);
                var json = string.Concat(output.Select(o => o?.BaseObject?.ToString()));
                var warnings = ps.Streams.Error.Select(e => e.ToString())
                    .Concat(ps.Streams.Warning.Select(w => w.Message))
                    .ToArray();
                ctx.Audit.Record(computer, "PS-Remoting", Tr($"Script {script.Name}"), warnings.Length == 0 ? "ok" : Tr($"ok, {warnings.Length} warnings"),
                    $"SHA256 {script.Sha256}");
                return new ScriptResult(json, warnings);
            }
            catch (Exception ex)
            {
                ctx.Audit.Record(computer, "PS-Remoting", Tr($"Script {script.Name}"), ct.IsCancellationRequested ? Tr("aborted") : Tr("Error"), ex.GetType().Name);
                // A stopped pipeline run throws PipelineStoppedException; pass it on as a cancellation.
                ct.ThrowIfCancellationRequested();
                throw;
            }
        }
    }
}
