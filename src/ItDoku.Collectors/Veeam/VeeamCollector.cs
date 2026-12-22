using System.Text.Json;
using System.Text.Json.Nodes;
using ItDoku.Collectors.Engine;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Transports;
using ItDoku.Transports.Windows;

namespace ItDoku.Collectors.Veeam;

/// <summary>
/// Veeam Backup &amp; Replication. First the PowerShell module via remoting on the VBR server (v11/v12, Windows PowerShell 5.1,
/// Kerberos: no password on the wire). The REST API (from v12, port 9419) only as a fallback: it needs the password in clear
/// text (TLS with a mostly self-signed certificate, unchecked on first contact), and a foreign service on the port would
/// receive it. Both paths deliver the same data model under "veeam".
/// </summary>
public sealed class VeeamCollector : ICollector
{
    public const int RestPort = 9419;
    public const int ConsolePort = 9392;
    private const int WinRmPort = 5985;
    private const int WinRmHttpsPort = 5986;

    public string Name => "veeam";
    public string DisplayName => "Veeam Backup & Replication";
    public CollectorCategory Category => CollectorCategory.Backup;
    public CredentialPurpose Purpose => CredentialPurpose.Windows;
    public IReadOnlySet<CredentialKind> CredentialKinds { get; } = new HashSet<CredentialKind> { CredentialKind.CurrentUser, CredentialKind.UserPassword };

    public bool AppliesTo(Target target) => target.OpenPorts.Contains(RestPort) || target.OpenPorts.Contains(ConsolePort);

    public async Task CollectAsync(CollectContext ctx, CancellationToken ct)
    {
        var credential = ctx.Credential is { Kind: CredentialKind.UserPassword } ? ctx.Credential : null;
        var ports = ctx.Target.OpenPorts;
        var restPossible = credential is not null && ports.Contains(RestPort);
        // If WinRM is known to be closed, REST right away; otherwise (open, local, or REST not possible anyway) remoting first.
        var remotingFirst = !restPossible || ports.Contains(WinRmPort) || ports.Contains(WinRmHttpsPort) || ScopedResolver.IsLocalName(ctx.Target.ConnectName);

        // "Access denied" during remoting can under NTLM also be a wrong password: if REST yields no result, this exception
        // goes to the runner so that its disabling rule applies (instead of a mere IOException).
        AuthenticationFailedException? remotingDenied = null;
        if (remotingFirst)
        {
            try
            {
                ctx.Output.Data["veeam"] = await ReadPowerShellAsync(ctx, credential, ct).ConfigureAwait(false);
                return;
            }
            catch (Exception ex) when (restPossible && IsRemotingUnusable(ex, ct))
            {
                remotingDenied = ex as AuthenticationFailedException;
                ctx.Output.Warnings.Add(Tr($"PowerShell remoting not usable ({ex.Innermost().Message}); falling back to the REST API."));
            }
        }
        else
        {
            ctx.Output.Warnings.Add(Tr("PowerShell remoting not reachable (WinRM port closed); read via the REST API."));
        }

        ctx.Step(Tr("Log on to REST API"));
        ctx.Output.Data["veeam"] = await VeeamRest.ReadAsync(ctx, credential!, VeeamRest.BaseUri(ctx.Target.ConnectName), ct).ConfigureAwait(false)
                                   ?? throw (Exception?)remotingDenied
                                   ?? new IOException(Tr("Veeam readable neither via PowerShell remoting nor via the REST API (see "
                                                         + "notes)."));
    }

    /// <summary>
    /// Remoting fails, but the account is not rejected: endpoint not reachable, module missing (v13), or "access denied"
    /// (typical of a pure REST account with "Backup Viewer", without remoting permission). A rejected password, abort of the
    /// job or a violation of read-only/target range never lead to the fallback (a timeout of a single connection does, see
    /// caller).
    /// </summary>
    internal static bool IsRemotingUnusable(Exception ex, CancellationToken ct) =>
        ex is AuthenticationFailedException { AccessDenied: true }
        || ex is OperationCanceledException && !ct.IsCancellationRequested
        || !CollectContext.IsFatal(ex);

    private static async Task<JsonObject> ReadPowerShellAsync(CollectContext ctx, CredentialProfile? credential, CancellationToken ct)
    {
        ctx.Step(Tr("Read PowerShell module via remoting"));
        var script = RemoteScript.Load(CollectorsAssembly.Assembly, "Veeam.ps1");
        var result = await SafePsRemoting.RunAsync(ctx.Transport, ctx.Target.ConnectName, script, credential, ct).ConfigureAwait(false);
        // The local computer checks no credentials: does not count as confirmation of the profile.
        if (!ScopedResolver.IsLocalName(ctx.Target.ConnectName)) ctx.MarkAuthenticated();
        var model = ParseScriptResult(result.Json);
        foreach (var w in result.Warnings) ctx.Output.Warnings.Add(TranslateWarning(w));
        if (result.Warnings.Count > 0) ctx.Output.Status = CollectStatus.Partial;
        return model;
    }

    /// <summary>The script runs on the server and only knows English: translate the name of the part in front of the message.</summary>
    internal static string TranslateWarning(string warning)
    {
        var part = warning.IndexOf(": ", StringComparison.Ordinal) is > 0 and var i ? warning[..i] : null;
        var name = part switch
        {
            "License" => Tr("License"), "Managed servers" => Tr("Managed servers"), "Configuration backup" => Tr("Configuration backup"),
            _ => null,
        };
        return name is null ? warning : name + warning[part!.Length..];
    }

    /// <summary>
    /// Reply of the script: the same model as via REST. Only known fields are taken over, so that a modified module does not
    /// bring unexpected content into the raw data.
    /// </summary>
    internal static JsonObject ParseScriptResult(string json)
    {
        if (string.IsNullOrWhiteSpace(json))
            throw new InvalidDataException(Tr("The Veeam script returned no data (module not loaded?)."));
        JsonNode? node;
        try
        {
            node = JsonNode.Parse(json);
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException(Tr($"The Veeam script response is not valid JSON: {ex.Message}"), ex);
        }
        if (node is not JsonObject raw)
            throw new InvalidDataException(Tr("Veeam script: unexpected response"));
        if (raw["error"] is { } error)
        {
            var text = error.ToString();
            const string missing = "Veeam PowerShell module not found";
            if (text.StartsWith(missing, StringComparison.Ordinal)) text = Tr("Veeam PowerShell module not found") + text[missing.Length..];
            throw new InvalidDataException(Tr($"Veeam script: {text}"));
        }
        return VeeamModel.Sanitize(raw, "powershell");
    }
}
