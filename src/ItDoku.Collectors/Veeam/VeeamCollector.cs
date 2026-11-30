using System.Text.Json;
using System.Text.Json.Nodes;
using ItDoku.Collectors.Engine;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Transports;
using ItDoku.Transports.Windows;

namespace ItDoku.Collectors.Veeam;

/// <summary>
/// Veeam Backup &amp; Replication. Zuerst das PowerShell-Modul per Remoting auf dem VBR-Server (v11/v12,
/// Windows PowerShell 5.1, Kerberos: kein Kennwort auf der Leitung). Die REST-API (ab v12, Port 9419) nur als
/// Rückfall: Sie braucht das Kennwort im Klartext (TLS mit meist selbstsigniertem Zertifikat, beim ersten Kontakt ungeprüft),
/// und ein fremder Dienst auf dem Port bekäme es. Beide Wege liefern dasselbe Datenmodell unter "veeam".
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
        // Ist WinRM bekanntlich zu, gleich REST; sonst (offen, lokal oder REST ohnehin nicht möglich) zuerst Remoting.
        var remotingFirst = !restPossible || ports.Contains(WinRmPort) || ports.Contains(WinRmHttpsPort) || ScopedResolver.IsLocalName(ctx.Target.ConnectName);

        // „Zugriff verweigert“ beim Remoting kann unter NTLM auch ein falsches Kennwort sein: Bleibt REST ohne
        // Ergebnis, geht diese Ausnahme an den Runner, damit seine Sperrregel greift (statt einer bloßen IOException).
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
                ctx.Output.Warnings.Add($"PowerShell-Remoting nicht nutzbar ({ex.Innermost().Message}); Rückfall auf die REST-API.");
            }
        }
        else
        {
            ctx.Output.Warnings.Add("PowerShell-Remoting nicht erreichbar (WinRM-Port geschlossen); gelesen über die REST-API.");
        }

        ctx.Step("REST-API anmelden");
        ctx.Output.Data["veeam"] = await VeeamRest.ReadAsync(ctx, credential!, VeeamRest.BaseUri(ctx.Target.ConnectName), ct).ConfigureAwait(false)
                                   ?? throw (Exception?)remotingDenied
                                   ?? new IOException("Veeam weder per PowerShell-Remoting noch über die REST-API lesbar (siehe Hinweise).");
    }

    /// <summary>
    /// Remoting scheitert, das Konto ist aber nicht abgelehnt: Endpunkt nicht erreichbar, Modul fehlt (v13),
    /// oder „Zugriff verweigert“ (typisch für ein reines REST-Konto mit „Backup Viewer“, ohne Remoting-Recht).
    /// Ein abgelehntes Kennwort, Abbruch des Auftrags oder ein Verstoß gegen Nur-Lesen/Zielbereich führen nie
    /// zum Rückfall (Zeitüberschreitung einer einzelnen Verbindung schon, siehe Aufrufer).
    /// </summary>
    internal static bool IsRemotingUnusable(Exception ex, CancellationToken ct) =>
        ex is AuthenticationFailedException { AccessDenied: true }
        || ex is OperationCanceledException && !ct.IsCancellationRequested
        || !CollectContext.IsFatal(ex);

    private static async Task<JsonObject> ReadPowerShellAsync(CollectContext ctx, CredentialProfile? credential, CancellationToken ct)
    {
        ctx.Step("PowerShell-Modul per Remoting lesen");
        var script = RemoteScript.Load(CollectorsAssembly.Assembly, "Veeam.ps1");
        var result = await SafePsRemoting.RunAsync(ctx.Transport, ctx.Target.ConnectName, script, credential, ct).ConfigureAwait(false);
        // Der eigene Rechner prüft keine Zugangsdaten: zählt nicht als Bestätigung des Profils.
        if (!ScopedResolver.IsLocalName(ctx.Target.ConnectName)) ctx.MarkAuthenticated();
        var model = ParseScriptResult(result.Json);
        foreach (var w in result.Warnings) ctx.Output.Warnings.Add(w);
        if (result.Warnings.Count > 0) ctx.Output.Status = CollectStatus.Partial;
        return model;
    }

    /// <summary>
    /// Antwort des Skripts: dasselbe Modell wie über REST. Nur bekannte Felder werden übernommen,
    /// damit ein verändertes Modul keine unerwarteten Inhalte in die Rohdaten bringt.
    /// </summary>
    internal static JsonObject ParseScriptResult(string json)
    {
        if (string.IsNullOrWhiteSpace(json))
            throw new InvalidDataException("Das Veeam-Skript lieferte keine Daten (Modul nicht geladen?).");
        JsonNode? node;
        try
        {
            node = JsonNode.Parse(json);
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException("Antwort des Veeam-Skripts ist kein gültiges JSON: " + ex.Message, ex);
        }
        if (node is not JsonObject raw)
            throw new InvalidDataException("Veeam-Skript: unerwartete Antwort");
        if (raw["error"] is { } error)
            throw new InvalidDataException("Veeam-Skript: " + error);
        return VeeamModel.Sanitize(raw, "powershell");
    }
}
