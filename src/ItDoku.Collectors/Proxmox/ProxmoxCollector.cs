using ItDoku.Collectors.Engine;
using ItDoku.Core;
using ItDoku.Core.Model;

namespace ItDoku.Collectors.Proxmox;

/// <summary>
/// Proxmox VE über die REST-API (HTTPS 8006), nur GET, angemeldet nur mit einem API-Token (so entschieden: kein
/// Kennwort über die Leitung, keine Fehlversuche gegen root/PAM). Ein Cluster wird einmal gelesen; die übrigen
/// Knoten gelten als „anderweitig dokumentiert“. Feste Ziele (--target) haben keine Erkennung und bekommen kein Token.
/// </summary>
public sealed class ProxmoxCollector : ICollector
{
    public string Name => "proxmox";
    public string DisplayName => "Proxmox VE";
    public CollectorCategory Category => CollectorCategory.Virtualization;
    public CredentialPurpose Purpose => CredentialPurpose.Virtualization;
    public IReadOnlySet<CredentialKind> CredentialKinds { get; } = new HashSet<CredentialKind> { CredentialKind.ApiToken };

    /// <summary>Nur wo die Erkennung ohne Anmeldung den Proxmox-Dienst gesehen hat: Sonst ginge das Token an einen fremden Dienst.</summary>
    public bool AppliesTo(Target target) => target.Fingerprints.ContainsKey(ProxmoxFingerprints.Server);

    // Kein SkipReason: Welche Knoten zu einem Cluster gehören, sagt erst die Anmeldung, und das wäre eine Angabe des Servers.
    // Ein fremdes Gerät könnte sich sonst als Cluster ausgeben und echte Knoten von der Dokumentation ausschließen. Jeder
    // Knoten fragt daher selbst nach (zwei Anfragen) und gilt nur als „anderweitig dokumentiert“, wenn er denselben Cluster meldet.

    public async Task CollectAsync(CollectContext ctx, CancellationToken ct)
    {
        var token = ctx.Credential is { Kind: CredentialKind.ApiToken } c
            ? c
            : throw new InvalidOperationException("Proxmox braucht ein API-Token.");
        // Die Adresse aus der Erkennung, nicht der Rückwärtsname: Dort wurde Proxmox gesehen.
        await ProxmoxReader.ReadAsync(ctx, token, ProxmoxReader.BaseUri(ctx.Target.Address), ct).ConfigureAwait(false);
    }
}

/// <summary>Merkmale, die die Erkennung ohne Anmeldung übernimmt.</summary>
public static class ProxmoxFingerprints
{
    public const int Port = 8006;
    /// <summary>Server-Header der API (z. B. „pve-api-daemon/3.0“).</summary>
    public const string Server = "proxmox.server";

    /// <summary>
    /// Server-Header der Proxmox-API. Den sendet auch das Mail Gateway auf 8006 (gleiche Grundlage), daher zusätzlich
    /// <see cref="HasPveRealm"/>; der Backup Server sendet keinen.
    /// </summary>
    public static bool IsProxmoxVe(string? server) =>
        server is { Length: <= 200 } && server.Trim().StartsWith("pve-api-daemon", StringComparison.OrdinalIgnoreCase);

    /// <summary>Die Liste der Anmeldebereiche enthält den fest eingebauten Bereich vom Typ „pve“ (nur Proxmox VE).</summary>
    public static bool HasPveRealm(string? body)
    {
        if (string.IsNullOrEmpty(body)) return false;
        try
        {
            using var doc = System.Text.Json.JsonDocument.Parse(body);
            return doc.RootElement.ValueKind == System.Text.Json.JsonValueKind.Object
                   && doc.RootElement.TryGetProperty("data", out var data) && data.ValueKind == System.Text.Json.JsonValueKind.Array
                   && data.EnumerateArray().Any(r => r.ValueKind == System.Text.Json.JsonValueKind.Object
                                                     && r.TryGetProperty("type", out var t) && t.ValueKind == System.Text.Json.JsonValueKind.String
                                                     && t.GetString() == "pve");
        }
        catch (System.Text.Json.JsonException)
        {
            // Auch eine abgeschnittene Antwort (mehr als 64 KiB) ist keine Proxmox-Bereichsliste.
            return false;
        }
    }
}
