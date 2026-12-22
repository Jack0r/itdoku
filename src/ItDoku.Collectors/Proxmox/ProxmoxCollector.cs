using ItDoku.Collectors.Engine;
using ItDoku.Core;
using ItDoku.Core.Model;

namespace ItDoku.Collectors.Proxmox;

/// <summary>
/// Proxmox VE via the REST API (HTTPS 8006), GET only, signed in only with an API token (decided this way: no password over the
/// wire, no failed attempts against root/PAM). A cluster is read once; the other nodes count as "documented elsewhere". Fixed
/// targets (--target) have no detection and get no token.
/// </summary>
public sealed class ProxmoxCollector : ICollector
{
    public string Name => "proxmox";
    public string DisplayName => "Proxmox VE";
    public CollectorCategory Category => CollectorCategory.Virtualization;
    public CredentialPurpose Purpose => CredentialPurpose.Virtualization;
    public IReadOnlySet<CredentialKind> CredentialKinds { get; } = new HashSet<CredentialKind> { CredentialKind.ApiToken };

    /// <summary>Only where detection without logon has seen the Proxmox service: otherwise the token would go to a foreign
    /// service.</summary>
    public bool AppliesTo(Target target) => target.Fingerprints.ContainsKey(ProxmoxFingerprints.Server);

    // No SkipReason: which nodes belong to a cluster is only known after logon, and that would be information supplied by the
    // server. A foreign device could otherwise pose as a cluster and exclude real nodes from the documentation. Each node
    // therefore asks itself (two requests) and counts as "documented elsewhere" only if it reports the same cluster.

    public async Task CollectAsync(CollectContext ctx, CancellationToken ct)
    {
        var token = ctx.Credential is { Kind: CredentialKind.ApiToken } c
            ? c
            : throw new InvalidOperationException(Tr("Proxmox needs an API token."));
        // The address from detection, not the reverse DNS name: that is where Proxmox was seen.
        await ProxmoxReader.ReadAsync(ctx, token, ProxmoxReader.BaseUri(ctx.Target.Address), ct).ConfigureAwait(false);
    }
}

/// <summary>Fingerprints that detection takes without logon.</summary>
public static class ProxmoxFingerprints
{
    public const int Port = 8006;
    /// <summary>Server header of the API (e.g. "pve-api-daemon/3.0").</summary>
    public const string Server = "proxmox.server";

    /// <summary>
    /// Server header of the Proxmox API. The Mail Gateway on 8006 sends it too (same base), hence additionally <see
    /// cref="HasPveRealm"/>; the Backup Server sends none.
    /// </summary>
    public static bool IsProxmoxVe(string? server) =>
        server is { Length: <= 200 } && server.Trim().StartsWith("pve-api-daemon", StringComparison.OrdinalIgnoreCase);

    /// <summary>The list of realms contains the built-in realm of type "pve" (Proxmox VE only).</summary>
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
            // A truncated response (more than 64 KiB) is not a Proxmox realm list either.
            return false;
        }
    }
}
