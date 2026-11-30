using ItDoku.Collectors.Engine;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Transports.Http;

namespace ItDoku.Collectors.Firewall;

/// <summary>
/// Firewalls über ihre API (FortiGate, Palo Alto PAN-OS, Sophos SFOS), nur an Geräte aus der Projektliste und nur mit Profilen
/// für „Nur Firewalls (API)“. Gelesen wird nur über <see cref="SafeFirewallApi"/>; deren Freigabeliste erlaubt keine Änderung.
/// </summary>
public sealed class FirewallCollector : ICollector
{
    public string Name => "firewall";
    public string DisplayName => "Firewall (API)";
    public CollectorCategory Category => CollectorCategory.Network;
    public CredentialPurpose Purpose => CredentialPurpose.Firewall;
    public IReadOnlySet<CredentialKind> CredentialKinds { get; } = new HashSet<CredentialKind> { CredentialKind.ApiKey, CredentialKind.UserPassword };

    /// <summary>Nur eingetragene Firewalls: Der Schlüssel geht nie an ein Gerät, das sich nur als Firewall ausgibt.</summary>
    public bool AppliesTo(Target target) => FirewallPlatforms.Listed(target) is not null;

    /// <summary>Nur Profile mit dem Zweck „Nur Firewalls“, kein „alle Systeme“.</summary>
    public bool Accepts(CredentialProfile profile) => profile.Purpose == CredentialPurpose.Firewall;

    /// <summary>
    /// Je Plattform die passende Art: FortiGate und PAN-OS ein API-Schlüssel, Sophos Benutzer und Kennwort. Ein API-Schlüssel
    /// gehört zu genau einer Plattform (<see cref="FirewallPlatforms.KeyPlatform"/>): Ein Palo-Alto-Schlüssel geht nie an eine FortiGate.
    /// </summary>
    public bool Accepts(CredentialProfile profile, Target target) =>
        FirewallPlatforms.Listed(target) is { } listed && listed.Platform.CredentialKind == profile.Kind
        && (profile.Kind != CredentialKind.ApiKey || FirewallPlatforms.KeyPlatform(profile) == listed.Platform);

    /// <summary>Plattformen mit Leser; eine Plattform ohne Leser (künftig) ließe sich eintragen, würde aber ausgelassen.</summary>
    public static bool Reads(FirewallPlatform platform) => platform.Api is FirewallApiKind.FortiGate or FirewallApiKind.PanOs or FirewallApiKind.Sophos;

    public string? SkipReason(Target target, RunShared shared) =>
        FirewallPlatforms.Listed(target) is { } listed && !Reads(listed.Platform)
            ? $"{listed.Platform.Name} wird in dieser Version noch nicht gelesen (folgt); kein Zugang versucht"
            : null;

    public async Task CollectAsync(CollectContext ctx, CancellationToken ct)
    {
        var (platform, port) = FirewallPlatforms.Listed(ctx.Target) ?? throw new InvalidOperationException("Firewall nicht eingetragen");
        var credential = ctx.Credential ?? throw new InvalidOperationException("Firewalls brauchen ein Profil mit dem Zweck „Nur Firewalls (API)“.");
        ctx.Step($"HTTPS-Verbindung ({platform.Name}, Port {port})");
        using var api = new SafeFirewallApi(ctx.Transport, platform.Api, credential, ctx.Target.Address, port);
        var data = new FirewallData();
        switch (platform.Api)
        {
            case FirewallApiKind.FortiGate:
                await FortiGateReader.ReadAsync(ctx, api, data, ct).ConfigureAwait(false);
                break;
            case FirewallApiKind.PanOs:
                await PanOsReader.ReadAsync(ctx, api, data, ct).ConfigureAwait(false);
                break;
            case FirewallApiKind.Sophos:
                await SophosReader.ReadAsync(ctx, api, data, ct).ConfigureAwait(false);
                break;
            default:
                throw new NotSupportedException($"{platform.Name} wird noch nicht gelesen");
        }
        ctx.Output.Data["firewall"] = data.ToJson(platform, port);
        foreach (var list in data.Truncated())
            ctx.Output.Warnings.Add($"{list}: mehr als {FirewallData.MaxRows} Einträge, nur die ersten übernommen (Hinweise gelten nur für diese)");
    }
}
