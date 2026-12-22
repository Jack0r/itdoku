using ItDoku.Collectors.Engine;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Transports.Http;

namespace ItDoku.Collectors.Firewall;

/// <summary>
/// Firewalls via their API (FortiGate, Palo Alto PAN-OS, Sophos SFOS), only on devices from the project list and only with
/// profiles for "Firewalls only (API)". Read only via <see cref="SafeFirewallApi"/>; its allow list permits no changes.
/// </summary>
public sealed class FirewallCollector : ICollector
{
    public string Name => "firewall";
    public string DisplayName => "Firewall (API)";
    public CollectorCategory Category => CollectorCategory.Network;
    public CredentialPurpose Purpose => CredentialPurpose.Firewall;
    public IReadOnlySet<CredentialKind> CredentialKinds { get; } = new HashSet<CredentialKind> { CredentialKind.ApiKey, CredentialKind.UserPassword };

    /// <summary>Listed firewalls only: the key never goes to a device that merely poses as a firewall.</summary>
    public bool AppliesTo(Target target) => FirewallPlatforms.Listed(target) is not null;

    /// <summary>Only profiles with the purpose "Firewalls only", not "all systems".</summary>
    public bool Accepts(CredentialProfile profile) => profile.Purpose == CredentialPurpose.Firewall;

    /// <summary>
    /// The matching kind per platform: FortiGate and PAN-OS an API key, Sophos user and password. An API key belongs to exactly
    /// one platform (<see cref="FirewallPlatforms.KeyPlatform"/>): a Palo Alto key never goes to a FortiGate.
    /// </summary>
    public bool Accepts(CredentialProfile profile, Target target) =>
        FirewallPlatforms.Listed(target) is { } listed && listed.Platform.CredentialKind == profile.Kind
        && (profile.Kind != CredentialKind.ApiKey || FirewallPlatforms.KeyPlatform(profile) == listed.Platform);

    /// <summary>Platforms with a reader; a platform without a reader (in the future) could be entered but would be left
    /// out.</summary>
    public static bool Reads(FirewallPlatform platform) => platform.Api is FirewallApiKind.FortiGate or FirewallApiKind.PanOs or FirewallApiKind.Sophos;

    public string? SkipReason(Target target, RunShared shared) =>
        FirewallPlatforms.Listed(target) is { } listed && !Reads(listed.Platform)
            ? Tr($"{listed.Platform.Name} is not read in this version yet (to follow); no access attempted")
            : null;

    public async Task CollectAsync(CollectContext ctx, CancellationToken ct)
    {
        var (platform, port) = FirewallPlatforms.Listed(ctx.Target) ?? throw new InvalidOperationException(Tr("Firewall not listed"));
        var credential = ctx.Credential ?? throw new InvalidOperationException(Tr("Firewalls need a profile with the purpose \"Firewalls only "
                                                                         + "(API)\"."));
        ctx.Step(Tr($"HTTPS connection ({platform.Name}, port {port})"));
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
                throw new NotSupportedException(Tr($"{platform.Name} is not read yet"));
        }
        ctx.Output.Data["firewall"] = data.ToJson(platform, port);
        foreach (var list in data.Truncated())
            ctx.Output.Warnings.Add(Tr($"{list}: more than {FirewallData.MaxRows} entries, only the first ones included (notes apply "
                                       + $"only to these)"));
    }
}
