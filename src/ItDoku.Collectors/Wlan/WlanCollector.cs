using ItDoku.Collectors.Engine;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Transports.Http;

namespace ItDoku.Collectors.Wlan;

/// <summary>
/// WLAN controllers via their API (UniFi, Omada, Aruba, Cisco Catalyst 9800), only to controllers from the project list and
/// only with profiles for "WLAN controllers only (API)". Reading happens only through the access paths of the transport layer
/// (<see cref="SafeUniFiApi"/>, <see cref="SafeOmadaApi"/>, <see cref="SafeArubaOs8Api"/>, <see cref="SafeArubaInstantApi"/>,
/// <see cref="SafeCiscoRestconfApi"/>); their allow lists permit only read requests apart from logon and logoff or the token.
/// ITDoku never reads clients and passphrases.
/// </summary>
public sealed class WlanCollector : ICollector
{
    public string Name => "wlan";
    public string DisplayName => Tr("WLAN controllers (API)");
    public CollectorCategory Category => CollectorCategory.Network;
    public CredentialPurpose Purpose => CredentialPurpose.Wlan;
    public IReadOnlySet<CredentialKind> CredentialKinds { get; } = new HashSet<CredentialKind> { CredentialKind.ApiKey, CredentialKind.UserPassword };

    /// <summary>Listed controllers only: keys and passwords never go to a device that merely claims to be a
    /// controller.</summary>
    public bool AppliesTo(Target target) => WlanPlatforms.Listed(target) is not null;

    /// <summary>Only profiles with the purpose "WLAN controllers only", no "All systems".</summary>
    public bool Accepts(CredentialProfile profile) => profile.Purpose == CredentialPurpose.Wlan;

    /// <summary>
    /// Kind matching the platform; an API key only to controllers of exactly its platform. A user that Basic cannot transmit
    /// (e.g. with a colon) is not sent to a 9800 in the first place: that would be a certain failed attempt.
    /// </summary>
    public bool Accepts(CredentialProfile profile, Target target) =>
        WlanPlatforms.Listed(target) is { } listed && listed.Platform.CredentialKinds.Contains(profile.Kind)
        && (profile.Kind != CredentialKind.ApiKey || WlanPlatforms.KeyPlatform(profile) == listed.Platform)
        && (listed.Platform.Api != WlanApiKind.CiscoRestconf || SafeCiscoRestconfApi.SecretProblem(profile) is null);

    public async Task CollectAsync(CollectContext ctx, CancellationToken ct)
    {
        var (platform, port) = WlanPlatforms.Listed(ctx.Target) ?? throw new InvalidOperationException(Tr("WLAN controller not entered"));
        var credential = ctx.Credential ?? throw new InvalidOperationException(Tr("WLAN controllers need a profile with the purpose \"WLAN "
                                                                         + "controllers only (API)\"."));
        ctx.Step(Tr($"HTTPS connection ({platform.Name}, port {port})"));
        var data = new WlanData();
        switch (platform.Api)
        {
            case WlanApiKind.UniFi:
                using (var api = new SafeUniFiApi(ctx.Transport, credential, ctx.Target.Address, port))
                    await UniFiReader.ReadAsync(ctx, api, data, ct).ConfigureAwait(false);
                break;
            case WlanApiKind.Omada:
                using (var api = new SafeOmadaApi(ctx.Transport, credential, ctx.Target.Address, port, WlanPlatforms.ListedControllerId(ctx.Target)))
                    await OmadaReader.ReadAsync(ctx, api, data, ct).ConfigureAwait(false);
                break;
            case WlanApiKind.ArubaOs8:
                using (var api = new SafeArubaOs8Api(ctx.Transport, credential, ctx.Target.Address, port))
                    await ArubaReader.ReadAos8Async(ctx, api, data, ct).ConfigureAwait(false);
                break;
            case WlanApiKind.ArubaInstant:
                using (var api = new SafeArubaInstantApi(ctx.Transport, credential, ctx.Target.Address, port))
                    await ArubaReader.ReadInstantAsync(ctx, api, data, ct).ConfigureAwait(false);
                break;
            case WlanApiKind.CiscoRestconf:
                using (var api = new SafeCiscoRestconfApi(ctx.Transport, credential, ctx.Target.Address, port))
                    await CiscoReader.ReadAsync(ctx, api, data, ct).ConfigureAwait(false);
                break;
            default:
                throw new NotSupportedException(Tr($"{platform.Name} is not read yet"));
        }
        ctx.Output.Data["wlan"] = data.ToJson(platform, port);
        foreach (var list in data.Truncated())
            ctx.Output.Warnings.Add(Tr($"{list}: more than {WlanData.MaxRows} entries, only the first ones included (notes apply only "
                                       + $"to these)"));
    }
}
