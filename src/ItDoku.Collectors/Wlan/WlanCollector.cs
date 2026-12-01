using ItDoku.Collectors.Engine;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Transports.Http;

namespace ItDoku.Collectors.Wlan;

/// <summary>
/// WLAN-Controller über ihre API (UniFi, Omada, Aruba, Cisco Catalyst 9800), nur an Controller aus der Projektliste und nur mit
/// Profilen für „Nur WLAN-Controller (API)“. Gelesen wird nur über die Zugänge der Transport-Schicht (<see cref="SafeUniFiApi"/>,
/// <see cref="SafeOmadaApi"/>, <see cref="SafeArubaOs8Api"/>, <see cref="SafeArubaInstantApi"/>, <see cref="SafeCiscoRestconfApi"/>);
/// deren Freigabelisten erlauben außer An- und Abmelden bzw. dem Token nur lesende Anfragen.
/// Clients und Passphrasen liest ITDoku nie.
/// </summary>
public sealed class WlanCollector : ICollector
{
    public string Name => "wlan";
    public string DisplayName => "WLAN-Controller (API)";
    public CollectorCategory Category => CollectorCategory.Network;
    public CredentialPurpose Purpose => CredentialPurpose.Wlan;
    public IReadOnlySet<CredentialKind> CredentialKinds { get; } = new HashSet<CredentialKind> { CredentialKind.ApiKey, CredentialKind.UserPassword };

    /// <summary>Nur eingetragene Controller: Schlüssel und Kennwort gehen nie an ein Gerät, das sich nur als Controller ausgibt.</summary>
    public bool AppliesTo(Target target) => WlanPlatforms.Listed(target) is not null;

    /// <summary>Nur Profile mit dem Zweck „Nur WLAN-Controller“, kein „alle Systeme“.</summary>
    public bool Accepts(CredentialProfile profile) => profile.Purpose == CredentialPurpose.Wlan;

    /// <summary>
    /// Art passend zur Plattform; ein API-Schlüssel nur an Controller genau seiner Plattform. Ein Benutzer, den Basic nicht
    /// übertragen kann (z. B. mit Doppelpunkt), geht gar nicht erst an einen 9800: Das wäre ein sicherer Fehlversuch.
    /// </summary>
    public bool Accepts(CredentialProfile profile, Target target) =>
        WlanPlatforms.Listed(target) is { } listed && listed.Platform.CredentialKinds.Contains(profile.Kind)
        && (profile.Kind != CredentialKind.ApiKey || WlanPlatforms.KeyPlatform(profile) == listed.Platform)
        && (listed.Platform.Api != WlanApiKind.CiscoRestconf || SafeCiscoRestconfApi.SecretProblem(profile) is null);

    public async Task CollectAsync(CollectContext ctx, CancellationToken ct)
    {
        var (platform, port) = WlanPlatforms.Listed(ctx.Target) ?? throw new InvalidOperationException("WLAN-Controller nicht eingetragen");
        var credential = ctx.Credential ?? throw new InvalidOperationException("WLAN-Controller brauchen ein Profil mit dem Zweck „Nur WLAN-Controller (API)“.");
        ctx.Step($"HTTPS-Verbindung ({platform.Name}, Port {port})");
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
                throw new NotSupportedException($"{platform.Name} wird noch nicht gelesen");
        }
        ctx.Output.Data["wlan"] = data.ToJson(platform, port);
        foreach (var list in data.Truncated())
            ctx.Output.Warnings.Add($"{list}: mehr als {WlanData.MaxRows} Einträge, nur die ersten übernommen (Hinweise gelten nur für diese)");
    }
}
