using ItDoku.Collectors.Engine;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Transports.Http;

namespace ItDoku.Collectors.StorageApi;

/// <summary>
/// Speichersysteme über ihre API (NetApp ONTAP, Dell PowerStore, Dell Unity, HPE 3PAR/Primera/Alletra, NetApp E-Series und Lenovo DE
/// über SANtricity, Synology DSM), nur an Systeme aus der
/// Projektliste und nur mit Profilen für „Nur Speichersysteme“ (dieselben Konten wie für die SSH-CLI). Gelesen wird nur über
/// <see cref="SafeOntapApi"/>, <see cref="SafePowerStoreApi"/>, <see cref="SafeUnityApi"/>, <see cref="SafeHpeApi"/> bzw.
/// <see cref="SafeSantricityApi"/> bzw. <see cref="SafeSynologyApi"/>; deren
/// Freigabelisten erlauben nur GET auf wörtlich genannte Anfragen, dazu bei PowerStore und Unity das Anmelden (GET mit Kennwort) und
/// das Abmelden (POST, bei Unity mit festem Inhalt), bei HPE WSAPI das Anmelden (POST mit festem Inhalt) und das Abmelden der
/// eigenen Sitzung (DELETE), bei Synology DSM das Anmelden (POST mit festem Inhalt).
/// </summary>
public sealed class StorageApiCollector : ICollector
{
    /// <summary>Wer ein System schon gelesen hat (Dubletten über mehrere Adressen eines Clusters); eigener Name neben der SSH-CLI.</summary>
    internal const string ReadByKey = "storageapi.read-by";

    public string Name => "storageapi";
    public string DisplayName => "Speichersystem (API)";
    public CollectorCategory Category => CollectorCategory.Storage;
    public CredentialPurpose Purpose => CredentialPurpose.Storage;
    public IReadOnlySet<CredentialKind> CredentialKinds { get; } = new HashSet<CredentialKind> { CredentialKind.UserPassword };

    /// <summary>Nur eingetragene Systeme: Das Kennwort geht nie an ein Gerät, das sich nur als Speichersystem ausgibt.</summary>
    public bool AppliesTo(Target target) => StorageApiPlatforms.Listed(target) is not null;

    /// <summary>Nur Profile mit dem Zweck „Nur Speichersysteme“, kein „alle Systeme“.</summary>
    public bool Accepts(CredentialProfile profile) => profile.Purpose == CredentialPurpose.Storage;

    /// <summary>Ein Benutzer oder Kennwort, das Basic nicht sicher überträgt, geht gar nicht erst hinaus (sicherer Fehlversuch).</summary>
    public bool Accepts(CredentialProfile profile, Target target) => StorageApiCredentials.Problem(profile) is null;

    /// <summary>Speicher-Konten hängen oft an LDAP/AD: nach einer Ablehnung an diesem System kein weiteres Profil.</summary>
    public bool StopAfterRejection => true;

    /// <summary>So lange darf das Abmelden einer Sitzung höchstens dauern.</summary>
    internal static readonly TimeSpan LogoutTimeout = TimeSpan.FromSeconds(10);

    public async Task CollectAsync(CollectContext ctx, CancellationToken ct)
    {
        var (platform, port) = StorageApiPlatforms.Listed(ctx.Target) ?? throw new InvalidOperationException("Speichersystem nicht eingetragen");
        var credential = ctx.Credential ?? throw new InvalidOperationException("Speichersysteme brauchen ein Profil mit dem Zweck „Nur Speichersysteme“.");
        ctx.Step($"HTTPS-Verbindung ({platform.Name}, Port {port})");
        switch (platform.Api)
        {
            case StorageApiKind.Ontap:
                using (var api = new SafeOntapApi(ctx.Transport, credential, ctx.Target.Address, port))
                    await OntapReader.ReadAsync(ctx, api, platform, port, ct).ConfigureAwait(false);
                break;
            case StorageApiKind.PowerStore:
                using (var api = new SafePowerStoreApi(ctx.Transport, credential, ctx.Target.Address, port))
                {
                    try
                    {
                        await PowerStoreReader.ReadAsync(ctx, api, platform, port, ct).ConfigureAwait(false);
                    }
                    finally
                    {
                        // Sitzung immer freigeben, auch nach Abbruch oder Zeitlimit (eigene kurze Frist, nicht das Token des Auftrags).
                        using var logout = new CancellationTokenSource(LogoutTimeout);
                        await api.LogoutAsync(logout.Token).ConfigureAwait(false);
                    }
                }
                break;
            case StorageApiKind.Unity:
                using (var api = new SafeUnityApi(ctx.Transport, credential, ctx.Target.Address, port))
                {
                    try
                    {
                        await UnityReader.ReadAsync(ctx, api, platform, port, ct).ConfigureAwait(false);
                    }
                    finally
                    {
                        // Wie bei PowerStore: Sitzung immer freigeben, mit eigener kurzer Frist.
                        using var logout = new CancellationTokenSource(LogoutTimeout);
                        await api.LogoutAsync(logout.Token).ConfigureAwait(false);
                    }
                }
                break;
            case StorageApiKind.HpeWsapi:
                using (var api = new SafeHpeApi(ctx.Transport, credential, ctx.Target.Address, port))
                {
                    try
                    {
                        await HpeWsapiReader.ReadAsync(ctx, api, platform, port, ct).ConfigureAwait(false);
                    }
                    finally
                    {
                        // Wie bei PowerStore: Sitzung immer freigeben (WSAPI hat nur wenige Sitzungsplätze), mit eigener kurzer Frist.
                        using var logout = new CancellationTokenSource(LogoutTimeout);
                        await api.LogoutAsync(logout.Token).ConfigureAwait(false);
                    }
                }
                break;
            case StorageApiKind.Santricity:
                // Basic je Anfrage wie ONTAP: keine Sitzung, nichts abzumelden. Den Namen einmal auflösen: Erkennung und Kennwort
                // laufen über zwei Verbindungen und müssen dieselbe Adresse treffen (Round-Robin über Controller und Proxy).
                var address = (await ItDoku.Transports.ScopedResolver.ResolveAllowedAsync(ctx.Target.Address, ctx.Transport.Scope, ct).ConfigureAwait(false)).ToString();
                using (var api = new SafeSantricityApi(ctx.Transport, credential, address, port))
                    await SantricityReader.ReadAsync(ctx, api, platform, port, ct).ConfigureAwait(false);
                break;
            case StorageApiKind.Synology:
                // Wie bei SANtricity den Namen einmal auflösen: Erkennung, Anmeldung und Lesen treffen dieselbe Adresse.
                var dsm = (await ItDoku.Transports.ScopedResolver.ResolveAllowedAsync(ctx.Target.Address, ctx.Transport.Scope, ct).ConfigureAwait(false)).ToString();
                using (var api = new SafeSynologyApi(ctx.Transport, credential, dsm, port))
                {
                    try
                    {
                        await SynologyReader.ReadAsync(ctx, api, platform, port, ct).ConfigureAwait(false);
                    }
                    finally
                    {
                        // Sitzung immer beenden, mit eigener kurzer Frist.
                        using var logout = new CancellationTokenSource(LogoutTimeout);
                        await api.LogoutAsync(logout.Token).ConfigureAwait(false);
                    }
                }
                break;
            default:
                throw new NotSupportedException($"{platform.Name} wird noch nicht gelesen");
        }
    }
}
