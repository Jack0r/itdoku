using ItDoku.Collectors.Engine;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Transports.Http;

namespace ItDoku.Collectors.StorageApi;

/// <summary>
/// Storage systems via their API (NetApp ONTAP, Dell PowerStore, Dell Unity, HPE 3PAR/Primera/Alletra, NetApp E-Series and
/// Lenovo DE via SANtricity, Synology DSM), only to systems from the project list and only with profiles for "Storage systems
/// only" (the same accounts as for the SSH CLI). Reading is done only via <see cref="SafeOntapApi"/>, <see
/// cref="SafePowerStoreApi"/>, <see cref="SafeUnityApi"/>, <see cref="SafeHpeApi"/> or <see cref="SafeSantricityApi"/> or <see
/// cref="SafeSynologyApi"/>; their allow lists permit only GET on literally named requests, plus, for PowerStore and Unity,
/// logon (GET with password) and logoff (POST, with fixed content for Unity), for HPE WSAPI logon (POST with fixed content) and
/// logoff of the own session (DELETE), for Synology DSM logon (POST with fixed content).
/// </summary>
public sealed class StorageApiCollector : ICollector
{
    /// <summary>Who has already read a system (duplicates across several addresses of a cluster); own name alongside the SSH
    /// CLI.</summary>
    internal const string ReadByKey = "storageapi.read-by";

    public string Name => "storageapi";
    public string DisplayName => Tr("Storage system (API)");
    public CollectorCategory Category => CollectorCategory.Storage;
    public CredentialPurpose Purpose => CredentialPurpose.Storage;
    public IReadOnlySet<CredentialKind> CredentialKinds { get; } = new HashSet<CredentialKind> { CredentialKind.UserPassword };

    /// <summary>Listed systems only: the password never goes to a device that merely claims to be a storage system.</summary>
    public bool AppliesTo(Target target) => StorageApiPlatforms.Listed(target) is not null;

    /// <summary>Only profiles with the purpose "Storage systems only", not "all systems".</summary>
    public bool Accepts(CredentialProfile profile) => profile.Purpose == CredentialPurpose.Storage;

    /// <summary>A user or password that Basic cannot transmit safely is not sent at all (safe failed attempt).</summary>
    public bool Accepts(CredentialProfile profile, Target target) => StorageApiCredentials.Problem(profile) is null;

    /// <summary>Storage accounts are often tied to LDAP/AD: after a rejection, no further profile on this system.</summary>
    public bool StopAfterRejection => true;

    /// <summary>Logging off a session may take at most this long.</summary>
    internal static readonly TimeSpan LogoutTimeout = TimeSpan.FromSeconds(10);

    public async Task CollectAsync(CollectContext ctx, CancellationToken ct)
    {
        var (platform, port) = StorageApiPlatforms.Listed(ctx.Target) ?? throw new InvalidOperationException(Tr("Storage system not listed"));
        var credential = ctx.Credential ?? throw new InvalidOperationException(Tr("Storage systems need a profile with the purpose \"Storage "
                                                                         + "systems only\"."));
        ctx.Step(Tr($"HTTPS connection ({platform.Name}, port {port})"));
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
                        // Always release the session, even after abort or timeout (own short deadline, not the job's token).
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
                        // As with PowerStore: always release the session, with its own short deadline.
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
                        // As with PowerStore: always release the session (WSAPI has only a few session slots), with its own
                        // short deadline.
                        using var logout = new CancellationTokenSource(LogoutTimeout);
                        await api.LogoutAsync(logout.Token).ConfigureAwait(false);
                    }
                }
                break;
            case StorageApiKind.Santricity:
                // Basic per request like ONTAP: no session, nothing to log off. Resolve the name once: detection and password
                // go over two connections and must hit the same address (round robin over controllers and proxy).
                var address = (await ItDoku.Transports.ScopedResolver.ResolveAllowedAsync(ctx.Target.Address, ctx.Transport.Scope, ct).ConfigureAwait(false)).ToString();
                using (var api = new SafeSantricityApi(ctx.Transport, credential, address, port))
                    await SantricityReader.ReadAsync(ctx, api, platform, port, ct).ConfigureAwait(false);
                break;
            case StorageApiKind.Synology:
                // As with SANtricity, resolve the name once: detection, logon and reading hit the same address.
                var dsm = (await ItDoku.Transports.ScopedResolver.ResolveAllowedAsync(ctx.Target.Address, ctx.Transport.Scope, ct).ConfigureAwait(false)).ToString();
                using (var api = new SafeSynologyApi(ctx.Transport, credential, dsm, port))
                {
                    try
                    {
                        await SynologyReader.ReadAsync(ctx, api, platform, port, ct).ConfigureAwait(false);
                    }
                    finally
                    {
                        // Always end the session, with its own short deadline.
                        using var logout = new CancellationTokenSource(LogoutTimeout);
                        await api.LogoutAsync(logout.Token).ConfigureAwait(false);
                    }
                }
                break;
            default:
                throw new NotSupportedException(Tr($"{platform.Name} is not read yet"));
        }
    }
}
