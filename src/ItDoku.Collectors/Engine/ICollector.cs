using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Core.Scope;
using ItDoku.Transports;

namespace ItDoku.Collectors.Engine;

/// <summary>
/// A collector reads one area of a target system (e.g. Windows basics, Redfish).
/// Network access only via ItDoku.Transports (architecture test).
/// </summary>
public interface ICollector
{
    /// <summary>Technical name, also the file name of the raw data, e.g. "windows".</summary>
    string Name { get; }
    string DisplayName { get; }
    CollectorCategory Category { get; }
    /// <summary>Which profiles may go here: those for everything and those with exactly this purpose (mandatory, so that new
    /// collectors decide this).</summary>
    CredentialPurpose Purpose { get; }
    /// <summary>Profile kinds this collector can work with.</summary>
    IReadOnlySet<CredentialKind> CredentialKinds { get; }
    /// <summary>Decision based on the discovery facts, without a further connection.</summary>
    bool AppliesTo(Target target);
    /// <summary>Whether a profile of a matching kind makes sense here (e.g. no local accounts on a DC).</summary>
    bool Accepts(CredentialProfile profile) => true;
    /// <summary>Like <see cref="Accepts(CredentialProfile)"/>, for a specific target (e.g. profile kind per firewall
    /// platform).</summary>
    bool Accepts(CredentialProfile profile, Target target) => true;
    /// <summary>Order of the matching profiles; default: as entered by the technician.</summary>
    IEnumerable<CredentialProfile> Order(IEnumerable<CredentialProfile> profiles) => profiles;

    /// <summary>
    /// After a rejection on a system, try no further profile there. For services anyone on the network can fake (SSH with
    /// banner): a server that rejects everything would otherwise receive all passwords one after another.
    /// </summary>
    bool StopAfterRejection => false;
    /// <summary>
    /// Whether the rejections of all profiles on a target only mean that the service is missing there (SNMP: no response with
    /// any profile). The job then counts as skipped, not as failed.
    /// </summary>
    bool IsAbsent(IReadOnlyList<string> rejections) => false;
    /// <summary>Name of a collector whose jobs must all be finished before this one logs on (e.g. ESXi after vCenter).</summary>
    string? RunsAfter => null;
    /// <summary>Before every logon: reason to leave out this target (e.g. already read via a vCenter); null means
    /// query.</summary>
    string? SkipReason(Target target, RunShared shared) => null;
    Task CollectAsync(CollectContext context, CancellationToken ct);
}

/// <summary>Everything a collector needs for a job, and where it writes to.</summary>
public sealed class CollectContext
{
    private readonly Action<string> _step;

    private readonly Action? _authenticated;

    private readonly Action? _loginAccepted;

    public CollectContext(Target target, CredentialProfile? credential, TransportSettings transport, CollectorOutput output, Action<string> step,
        CancellationToken cancellation = default, Action? authenticated = null, RunShared? shared = null, SharedWait? sharedWait = null,
        Func<bool>? credentialVerified = null, Action? loginAccepted = null)
    {
        _credentialVerified = credentialVerified;
        Cancellation = cancellation;
        _shared = shared ?? new RunShared();
        _sharedWait = sharedWait;
        _authenticated = authenticated;
        _loginAccepted = loginAccepted;
        Target = target;
        Credential = credential;
        Transport = transport;
        Output = output;
        _step = step;
    }

    public Target Target { get; }
    public CredentialProfile? Credential { get; }
    public TransportSettings Transport { get; }
    public CollectorOutput Output { get; }
    /// <summary>The project's thresholds for UPS notes; copied into the raw data so that the document states them.</summary>
    public UpsThresholds Ups { get; init; } = new();
    /// <summary>Settings of the network map; the SNMP collector copies them into the raw data.</summary>
    public NetworkMapSettings Map { get; init; } = new();
    /// <summary>SNMP capture of the run; null if none is chosen.</summary>
    public Snmp.SnmpCaptureStore? SnmpCapture { get; init; }
    /// <summary>Linux: sudo -n for the read commands of the script, chosen per run.</summary>
    public bool LinuxSudo { get; init; }
    private readonly RunShared _shared;
    private readonly SharedWait? _sharedWait;
    private readonly List<string> _claims = [];

    /// <summary>
    /// Reads something that is needed only once in the whole run (see <see cref="RunShared.OnceAsync"/>).
    /// While waiting for another job, the own time limit is paused and the parallel slot is free.
    /// </summary>
    /// <returns><c>true</c> if this job did the reading.</returns>
    public Task<bool> OnceAsync(string key, Func<Task<bool>> action) =>
        _shared.OnceAsync(key, async () =>
        {
            var done = await action().ConfigureAwait(false);
            if (done)
                lock (_claims) _claims.Add(key);
            return done;
        }, Cancellation, _sharedWait);

    /// <summary>Stores a value for later jobs (see <see cref="RunShared.Publish"/>).</summary>
    public void Publish(string key, string value, bool replace = false) => _shared.Publish(key, value, Target.DisplayName, replace);

    /// <summary>Stored values with the job that stored them (see <see cref="RunShared.Published"/>).</summary>
    public IReadOnlyDictionary<string, string> Published(string key) => _shared.Published(key);

    /// <summary>By the runner, before it discards the data of this attempt: what was read must be read again by another
    /// one.</summary>
    public void ReleaseShared()
    {
        lock (_claims)
        {
            foreach (var key in _claims) _shared.Release(key);
            _claims.Clear();
        }
    }

    /// <summary>Cancellation and time limit of the job.</summary>
    public CancellationToken Cancellation { get; }

    /// <summary>
    /// To be called by the collector right after the first successful logon: from then on the profile may be used in parallel
    /// on further targets without waiting for this job to end.
    /// </summary>
    public void MarkAuthenticated() => _authenticated?.Invoke();

    /// <summary>
    /// The logon was accepted, but over an unconfirmed channel (e.g. self-signed certificate, unverified on first contact): the
    /// profile does not count as confirmed, but the next logon with it may already begin (still one after another).
    /// </summary>
    public void MarkLoginAccepted() => _loginAccepted?.Invoke();

    private readonly Func<bool>? _credentialVerified;

    /// <summary>
    /// The profile has already logged on somewhere in this run: its password is correct. A rejection then means "no permissions
    /// here" and must not disable the profile for the whole run.
    /// </summary>
    public bool CredentialVerified => _credentialVerified?.Invoke() ?? false;

    /// <summary>Reports the current step to the UI ("Reading services").</summary>
    public void Step(string message) => _step(message);

    /// <summary>
    /// Runs a sub-step; if it fails, this is recorded as a warning and the collector continues with the rest (one missing part
    /// should not prevent everything).
    /// Logon errors, cancellation and violations of read-only and target range are not swallowed: they should mark the job as
    /// failed or blocked, not as "with notes".
    /// </summary>
    public async Task SectionAsync(string step, Func<Task> action)
    {
        Cancellation.ThrowIfCancellationRequested();
        Step(step);
        try
        {
            await action().ConfigureAwait(false);
        }
        catch (Exception ex) when (!IsFatal(ex))
        {
            Output.Warnings.Add($"{step}: {ex.Message}");
            Output.Status = CollectStatus.Partial;
        }
    }

    /// <summary>Errors that must never turn into a note (see <see cref="SectionAsync(string, Func{Task})"/>).</summary>
    public static bool IsFatal(Exception ex)
    {
        // Also wrapped: HttpClient reports a target range violation during connection setup as HttpRequestException.
        for (var e = ex; e is not null; e = e.InnerException)
            // A changed TLS certificate concerns the whole target, not one section: no "partial result" with gaps.
            if (e is AuthenticationFailedException or OperationCanceledException or ReadOnlyViolationException or ScopeViolationException
                or IdentityChangedException)
                return true;
        return false;
    }

    public Task SectionAsync(string step, Action action) => SectionAsync(step, () =>
    {
        action();
        return Task.CompletedTask;
    });
}
