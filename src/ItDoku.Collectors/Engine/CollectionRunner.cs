using System.Collections.Concurrent;
using System.Diagnostics;
using ItDoku.Core;
using ItDoku.Core.Access;
using ItDoku.Core.Model;
using ItDoku.Core.Scope;
using ItDoku.Transports;

namespace ItDoku.Collectors.Engine;

/// <summary>A job: collector + target + eligible credential profiles (in order).</summary>
public sealed record CollectJob(Target Target, ICollector Collector, IReadOnlyList<CredentialProfile?> Credentials);

public sealed class RunOptions
{
    public int Parallelism { get; init; } = ProjectDefinition.DefaultParallelism;
    public TimeSpan CollectorTimeout { get; init; } = TimeSpan.FromMinutes(ProjectDefinition.DefaultCollectorTimeoutMinutes);
    public UpsThresholds Ups { get; init; } = new();
    public NetworkMapSettings Map { get; init; } = new();
    /// <summary>SNMP capture; null = none (default).</summary>
    public Snmp.SnmpCaptureStore? SnmpCapture { get; init; }
    /// <summary>Linux: sudo -n for the read commands of the script (see <see cref="ProjectDefinition.LinuxSudo"/>).</summary>
    public bool LinuxSudo { get; init; }
}

/// <summary>
/// Runs jobs in parallel, reports progress, stores raw data and protects against account lockouts: a profile whose logon fails
/// once is no longer used for the rest of the run.
/// </summary>
public sealed class CollectionRunner(TransportSettings transport, RunStore store, IProgress<RunEvent> progress, RunOptions options)
{
    private int _completed;
    private readonly ConcurrentDictionary<Guid, ProfileGate> _profileGates = new();

    /// <summary>
    /// A profile that has never been used successfully is used by only one job at a time, until the first successful logon.
    /// Otherwise parallel jobs with a wrong password produce many failed attempts before the block takes effect, and the
    /// account at the customer gets locked.
    /// </summary>
    private sealed class ProfileGate
    {
        public SemaphoreSlim Lock { get; } = new(1, 1);
        public volatile bool Verified;
        /// <summary>"Access denied" in a row, without a success in between.</summary>
        public int DeniedStreak;
        /// <summary>Rejections by devices with their own accounts (BMC) per collector, without a success of this collector in
        /// between.</summary>
        public ConcurrentDictionary<string, int> DeviceRejections { get; } = new(StringComparer.Ordinal);
    }

    /// <summary>
    /// A device with its own accounts that rejects a profile disables it only for itself. An unqualified name can however be a
    /// domain account on a BMC with directory integration: after this many rejections on different devices in a row the profile
    /// is disabled for the run. Security parameter, not a setting.
    /// </summary>
    internal const int MaxDeviceRejections = 3;

    /// <summary>This many rejected profiles per device, then no further attempts there (BMCs often block the source
    /// address).</summary>
    internal const int MaxRejectedProfilesPerDevice = 3;

    /// <summary>
    /// With NTLM/DCOM, code 5 can also be a wrong password and then counts as a failed attempt on the DC.
    /// So even a confirmed profile is disabled after this many code 5 errors in a row.
    /// Security parameter below usual lockout thresholds (5–10), deliberately not a setting.
    /// </summary>
    internal const int MaxAccessDeniedStreak = 3;

    /// <summary>Holds the profile lock of an attempt; released exactly once (after logon or at the end).</summary>
    private sealed class GateLease(ProfileGate gate)
    {
        private int _released;

        public void MarkVerified()
        {
            gate.Verified = true;
            Release();
        }

        public void Release()
        {
            if (Interlocked.Exchange(ref _released, 1) == 0) gate.Lock.Release();
        }
    }

    public async Task<IReadOnlyList<CollectorOutput>> RunAsync(IReadOnlyList<CollectJob> jobs, CancellationToken ct)
    {
        var total = jobs.Count;
        var results = new CollectorOutput[total];
        var shared = new RunShared();
        foreach (var group in jobs.GroupBy(j => j.Collector.Name, StringComparer.OrdinalIgnoreCase))
            shared.Expect(group.Key, group.Count());
        using var slots = new SemaphoreSlim(Math.Max(1, options.Parallelism));
        Report(RunEventLevel.Info, Tr($"{total} queries started on {jobs.Select(j => j.Target.Address).Distinct().Count()} systems"));

        var tasks = jobs.Select(async (job, index) =>
        {
            await slots.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                results[index] = await RunJobAsync(job, total, slots, shared, ct).ConfigureAwait(false);
            }
            finally
            {
                shared.Finished(job.Collector.Name);
                slots.Release();
            }
        });
        await Task.WhenAll(tasks).ConfigureAwait(false);

        var failed = results.Count(r => r.Status == CollectStatus.Failed);
        var skipped = results.Count(r => r.Status == CollectStatus.Skipped);
        Report(failed + skipped > 0 ? RunEventLevel.Warning : RunEventLevel.Success, Tr($"Done: {CollectSummary.Text(results)}"));
        return results;
    }

    private async Task<CollectorOutput> RunJobAsync(CollectJob job, int total, SemaphoreSlim slots, RunShared shared, CancellationToken ct)
    {
        var target = job.Target;
        var collector = job.Collector;
        var output = new CollectorOutput
        {
            Collector = collector.Name,
            Target = target.Address,
            HostName = target.HostName,
            Category = collector.Category,
            AccessGuide = AccessNeeds.GuideKey(collector.Name, target),
        };
        var candidates = job.Credentials.Count == 0 ? [null] : job.Credentials;
        // Notes that apply across profile changes (skipped or rejected profiles).
        // Warnings of a discarded attempt (e.g. "fallback to DCOM") are not among them.
        var carried = new List<string>();
        var attempted = false;
        var rejectedHere = 0;
        CollectContext? previous = null;

        // Before every logon: wait for other jobs (without a parallel slot, otherwise all would wait for each other)
        // and ask whether the target has already been read otherwise.
        if (collector.RunsAfter is { } before)
        {
            var wait = shared.WaitForAsync(before, ct);
            if (!wait.IsCompleted)
                Report(RunEventLevel.Step, Tr($"waiting until all \"{before}\" queries have finished"), target.DisplayName, collector.Name);
            slots.Release();
            try
            {
                await wait.ConfigureAwait(false);
            }
            finally
            {
                await slots.WaitAsync(CancellationToken.None).ConfigureAwait(false);
            }
        }
        // Duration only from here: the waiting time for other jobs does not belong to this query.
        var sw = Stopwatch.StartNew();
        var covered = collector.SkipReason(target, shared);
        if (covered is not null)
        {
            carried.Add(covered);
            candidates = [];
        }

        // Messages of all rejections on this device only (the error list keeps only those of the last attempt).
        var rejections = new List<string>();
        var tried = new List<string>();
        foreach (var credential in candidates)
        {
            if (SkipDisabled(credential, carried)) continue;

            var lease = await AcquireProfileAsync(credential, slots, ct).ConfigureAwait(false);
            if (SkipDisabled(credential, carried))
            {
                lease?.Release();
                continue;
            }

            attempted = true;
            // The data of the previous attempt is about to be discarded; what it had read for the whole run must be read again.
            previous?.ReleaseShared();
            output.CredentialProfile = credential?.Name;
            output.Status = CollectStatus.Ok;
            output.Problem = null;
            output.Errors.Clear();
            output.Data.Clear();
            output.Warnings.Clear();
            output.Warnings.AddRange(carried);

            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(options.CollectorTimeout);
            var profileGate = credential is null ? null : _profileGates.GetOrAdd(credential.Id, _ => new ProfileGate());
            // A profile is only confirmed if the collector reports a real logon
            // (a run against the own machine does not check the password).
            Action? authenticated = profileGate is null ? null : () =>
            {
                Volatile.Write(ref profileGate.DeniedStreak, 0);
                if (lease is not null) lease.MarkVerified();
                else profileGate.Verified = true;
            };
            // If the job waits for another one (e.g. domain data from another DC), it neither occupies
            // a parallel slot nor uses up its time limit; it waits until the run is canceled.
            var active = Stopwatch.StartNew();
            var sharedWait = new SharedWait(
                () =>
                {
                    timeout.CancelAfter(Timeout.InfiniteTimeSpan);
                    active.Stop();
                    slots.Release();
                },
                async () =>
                {
                    await slots.WaitAsync(CancellationToken.None).ConfigureAwait(false);
                    active.Start();
                    var rest = options.CollectorTimeout - active.Elapsed;
                    timeout.CancelAfter(rest > TimeSpan.Zero ? rest : TimeSpan.Zero);
                },
                ct);
            // Logon accepted (unverified channel): lock free for the next logon, and the rejections
            // "in a row" start over, as after a success, otherwise rejections would be counted across this success.
            Action loginAccepted = () =>
            {
                profileGate?.DeviceRejections.TryRemove(collector.Name, out _);
                lease?.Release();
            };
            var context = new CollectContext(target, credential, transport, output,
                step => Report(RunEventLevel.Step, step, target.DisplayName, collector.Name),
                timeout.Token, authenticated, shared, sharedWait, () => profileGate is { Verified: true }, loginAccepted)
            {
                Ups = options.Ups,
                Map = options.Map,
                SnmpCapture = options.SnmpCapture,
                LinuxSudo = options.LinuxSudo,
            };
            previous = context;
            try
            {
                await collector.CollectAsync(context, timeout.Token).ConfigureAwait(false);
                profileGate?.DeviceRejections.TryRemove(collector.Name, out _);
                break;
            }
            catch (AuthenticationFailedException ex) when (credential is not null && profileGate is not null && ex.TargetOnly
                                                           && !IsDomainAccount(credential) && CollectorCatalog.Fits(collector, credential, target)
                                                           && (!CountsRejectionsAcrossDevices(credential.Kind)
                                                               || profileGate.DeviceRejections.AddOrUpdate(collector.Name, 1, (_, n) => n + 1) < MaxDeviceRejections))
            {
                // API tokens and SNMP without a counter across devices (see CountsRejectionsAcrossDevices); each device still
                // sees
                // at most one attempt per profile.
                // A device with its own accounts (BMC) does not know the profile: only here does it count as wrong, the next
                // one is
                // tried. Each device thus sees at most one failed attempt per profile; domain accounts never get here.
                output.Status = CollectStatus.Failed;
                output.Problem = ex.AccessDenied ? CollectProblem.AccessDenied : CollectProblem.Rejected;
                output.Errors.Add(ex.Message);
                rejections.Add(ex.Message);
                tried.Add(credential.Name);
                carried.Add(Tr($"Profile '{credential.Name}' rejected on this device"));
                if (++rejectedHere >= MaxRejectedProfilesPerDevice)
                {
                    carried.Add(Tr($"No further attempts on this device after {rejectedHere} rejected profiles"));
                    break;
                }
            }
            catch (AuthenticationFailedException ex) when (credential is not null && ex.TargetOnly)
            {
                // Limit reached (or a domain account that does not belong here at all): disable as for a real rejection.
                var reason = IsDomainAccount(credential)
                    ? Tr($"Logon to {target.DisplayName} rejected")
                    : Tr($"rejected on {MaxDeviceRejections} devices in a row");
                credential.Disable(reason);
                output.Status = CollectStatus.Failed;
                output.Problem = ex.AccessDenied ? CollectProblem.AccessDenied : CollectProblem.Rejected;
                output.Errors.Add(ex.Message);
                rejections.Add(ex.Message);
                carried.Add(Tr($"Profile '{credential.Name}': {reason} – disabled for this run"));
                Report(RunEventLevel.Warning, Tr($"Profile '{credential.Name}': {reason} – disabled for this run"), target.DisplayName, collector.Name);
            }
            catch (AuthenticationFailedException ex) when (credential is not null && profileGate is { Verified: true }
                                                           && ex.AccessDenied && IsDomainAccount(credential)
                                                           && Interlocked.Increment(ref profileGate.DeniedStreak) < MaxAccessDeniedStreak)
            {
                // Confirmed domain account without permissions on this system: do not disable, try the next profile here.
                output.Status = CollectStatus.Failed;
                output.Problem = CollectProblem.AccessDenied;
                output.Errors.Add(ex.Message);
                carried.Add(Tr($"Profile '{credential.Name}': access denied"));
            }
            catch (AuthenticationFailedException ex) when (credential is not null)
            {
                // Disable at once: further attempts with this profile could lock the account at the customer.
                credential.Disable(Tr($"Logon to {target.DisplayName} rejected"));
                output.Status = CollectStatus.Failed;
                output.Problem = ex.AccessDenied ? CollectProblem.AccessDenied : CollectProblem.Rejected;
                output.Errors.Add(ex.Message);
                carried.Add(Tr($"Profile '{credential.Name}' rejected"));
                Report(RunEventLevel.Warning, Tr($"Logon with '{credential.Name}' rejected – profile disabled for this run"), target.DisplayName, collector.Name);
                if (collector.StopAfterRejection)
                {
                    carried.Add(Tr("No further profiles on this system after a rejection"));
                    break;
                }
            }
            catch (OperationCanceledException) when (timeout.IsCancellationRequested && !ct.IsCancellationRequested)
            {
                output.Status = CollectStatus.Failed;
                output.Problem = CollectProblem.TimeLimit;
                output.Errors.Add(Tr($"Time limit of {options.CollectorTimeout.TotalMinutes:0.#} minutes exceeded"));
                break;
            }
            catch (OperationCanceledException ex) when (!ct.IsCancellationRequested)
            {
                // Timeout of a single connection, not the job's time limit.
                output.Status = CollectStatus.Failed;
                output.Problem = CollectProblem.Unreachable;
                output.Errors.Add(Tr($"Timeout: {ex.Message}"));
                break;
            }
            catch (ScopeViolationException ex)
            {
                output.Status = CollectStatus.Failed;
                output.Errors.Add(ex.Message);
                break;
            }
            catch (IdentityChangedException ex)
            {
                // Not a logon error (the profile stays usable) and no further profile: each would go to the same remote end.
                output.Status = CollectStatus.Failed;
                output.Problem = CollectProblem.IdentityChanged;
                output.Errors.Add(ex.Message);
                break;
            }
            catch (ProfileNotSuitableException ex) when (credential is not null)
            {
                // Unusable here but not rejected: next profile, the profile stays usable everywhere.
                output.Status = CollectStatus.Failed;
                output.Problem = CollectProblem.NotSuitable;
                output.Errors.Add(ex.Message);
                carried.Add(Tr($"Profile '{credential.Name}' does not fit here: {ex.Message}"));
            }
            catch (ReadOnlyViolationException ex)
            {
                // Programming error in a collector: blocked and clearly reported.
                output.Status = CollectStatus.Failed;
                output.Errors.Add(Tr($"Blocked (read-only): {ex.Message}"));
                break;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                output.Status = CollectStatus.Failed;
                // No connection (port closed, device off): remedy "check reachability"; otherwise without an error kind.
                output.Problem = ex.IsConnectionFailure() ? CollectProblem.Unreachable : null;
                output.Errors.Add(ex.Message);
                break;
            }
            finally
            {
                lease?.Release();
            }
        }

        if (!attempted)
        {
            output.Status = covered is null ? CollectStatus.Skipped : CollectStatus.Covered;
            // All profiles were already disabled in the run (after rejections): show the remedy for the rejection.
            if (covered is null && job.Credentials.Count > 0 && job.Credentials.All(c => c is not null && c.IsDisabled))
                output.Problem = CollectProblem.Rejected;
            output.Warnings.Clear();
            output.Warnings.AddRange(carried);
        }
        else if (output.Status == CollectStatus.Failed)
        {
            // Notes of the last failed attempt (e.g. "no further attempts on this device") belong to it.
            foreach (var note in carried.Where(n => !output.Warnings.Contains(n))) output.Warnings.Add(note);
            // Only if the last attempt was also such a rejection (no other error after it).
            if (output.Errors.All(rejections.Contains) && collector.IsAbsent(rejections))
            {
                // "rejected" was not true here: nobody answered.
                // Without an error kind: many systems simply have no SNMP, a remedy would be wrong there.
                output.Status = CollectStatus.Skipped;
                output.Problem = null;
                output.Warnings.Clear();
                output.Warnings.Add(Tr($"No response (tried: {string.Join(", ", tried)})"));
            }
        }

        output.DurationMs = sw.ElapsedMilliseconds;
        try
        {
            store.WriteRaw(output);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException or ArgumentException)
        {
            // A result that cannot be written must not abort the run; the report is built from the others.
            output.Errors.Add(Tr($"Raw data could not be saved: {ex.Message}"));
            output.Status = CollectStatus.Failed;
        }

        var done = Interlocked.Increment(ref _completed);
        var (level, text) = output.Status switch
        {
            CollectStatus.Ok => (RunEventLevel.Success, Tr($"done ({sw.Elapsed.TotalSeconds:0.0} s)")),
            CollectStatus.Partial => (RunEventLevel.Warning, Tr($"done with {output.Warnings.Count} notes")),
            CollectStatus.Skipped => (RunEventLevel.Warning, Tr($"skipped: {string.Join("; ", output.Warnings)}")),
            CollectStatus.Covered => (RunEventLevel.Info, string.Join("; ", output.Warnings)),
            _ => (RunEventLevel.Error, Tr($"failed: {string.Join("; ", output.Errors)}")),
        };
        Report(level, text, target.DisplayName, collector.Name, done, total);
        return output;
    }

    /// <summary>
    /// DOMAIN\user or UPN. With local or unqualified accounts a different account is meant on every target system; a logon on
    /// one system confirms nothing there.
    /// </summary>
    internal static bool IsDomainAccount(CredentialProfile credential)
    {
        // A Proxmox token "user@realm!name" or an SNMPv3 user with @ is not an account that counts failed attempts on a DC.
        if (credential.Kind is CredentialKind.ApiToken or CredentialKind.SnmpCommunity or CredentialKind.SnmpV3) return false;
        var user = credential.UserName ?? "";
        if (user.Contains('@', StringComparison.Ordinal)) return true;
        return Prefix(user) is { } prefix && !IsLocalPrefix(prefix);
    }

    /// <summary>
    /// Whether rejections on several devices in a row disable the profile for the run (protection against account lockouts on
    /// BMCs and ESXi). Not for API tokens (only valid in their own Proxmox cluster) and SNMP: a community or a v3 user belongs
    /// to the device, many systems have no SNMP at all (no response counts like a rejection), and SNMP knows no account
    /// lockout.
    /// </summary>
    internal static bool CountsRejectionsAcrossDevices(CredentialKind kind) =>
        kind is not (CredentialKind.ApiToken or CredentialKind.SnmpCommunity or CredentialKind.SnmpV3);

    /// <summary>
    /// Whether a not yet confirmed profile is tried on only one device at a time (protection against account lockouts). Not for
    /// SNMP: no account lockout, and with v2c a response confirms nothing; one after another, every silent system in the range
    /// would cost two time limits before the next one gets its turn.
    /// </summary>
    internal static bool TriedOneAtATime(CredentialKind kind) =>
        kind is not (CredentialKind.SnmpCommunity or CredentialKind.SnmpV3);

    /// <summary>".\name" or "localhost\name": explicitly a local Windows account, does not belong on a BMC.</summary>
    internal static bool IsWindowsLocalAccount(CredentialProfile credential) =>
        Prefix(credential.UserName ?? "") is { } prefix && IsLocalPrefix(prefix);

    private static string? Prefix(string user)
    {
        var i = user.IndexOf('\\', StringComparison.Ordinal);
        return i > 0 ? user[..i] : null;
    }

    private static bool IsLocalPrefix(string prefix) => prefix == "." || prefix.Equals("localhost", StringComparison.OrdinalIgnoreCase);

    private static bool SkipDisabled(CredentialProfile? credential, List<string> carried)
    {
        if (credential is not { IsDisabled: true }) return false;
        var note = Tr($"Profile '{credential.Name}' skipped: {credential.DisabledReason}");
        if (!carried.Contains(note)) carried.Add(note);
        return true;
    }

    /// <summary>
    /// Takes the profile lock while the profile is unconfirmed. While waiting, the parallel slot is released so that jobs with
    /// other profiles are not starved.
    /// </summary>
    private async Task<GateLease?> AcquireProfileAsync(CredentialProfile? credential, SemaphoreSlim slots, CancellationToken ct)
    {
        if (credential is null) return null;
        var gate = _profileGates.GetOrAdd(credential.Id, _ => new ProfileGate());
        if (gate.Verified || !TriedOneAtATime(credential.Kind)) return null;
        if (!gate.Lock.Wait(0))
        {
            slots.Release();
            try
            {
                await gate.Lock.WaitAsync(ct).ConfigureAwait(false);
            }
            finally
            {
                // Get the slot back (also on cancel, so that the release in the caller is correct).
                await slots.WaitAsync(CancellationToken.None).ConfigureAwait(false);
            }
        }
        if (gate.Verified)
        {
            gate.Lock.Release();
            return null;
        }
        return new GateLease(gate);
    }

    private void Report(RunEventLevel level, string message, string? target = null, string? collector = null, int? completed = null, int? total = null)
    {
        var e = new RunEvent(DateTimeOffset.Now, level, message, target, collector, completed, total);
        store.Log(e);
        progress.Report(e);
    }
}
