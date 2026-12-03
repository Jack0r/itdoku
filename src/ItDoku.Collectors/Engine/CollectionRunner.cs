using System.Collections.Concurrent;
using System.Diagnostics;
using ItDoku.Core;
using ItDoku.Core.Access;
using ItDoku.Core.Model;
using ItDoku.Core.Scope;
using ItDoku.Transports;

namespace ItDoku.Collectors.Engine;

/// <summary>Ein Auftrag: Collector + Ziel + in Frage kommende Zugangsprofile (in Reihenfolge).</summary>
public sealed record CollectJob(Target Target, ICollector Collector, IReadOnlyList<CredentialProfile?> Credentials);

public sealed class RunOptions
{
    public int Parallelism { get; init; } = ProjectDefinition.DefaultParallelism;
    public TimeSpan CollectorTimeout { get; init; } = TimeSpan.FromMinutes(ProjectDefinition.DefaultCollectorTimeoutMinutes);
    public UpsThresholds Ups { get; init; } = new();
    public NetworkMapSettings Map { get; init; } = new();
    /// <summary>SNMP-Mitschnitt; null = keiner (Standard).</summary>
    public Snmp.SnmpCaptureStore? SnmpCapture { get; init; }
    /// <summary>Linux: sudo -n für die Lesebefehle des Skripts (siehe <see cref="ProjectDefinition.LinuxSudo"/>).</summary>
    public bool LinuxSudo { get; init; }
}

/// <summary>
/// Führt Aufträge parallel aus, meldet Fortschritt, speichert Rohdaten und schützt vor
/// Kontosperren: Ein Profil, dessen Anmeldung einmal scheitert, wird für den Rest des
/// Laufs nicht mehr verwendet.
/// </summary>
public sealed class CollectionRunner(TransportSettings transport, RunStore store, IProgress<RunEvent> progress, RunOptions options)
{
    private int _completed;
    private readonly ConcurrentDictionary<Guid, ProfileGate> _profileGates = new();

    /// <summary>
    /// Ein noch nie erfolgreich verwendetes Profil wird nur von einem Auftrag zur Zeit benutzt,
    /// bis zur ersten erfolgreichen Anmeldung. Sonst erzeugen parallele Aufträge mit einem falschen
    /// Kennwort viele Fehlversuche, bevor die Sperre greift, und das Konto beim Kunden wird gesperrt.
    /// </summary>
    private sealed class ProfileGate
    {
        public SemaphoreSlim Lock { get; } = new(1, 1);
        public volatile bool Verified;
        /// <summary>„Zugriff verweigert“ in Folge, ohne Erfolg dazwischen.</summary>
        public int DeniedStreak;
        /// <summary>Ablehnungen durch Geräte mit eigenen Konten (BMC) je Collector, ohne Erfolg dieses Collectors dazwischen.</summary>
        public ConcurrentDictionary<string, int> DeviceRejections { get; } = new(StringComparer.Ordinal);
    }

    /// <summary>
    /// Ein Gerät mit eigenen Konten, das ein Profil ablehnt, sperrt es nur für sich. Ein unqualifizierter Name kann
    /// aber an einem BMC mit Verzeichnisanbindung doch ein Domänenkonto sein: Nach so vielen Ablehnungen an
    /// verschiedenen Geräten in Folge wird das Profil für den Lauf gesperrt. Sicherheitsparameter, keine Einstellung.
    /// </summary>
    internal const int MaxDeviceRejections = 3;

    /// <summary>So viele abgelehnte Profile je Gerät, danach keine weiteren Versuche dort (BMCs sperren oft die Quelladresse).</summary>
    internal const int MaxRejectedProfilesPerDevice = 3;

    /// <summary>
    /// Code 5 kann bei NTLM/DCOM auch ein falsches Kennwort sein und zählt dann am DC als Fehlversuch.
    /// Deshalb sperrt auch ein bestätigtes Profil nach so vielen Code-5-Fehlern in Folge.
    /// Sicherheitsparameter unter üblichen Sperrschwellen (5–10), bewusst keine Einstellung.
    /// </summary>
    internal const int MaxAccessDeniedStreak = 3;

    /// <summary>Hält die Profilsperre eines Versuchs; Freigabe genau einmal (nach Anmeldung oder am Ende).</summary>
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
        Report(RunEventLevel.Info, $"{total} Abfragen auf {jobs.Select(j => j.Target.Address).Distinct().Count()} Systemen gestartet");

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
        Report(failed + skipped > 0 ? RunEventLevel.Warning : RunEventLevel.Success, "Fertig: " + CollectSummary.Text(results));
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
        // Hinweise, die über Profilwechsel hinweg gelten (übersprungene oder abgelehnte Profile).
        // Warnungen eines verworfenen Versuchs (z. B. "Rückfall auf DCOM") gehören nicht dazu.
        var carried = new List<string>();
        var attempted = false;
        var rejectedHere = 0;
        CollectContext? previous = null;

        // Vor jeder Anmeldung: auf andere Aufträge warten (ohne Parallel-Platz, sonst warteten alle aufeinander)
        // und fragen, ob das Ziel schon anderweitig gelesen wurde.
        if (collector.RunsAfter is { } before)
        {
            var wait = shared.WaitForAsync(before, ct);
            if (!wait.IsCompleted)
                Report(RunEventLevel.Step, $"wartet, bis alle Abfragen „{before}“ fertig sind", target.DisplayName, collector.Name);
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
        // Dauer erst ab hier: Die Wartezeit auf andere Aufträge gehört nicht zu dieser Abfrage.
        var sw = Stopwatch.StartNew();
        var covered = collector.SkipReason(target, shared);
        if (covered is not null)
        {
            carried.Add(covered);
            candidates = [];
        }

        // Meldungen aller Ablehnungen nur an diesem Gerät (die Fehlerliste hält nur die des letzten Versuchs).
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
            // Die Daten des vorigen Versuchs werden gleich verworfen; was er für den ganzen Lauf gelesen hatte, muss neu gelesen werden.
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
            // Bestätigt wird ein Profil nur, wenn der Collector eine echte Anmeldung meldet
            // (ein Lauf gegen den eigenen Rechner prüft das Kennwort nicht).
            Action? authenticated = profileGate is null ? null : () =>
            {
                Volatile.Write(ref profileGate.DeniedStreak, 0);
                if (lease is not null) lease.MarkVerified();
                else profileGate.Verified = true;
            };
            // Wartet der Auftrag auf einen anderen (z. B. Domänendaten von einem anderen DC), belegt er weder
            // einen Parallel-Platz noch verbraucht er sein Zeitlimit; gewartet wird bis zum Abbruch des Laufs.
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
            // Anmeldung angenommen (ungeprüfter Kanal): Sperre frei für die nächste Anmeldung, und die Ablehnungen
            // „in Folge“ beginnen neu, wie nach einem Erfolg, sonst zählten Ablehnungen über diesen Erfolg hinweg.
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
                // API-Token und SNMP ohne Zähler über Geräte hinweg (siehe CountsRejectionsAcrossDevices); jedes Gerät sieht
                // weiter höchstens einen Versuch je Profil.
                // Gerät mit eigenen Konten (BMC) kennt das Profil nicht: Nur hier gilt es als falsch, das nächste wird
                // versucht. Jedes Gerät sieht so höchstens einen Fehlversuch je Profil; Domänenkonten kommen nie hierher.
                output.Status = CollectStatus.Failed;
                output.Problem = ex.AccessDenied ? CollectProblem.AccessDenied : CollectProblem.Rejected;
                output.Errors.Add(ex.Message);
                rejections.Add(ex.Message);
                tried.Add(credential.Name);
                carried.Add($"Profil '{credential.Name}' an diesem Gerät abgelehnt");
                if (++rejectedHere >= MaxRejectedProfilesPerDevice)
                {
                    carried.Add($"Nach {rejectedHere} abgelehnten Profilen keine weiteren Versuche an diesem Gerät");
                    break;
                }
            }
            catch (AuthenticationFailedException ex) when (credential is not null && ex.TargetOnly)
            {
                // Grenze erreicht (oder ein Domänenkonto, das gar nicht hierher gehört): wie eine echte Ablehnung sperren.
                var reason = IsDomainAccount(credential)
                    ? $"Anmeldung an {target.DisplayName} abgelehnt"
                    : $"an {MaxDeviceRejections} Geräten in Folge abgelehnt";
                credential.Disable(reason);
                output.Status = CollectStatus.Failed;
                output.Problem = ex.AccessDenied ? CollectProblem.AccessDenied : CollectProblem.Rejected;
                output.Errors.Add(ex.Message);
                rejections.Add(ex.Message);
                carried.Add($"Profil '{credential.Name}' {reason} – für diesen Lauf gesperrt");
                Report(RunEventLevel.Warning, $"Profil '{credential.Name}' {reason} – für diesen Lauf gesperrt", target.DisplayName, collector.Name);
            }
            catch (AuthenticationFailedException ex) when (credential is not null && profileGate is { Verified: true }
                                                           && ex.AccessDenied && IsDomainAccount(credential)
                                                           && Interlocked.Increment(ref profileGate.DeniedStreak) < MaxAccessDeniedStreak)
            {
                // Bestätigtes Domänenkonto, auf diesem System ohne Rechte: nicht sperren, hier das nächste Profil versuchen.
                output.Status = CollectStatus.Failed;
                output.Problem = CollectProblem.AccessDenied;
                output.Errors.Add(ex.Message);
                carried.Add($"Profil '{credential.Name}': Zugriff verweigert");
            }
            catch (AuthenticationFailedException ex) when (credential is not null)
            {
                // Sofort sperren: weitere Versuche mit diesem Profil könnten das Konto beim Kunden sperren.
                credential.Disable($"Anmeldung an {target.DisplayName} abgelehnt");
                output.Status = CollectStatus.Failed;
                output.Problem = ex.AccessDenied ? CollectProblem.AccessDenied : CollectProblem.Rejected;
                output.Errors.Add(ex.Message);
                carried.Add($"Profil '{credential.Name}' abgelehnt");
                Report(RunEventLevel.Warning, $"Anmeldung mit '{credential.Name}' abgelehnt – Profil für diesen Lauf gesperrt", target.DisplayName, collector.Name);
                if (collector.StopAfterRejection)
                {
                    carried.Add("Nach einer Ablehnung keine weiteren Profile an diesem System");
                    break;
                }
            }
            catch (OperationCanceledException) when (timeout.IsCancellationRequested && !ct.IsCancellationRequested)
            {
                output.Status = CollectStatus.Failed;
                output.Problem = CollectProblem.TimeLimit;
                output.Errors.Add($"Zeitlimit von {options.CollectorTimeout.TotalMinutes:0.#} Minuten überschritten");
                break;
            }
            catch (OperationCanceledException ex) when (!ct.IsCancellationRequested)
            {
                // Zeitüberschreitung einer einzelnen Verbindung, nicht das Zeitlimit des Auftrags.
                output.Status = CollectStatus.Failed;
                output.Problem = CollectProblem.Unreachable;
                output.Errors.Add("Zeitüberschreitung: " + ex.Message);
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
                // Kein Anmeldefehler (das Profil bleibt nutzbar) und kein weiteres Profil: Jedes ginge an denselben Gegenüber.
                output.Status = CollectStatus.Failed;
                output.Problem = CollectProblem.IdentityChanged;
                output.Errors.Add(ex.Message);
                break;
            }
            catch (ProfileNotSuitableException ex) when (credential is not null)
            {
                // Hier unbrauchbar, aber nicht abgelehnt: nächstes Profil, das Profil bleibt überall nutzbar.
                output.Status = CollectStatus.Failed;
                output.Problem = CollectProblem.NotSuitable;
                output.Errors.Add(ex.Message);
                carried.Add($"Profil '{credential.Name}' passt hier nicht: {ex.Message}");
            }
            catch (ReadOnlyViolationException ex)
            {
                // Programmierfehler in einem Collector: blockiert und deutlich gemeldet.
                output.Status = CollectStatus.Failed;
                output.Errors.Add("Blockiert (nur lesen): " + ex.Message);
                break;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                output.Status = CollectStatus.Failed;
                // Keine Verbindung (Port zu, Gerät aus): Behebung „Erreichbarkeit prüfen“; sonst ohne Fehlerart.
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
            // Alle Profile waren schon im Lauf gesperrt (nach Ablehnungen): die Behebung der Ablehnung zeigen.
            if (covered is null && job.Credentials.Count > 0 && job.Credentials.All(c => c is not null && c.IsDisabled))
                output.Problem = CollectProblem.Rejected;
            output.Warnings.Clear();
            output.Warnings.AddRange(carried);
        }
        else if (output.Status == CollectStatus.Failed)
        {
            // Hinweise des letzten gescheiterten Versuchs (z. B. „keine weiteren Versuche an diesem Gerät“) gehören dazu.
            foreach (var note in carried.Where(n => !output.Warnings.Contains(n))) output.Warnings.Add(note);
            // Nur wenn auch der letzte Versuch eine solche Ablehnung war (kein anderer Fehler danach).
            if (output.Errors.All(rejections.Contains) && collector.IsAbsent(rejections))
            {
                // „abgelehnt“ stimmte hier nicht: Es hat niemand geantwortet.
                // Ohne Fehlerart: Viele Systeme haben schlicht kein SNMP, eine Behebung wäre dort falsch.
                output.Status = CollectStatus.Skipped;
                output.Problem = null;
                output.Warnings.Clear();
                output.Warnings.Add($"Keine Antwort (versucht: {string.Join(", ", tried)})");
            }
        }

        output.DurationMs = sw.ElapsedMilliseconds;
        try
        {
            store.WriteRaw(output);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException or ArgumentException)
        {
            // Ein nicht schreibbares Ergebnis darf den Lauf nicht abbrechen; der Bericht entsteht aus den übrigen.
            output.Errors.Add("Rohdaten konnten nicht gespeichert werden: " + ex.Message);
            output.Status = CollectStatus.Failed;
        }

        var done = Interlocked.Increment(ref _completed);
        var (level, text) = output.Status switch
        {
            CollectStatus.Ok => (RunEventLevel.Success, $"fertig ({sw.Elapsed.TotalSeconds:0.0} s)"),
            CollectStatus.Partial => (RunEventLevel.Warning, $"fertig mit {output.Warnings.Count} Hinweisen"),
            CollectStatus.Skipped => (RunEventLevel.Warning, "übersprungen: " + string.Join("; ", output.Warnings)),
            CollectStatus.Covered => (RunEventLevel.Info, string.Join("; ", output.Warnings)),
            _ => (RunEventLevel.Error, "fehlgeschlagen: " + string.Join("; ", output.Errors)),
        };
        Report(level, text, target.DisplayName, collector.Name, done, total);
        return output;
    }

    /// <summary>
    /// DOMÄNE\Benutzer oder UPN. Bei lokalen oder unqualifizierten Konten ist auf jedem Zielsystem ein
    /// anderes Konto gemeint; eine Anmeldung an einem System bestätigt dort nichts.
    /// </summary>
    internal static bool IsDomainAccount(CredentialProfile credential)
    {
        // Ein Proxmox-Token „benutzer@realm!name“ oder ein SNMPv3-Benutzer mit @ ist kein Konto, das an einem DC Fehlversuche zählt.
        if (credential.Kind is CredentialKind.ApiToken or CredentialKind.SnmpCommunity or CredentialKind.SnmpV3) return false;
        var user = credential.UserName ?? "";
        if (user.Contains('@', StringComparison.Ordinal)) return true;
        return Prefix(user) is { } prefix && !IsLocalPrefix(prefix);
    }

    /// <summary>
    /// Ob Ablehnungen an mehreren Geräten in Folge das Profil für den Lauf sperren (Schutz vor Kontosperren bei BMCs und
    /// ESXi). Nicht bei API-Tokens (gilt nur im eigenen Proxmox-Cluster) und SNMP: Eine Community oder ein v3-Benutzer
    /// gehört dem Gerät, viele Systeme haben gar kein SNMP (keine Antwort gilt wie eine Ablehnung), und SNMP kennt keine
    /// Kontosperre.
    /// </summary>
    internal static bool CountsRejectionsAcrossDevices(CredentialKind kind) =>
        kind is not (CredentialKind.ApiToken or CredentialKind.SnmpCommunity or CredentialKind.SnmpV3);

    /// <summary>
    /// Ob ein noch nicht bestätigtes Profil nur an einem Gerät zur Zeit versucht wird (Schutz vor Kontosperren). Nicht bei
    /// SNMP: keine Kontosperre, und eine Antwort bestätigt bei v2c nichts; nacheinander kostete jedes stumme System im
    /// Bereich zwei Zeitlimits, bevor das nächste drankommt.
    /// </summary>
    internal static bool TriedOneAtATime(CredentialKind kind) =>
        kind is not (CredentialKind.SnmpCommunity or CredentialKind.SnmpV3);

    /// <summary>„.\Name“ oder „localhost\Name“: ausdrücklich ein lokales Windows-Konto, gehört nicht an ein BMC.</summary>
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
        var note = $"Profil '{credential.Name}' übersprungen: {credential.DisabledReason}";
        if (!carried.Contains(note)) carried.Add(note);
        return true;
    }

    /// <summary>
    /// Holt die Profilsperre, solange das Profil unbestätigt ist. Während des Wartens wird der
    /// Parallel-Platz freigegeben, damit Aufträge mit anderen Profilen nicht ausgehungert werden.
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
                // Platz zurückholen (auch bei Abbruch, damit das Release im Aufrufer stimmt).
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
