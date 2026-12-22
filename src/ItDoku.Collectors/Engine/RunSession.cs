using System.Net;
using ItDoku.Collectors.Discovery;
using ItDoku.Collectors.Snmp;
using ItDoku.Collectors.Vsphere;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Core.Scope;
using ItDoku.Transports;
using ItDoku.Transports.Http;
using ItDoku.Transports.Ssh;

namespace ItDoku.Collectors.Engine;

/// <summary>
/// A complete run for UI and command line: create the run folder, open the audit log, optional discovery, plan jobs, collect,
/// store the summary.
/// </summary>
public sealed class RunSession : IDisposable
{
    private readonly JsonlAuditSink _auditFile;
    private readonly IProgress<RunEvent> _progress;
    /// <summary>Customer DNS servers that may be asked (in the target range); the run reports the others at the start.</summary>
    private readonly IReadOnlyList<IPAddress> _dnsServers = [];
    private readonly IReadOnlyList<string> _dnsProblems = [];
    /// <summary>Result of the last discovery: deselected devices thus keep name and kind for the document. Only read and
    /// copied (the targets also belong to the wizard); settable only for tests.</summary>
    internal IReadOnlyList<Target> Discovered { get; set; } = [];

    public ProjectDefinition Project { get; }
    public RunStore Store { get; }
    public TransportSettings Transport { get; }
    public DateTimeOffset Started { get; } = DateTimeOffset.Now;
    /// <summary>Stored in run.json; the customer profile uses it to find the run again even after a move.</summary>
    public Guid RunId { get; } = Guid.NewGuid();

    public RunSession(ProjectDefinition project, IProgress<RunEvent> progress, IAuditSink? extraAudit = null)
    {
        Project = project;
        _progress = progress;
        var scope = ScopePolicy.Parse(project.Ranges, project.Exclusions, project.AllowPublicRanges);
        Store = RunStore.Create(project.OutputDirectory, project.Customer, Started);
        try
        {
            _auditFile = new JsonlAuditSink(Store.AuditPath);
            IAuditSink audit = extraAudit is null ? _auditFile : new CompositeAuditSink(_auditFile, extraAudit);
            Transport = new TransportSettings(scope, audit)
            {
                Timeout = TimeSpan.FromSeconds(project.ConnectionTimeoutSeconds),
                // Only with an explicitly chosen capture; the transport layer checks this itself.
                AllowSnmpVendorWalk = project.SnmpCapture == SnmpCaptureMode.VendorTree,
                // Per customer next to the run folders: a later run recognizes a changed key. Not per output folder,
                // otherwise identical private addresses of different customers would collide.
                SshHostKeys = new SshHostKeyStore(SshHostKeyStore.PathIn(RunStore.CustomerDirectory(project.OutputDirectory, project.Customer))),
                TlsCertificates = new TlsCertificateStore(TlsCertificateStore.PathIn(RunStore.CustomerDirectory(project.OutputDirectory, project.Customer))),
            };
            (_dnsServers, _dnsProblems) = DnsNames.Usable(scope, project.DnsServers);
            Store.WriteJson("project.json", project);
            Store.WriteJson("run.json", new RunInfo(project.Customer, Started, RunId, Texts.Current));
        }
        catch
        {
            // Otherwise run.log would stay open and the folder locked.
            _auditFile?.Dispose();
            Store.Dispose();
            throw;
        }
    }

    /// <param name="found">Each found system immediately (the list in the wizard grows during discovery).</param>
    public async Task<IReadOnlyList<Target>> DiscoverAsync(DiscoveryOptions? options, CancellationToken ct, IProgress<Target>? found = null)
    {
        ReportDnsProblems();
        var service = new DiscoveryService(Transport, new LoggingProgress(_progress, Store));
        var ranges = Project.Ranges.Select(IpRange.Parse).ToArray();
        options ??= new DiscoveryOptions();
        if (options.DnsServers.Count == 0 && _dnsServers.Count > 0) options = options.WithDnsServers(_dnsServers);
        // An earlier, complete discovery in this run folder no longer applies as soon as discovery runs again.
        File.Delete(Path.Combine(Store.Directory, SearchRecord.FileName));
        var targets = await service.DiscoverAsync(ranges, options, ct, found).ConfigureAwait(false);
        Discovered = targets;
        Store.WriteJson("targets.json", targets);
        // Only a discovery that ran to the end: afterwards "not found" is a statement (for the run comparison).
        if (!ct.IsCancellationRequested)
            Store.WriteJson(SearchRecord.FileName, new SearchRecord([.. Project.Ranges], [.. Project.Exclusions], DateTimeOffset.Now));
        return targets;
    }

    /// <param name="deselected">Addresses deselected in the wizard: the list of network devices does not add them again.</param>
    /// <param name="devices">
    /// Platforms chosen per device in the wizard (including the list under "Advanced"); applies instead of the project's list
    /// and is added to project.json so that the run folder shows what was used for reading. Null: the project's list (command
    /// line).
    /// The project itself stays unchanged: it belongs to the caller, and the run runs on another thread.
    /// </param>
    public async Task<IReadOnlyList<CollectorOutput>> CollectAsync(IReadOnlyList<Target> targets, IReadOnlyList<CredentialProfile> profiles, CancellationToken ct,
        IReadOnlyCollection<string>? deselected = null, IReadOnlyList<NetworkDeviceEntry>? devices = null)
    {
        IReadOnlyList<NetworkDeviceEntry> entries = Project.NetworkDevices;
        if (devices is not null)
        {
            entries = [.. devices];
            Store.WriteJson("project.json", Project.WithNetworkDevices(entries));
        }
        targets = DeviceList.Apply(targets, entries, deselected);
        targets = await ResolveNamesAsync(targets, ct).ConfigureAwait(false);
        // One list for targets.json and deselected.json: trimmed, without duplicates (otherwise two devices in the run
        // comparison).
        var skipped = (deselected ?? []).Select(a => a.Trim()).Where(a => a.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        // Deselected ones are in targets.json with Excluded (for the list "Found but not queried"), appended only after
        // name resolution: no request goes out for them, not even a DNS query. The queries are planned only with targets.
        Store.WriteJson("targets.json", targets.Concat(ExcludedTargets(targets, skipped)).ToList());
        // Deselected means found but deliberately not read: the run comparison reports them as "not comparable", not as
        // removed.
        if (skipped.Count > 0) Store.WriteJson(DeselectedTargets.FileName, skipped.ToArray());
        var imported = ImportRvTools(ct);
        var jobs = CollectorCatalog.Plan(targets, profiles);
        if (jobs.Count == 0 && imported.Count > 0) return imported;
        var capture = Project.SnmpCapture == SnmpCaptureMode.Off
            ? null
            : new SnmpCaptureStore(Project.SnmpCapture, Path.Combine(Store.Directory, SnmpCaptureStore.FolderName), profiles, Project.Customer);
        var runner = new CollectionRunner(Transport, Store, _progress, new RunOptions
        {
            Parallelism = Project.Parallelism,
            CollectorTimeout = TimeSpan.FromMinutes(Project.CollectorTimeoutMinutes),
            Ups = Project.Ups,
            Map = Project.Map,
            SnmpCapture = capture,
            LinuxSudo = Project.LinuxSudo,
        });
        try
        {
            return [.. imported, .. await runner.RunAsync(jobs, ct).ConfigureAwait(false)];
        }
        finally
        {
            // Also on cancel: what has been read by then is stored masked.
            if (capture is not null) WriteCapture(capture);
        }
    }

    private void WriteCapture(SnmpCaptureStore capture)
    {
        try
        {
            var count = capture.WriteAll();
            Report(count > 0 ? RunEventLevel.Success : RunEventLevel.Info, Tr("SNMP capture"),
                count > 0 ? Tr($"{count} devices stored masked in {SnmpCaptureStore.FolderName}{Path.DirectorySeparatorChar}") : Tr("no SNMP device read"), "snmp");
        }
        catch (Exception ex)
        {
            // The capture is an extra: an error in it must not lose the results of the run.
            Report(RunEventLevel.Warning, Tr("SNMP capture"), Tr($"not written: {ex.Message}"), "snmp");
        }
    }

    /// <summary>
    /// Takes the RVTools exports into the raw data (so that "report --run" finds them again). Nothing is written next to the
    /// source files. Each file is stored immediately (it is kept on cancel). Same storage location (same server name): the
    /// newest export applies; the same environment under another name is cleaned up by the document.
    /// </summary>
    private List<CollectorOutput> ImportRvTools(CancellationToken ct)
    {
        var kept = new Dictionary<string, CollectorOutput>(StringComparer.OrdinalIgnoreCase);
        foreach (var file in Project.RvToolsFiles)
        {
            ct.ThrowIfCancellationRequested();
            var name = Path.GetFileName(file);
            try
            {
                foreach (var o in RvToolsImport.Read(file, ct))
                {
                    var folder = RunStore.RawFolderName(o);
                    if (kept.TryGetValue(folder, out var other) && other.Status != CollectStatus.Failed && other.CollectedAt >= o.CollectedAt)
                    {
                        Report(RunEventLevel.Warning, o.Target, Tr($"RVTools export {name} not imported: a newer export of the same "
                                                                   + $"vCenter exists"));
                        continue;
                    }
                    if (other is not null)
                        Report(RunEventLevel.Warning, o.Target, Tr($"RVTools export {name} replaces an older export of the same "
                                                                   + $"vCenter"));
                    Store.WriteRaw(o);
                    kept[folder] = o;
                    Report(o.Warnings.Count > 0 ? RunEventLevel.Warning : RunEventLevel.Success, o.Target,
                        Tr($"RVTools export {name} imported ({o.Data["vsphere"]?["vms"]?.AsArray().Count ?? 0} VMs){(o.Warnings.Count > 0 ? ": " + string.Join("; ", o.Warnings) : "")}"));
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // The file is not trustworthy: every error during import is an error of this file, never of the run
                // (the import runs before the live queries). Only the file name in the text, not the path with the user name.
                var message = ex.Message.Replace(Path.GetFullPath(file), name, StringComparison.OrdinalIgnoreCase)
                    .Replace(file, name, StringComparison.OrdinalIgnoreCase);
                var error = ex is InvalidDataException or IOException or UnauthorizedAccessException ? message : Tr($"{name}: unexpected error ({message})");
                // Files of the same name from different folders: a separate entry per file.
                var target = name;
                for (var i = 2; kept.ContainsKey(RunStore.SafeName(target)); i++) target = $"{name} ({i})";
                var failed = new CollectorOutput
                {
                    Collector = RvToolsImport.CollectorName,
                    Target = target,
                    Category = CollectorCategory.Virtualization,
                    Status = CollectStatus.Failed,
                    Errors = { error },
                };
                Report(RunEventLevel.Error, target, Tr($"RVTools export not imported: {error}"));
                try
                {
                    Store.WriteRaw(failed);
                }
                catch (Exception writeError) when (writeError is IOException or UnauthorizedAccessException)
                {
                    // Storage not writable: the message is in the log; the run continues.
                }
                kept[RunStore.RawFolderName(failed)] = failed;
            }
        }
        return [.. kept.Values];
    }

    /// <summary>
    /// Deselected addresses as targets with <see cref="Target.Excluded"/>. From discovery only what the list and recognition
    /// need (name, kind, NetBIOS name, MAC): deselected ones mostly are not part of the assignment, so ports, certificates and
    /// web page titles do not stay in the run folder. Without discovery in this session (manually added) only the address. What
    /// is queried anyway does not appear twice.
    /// </summary>
    internal IEnumerable<Target> ExcludedTargets(IReadOnlyList<Target> queried, IReadOnlyList<string> skipped)
    {
        foreach (var address in skipped)
        {
            if (queried.Any(t => DeviceList.SameAddress(t.Address, address))) continue;
            var target = new Target { Address = address, Excluded = true };
            if (Discovered.FirstOrDefault(t => DeviceList.SameAddress(t.Address, address)) is { } found)
            {
                target.HostName = found.HostName;
                target.Kind = found.Kind;
                foreach (var key in (string[])[TargetFacts.NetBiosName, TargetFacts.Mac])
                    if (found.Fingerprint(key) is { } value) target.Fingerprints[key] = value;
            }
            yield return target;
        }
    }

    private bool _dnsProblemsReported;

    /// <summary>
    /// Once per run: given DNS servers that are not asked (no IP, outside the range). Wizard and command line already reject
    /// such input (RunPlanning.Validate); this guards other callers.
    /// </summary>
    private void ReportDnsProblems()
    {
        if (_dnsProblemsReported) return;
        _dnsProblemsReported = true;
        foreach (var p in _dnsProblems) Report(RunEventLevel.Warning, "DNS", p, "dns");
    }

    /// <summary>
    /// DNS names for targets without discovery (manual, from the customer profile, network device list), for display only:
    /// whoever enters an IP keeps connecting via it. Only targets in range (a query tells the DNS server the address). Writes
    /// into copies: the passed targets belong to the caller (wizard), and the run runs on another thread.
    /// </summary>
    private async Task<IReadOnlyList<Target>> ResolveNamesAsync(IReadOnlyList<Target> targets, CancellationToken ct)
    {
        ReportDnsProblems();
        var names = new DnsNames(Transport, _dnsServers, DnsNames.QueryTimeout);
        var open = targets.Select((t, i) => (Target: t, Index: i))
            .Where(x => !x.Target.Excluded && !x.Target.Fingerprints.ContainsKey(TargetFacts.DnsCheck)
                        && IPAddress.TryParse(x.Target.Address, out var ip) && Transport.Scope.Check(ip).Allowed)
            .ToList();
        if (!names.Active || open.Count == 0) return targets;
        Report(RunEventLevel.Info, "DNS", Tr($"Determining DNS names for {open.Count} {(open.Count == 1 ? "System" : Tr("Systems"))} …"), "dns");
        var results = new DnsNames.Result?[open.Count];
        await Parallel.ForEachAsync(Enumerable.Range(0, open.Count), new ParallelOptions { MaxDegreeOfParallelism = DnsParallelism, CancellationToken = ct },
            async (k, token) => results[k] = await names.LookupAsync(IPAddress.Parse(open[k].Target.Address), token, connect: false).ConfigureAwait(false)).ConfigureAwait(false);
        var list = targets.ToList();
        for (var k = 0; k < open.Count; k++)
        {
            if (results[k] is not { } r) continue;
            var copy = DeviceList.Copy(open[k].Target);
            DnsNames.Apply(copy, r);
            list[open[k].Index] = copy;
        }
        return list;
    }

    /// <summary>Simultaneous name queries: enough for a few hundred systems in seconds without flooding the DNS
    /// server.</summary>
    private const int DnsParallelism = 8;

    private void Report(RunEventLevel level, string target, string message, string collector = RvToolsImport.CollectorName)
    {
        var e = new RunEvent(DateTimeOffset.Now, level, message, target, collector);
        Store.Log(e);
        _progress.Report(e);
    }

    public void Dispose()
    {
        _auditFile.Dispose();
        Store.Dispose();
    }

    private sealed class LoggingProgress(IProgress<RunEvent> inner, RunStore store) : IProgress<RunEvent>
    {
        public void Report(RunEvent value)
        {
            store.Log(value);
            inner.Report(value);
        }
    }
}
