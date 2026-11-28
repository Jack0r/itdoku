using ItDoku.Collectors.Discovery;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Core.Scope;
using ItDoku.Transports;

namespace ItDoku.Collectors.Engine;

/// <summary>
/// Ein kompletter Lauf für Oberfläche und Kommandozeile: Laufordner anlegen, Audit-Log öffnen,
/// optional Discovery, Aufträge planen, sammeln, Zusammenfassung ablegen.
/// </summary>
public sealed class RunSession : IDisposable
{
    private readonly JsonlAuditSink _auditFile;
    private readonly IProgress<RunEvent> _progress;

    public ProjectDefinition Project { get; }
    public RunStore Store { get; }
    public TransportSettings Transport { get; }
    public DateTimeOffset Started { get; } = DateTimeOffset.Now;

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
            Transport = new TransportSettings(scope, audit) { Timeout = TimeSpan.FromSeconds(project.ConnectionTimeoutSeconds) };
            Store.WriteJson("project.json", project);
            Store.WriteJson("run.json", new RunInfo(project.Customer, Started));
        }
        catch
        {
            // Sonst bliebe run.log offen und der Ordner gesperrt.
            _auditFile?.Dispose();
            Store.Dispose();
            throw;
        }
    }

    public async Task<IReadOnlyList<Target>> DiscoverAsync(DiscoveryOptions? options, CancellationToken ct)
    {
        var service = new DiscoveryService(Transport, new LoggingProgress(_progress, Store));
        var ranges = Project.Ranges.Select(IpRange.Parse).ToArray();
        var targets = await service.DiscoverAsync(ranges, options ?? new DiscoveryOptions(), ct).ConfigureAwait(false);
        Store.WriteJson("targets.json", targets);
        return targets;
    }

    public async Task<IReadOnlyList<CollectorOutput>> CollectAsync(IReadOnlyList<Target> targets, IReadOnlyList<CredentialProfile> profiles, CancellationToken ct)
    {
        Store.WriteJson("targets.json", targets);
        var jobs = CollectorCatalog.Plan(targets, profiles);
        var runner = new CollectionRunner(Transport, Store, _progress, new RunOptions
        {
            Parallelism = Project.Parallelism,
            CollectorTimeout = TimeSpan.FromMinutes(Project.CollectorTimeoutMinutes),
        });
        return await runner.RunAsync(jobs, ct).ConfigureAwait(false);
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
