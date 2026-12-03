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
    /// <summary>Steht in run.json; das Kundenprofil findet den Lauf daran auch nach einem Umzug wieder.</summary>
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
                // Nur mit ausdrücklich gewähltem Mitschnitt; die Transport-Schicht prüft das selbst.
                AllowSnmpVendorWalk = project.SnmpCapture == SnmpCaptureMode.VendorTree,
                // Je Kunde neben den Laufordnern: Ein späterer Lauf erkennt einen geänderten Schlüssel. Nicht je Ausgabeordner,
                // sonst träfen gleiche private Adressen verschiedener Kunden aufeinander.
                SshHostKeys = new SshHostKeyStore(SshHostKeyStore.PathIn(RunStore.CustomerDirectory(project.OutputDirectory, project.Customer))),
                TlsCertificates = new TlsCertificateStore(TlsCertificateStore.PathIn(RunStore.CustomerDirectory(project.OutputDirectory, project.Customer))),
            };
            Store.WriteJson("project.json", project);
            Store.WriteJson("run.json", new RunInfo(project.Customer, Started, RunId));
        }
        catch
        {
            // Sonst bliebe run.log offen und der Ordner gesperrt.
            _auditFile?.Dispose();
            Store.Dispose();
            throw;
        }
    }

    /// <param name="found">Jedes gefundene System sofort (Liste im Assistenten wächst während der Suche).</param>
    public async Task<IReadOnlyList<Target>> DiscoverAsync(DiscoveryOptions? options, CancellationToken ct, IProgress<Target>? found = null)
    {
        var service = new DiscoveryService(Transport, new LoggingProgress(_progress, Store));
        var ranges = Project.Ranges.Select(IpRange.Parse).ToArray();
        // Eine frühere, vollständige Suche in diesem Laufordner gilt nicht mehr, sobald neu gesucht wird.
        File.Delete(Path.Combine(Store.Directory, SearchRecord.FileName));
        var targets = await service.DiscoverAsync(ranges, options ?? new DiscoveryOptions(), ct, found).ConfigureAwait(false);
        Store.WriteJson("targets.json", targets);
        // Nur eine zu Ende gelaufene Suche: Danach ist „nicht gefunden“ eine Aussage (für den Laufvergleich).
        if (!ct.IsCancellationRequested)
            Store.WriteJson(SearchRecord.FileName, new SearchRecord([.. Project.Ranges], [.. Project.Exclusions], DateTimeOffset.Now));
        return targets;
    }

    /// <param name="deselected">Im Assistenten abgewählte Adressen: Die Liste der Netzwerkgeräte fügt sie nicht wieder hinzu.</param>
    /// <param name="devices">
    /// Im Assistenten je Gerät gewählte Plattformen (samt Liste unter „Erweitert“); gilt statt der Liste des Projekts und wird in
    /// project.json nachgetragen, damit der Laufordner zeigt, womit gelesen wurde. Null: die Liste des Projekts (Befehlszeile).
    /// Das Projekt selbst bleibt unverändert: Es gehört dem Aufrufer, und der Lauf läuft in einem anderen Thread.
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
        Store.WriteJson("targets.json", targets);
        // Abgewählt heißt gefunden, aber bewusst nicht gelesen: Der Laufvergleich meldet sie als „nicht vergleichbar“, nicht als entfernt.
        if (deselected is { Count: > 0 }) Store.WriteJson(DeselectedTargets.FileName, deselected.ToArray());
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
            // Auch bei Abbruch: Was bis dahin gelesen ist, wird maskiert abgelegt.
            if (capture is not null) WriteCapture(capture);
        }
    }

    private void WriteCapture(SnmpCaptureStore capture)
    {
        try
        {
            var count = capture.WriteAll();
            Report(count > 0 ? RunEventLevel.Success : RunEventLevel.Info, "SNMP-Mitschnitt",
                count > 0 ? $"{count} Geräte maskiert in {SnmpCaptureStore.FolderName}{Path.DirectorySeparatorChar} abgelegt" : "kein SNMP-Gerät gelesen", "snmp");
        }
        catch (Exception ex)
        {
            // Der Mitschnitt ist Beiwerk: Ein Fehler darin darf die Ergebnisse des Laufs nicht verlieren.
            Report(RunEventLevel.Warning, "SNMP-Mitschnitt", $"nicht geschrieben: {ex.Message}", "snmp");
        }
    }

    /// <summary>
    /// Übernimmt die RVTools-Exporte in die Rohdaten (damit „report --run“ sie wieder findet). Neben den Quelldateien
    /// wird nichts geschrieben. Jede Datei wird sofort abgelegt (bei Abbruch bleibt sie erhalten). Gleicher Ablageort
    /// (gleicher Servername): der neueste Export gilt; dieselbe Umgebung unter anderem Namen bereinigt das Dokument.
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
                        Report(RunEventLevel.Warning, o.Target, $"RVTools-Export {name} nicht übernommen: ein neuerer Export desselben vCenters liegt vor");
                        continue;
                    }
                    if (other is not null)
                        Report(RunEventLevel.Warning, o.Target, $"RVTools-Export {name} ersetzt einen älteren Export desselben vCenters");
                    Store.WriteRaw(o);
                    kept[folder] = o;
                    Report(o.Warnings.Count > 0 ? RunEventLevel.Warning : RunEventLevel.Success, o.Target,
                        $"RVTools-Export {name} übernommen ({o.Data["vsphere"]?["vms"]?.AsArray().Count ?? 0} VMs)"
                        + (o.Warnings.Count > 0 ? ": " + string.Join("; ", o.Warnings) : ""));
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // Die Datei ist nicht vertrauenswürdig: Jeder Fehler beim Import ist ein Fehler dieser Datei, nie des Laufs
                // (der Import läuft vor den Live-Abfragen). Im Text nur der Dateiname, nicht der Pfad mit dem Benutzernamen.
                var message = ex.Message.Replace(Path.GetFullPath(file), name, StringComparison.OrdinalIgnoreCase)
                    .Replace(file, name, StringComparison.OrdinalIgnoreCase);
                var error = ex is InvalidDataException or IOException or UnauthorizedAccessException ? message : $"{name}: unerwarteter Fehler ({message})";
                // Gleichnamige Dateien aus verschiedenen Ordnern: eigener Eintrag je Datei.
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
                Report(RunEventLevel.Error, target, "RVTools-Export nicht übernommen: " + error);
                try
                {
                    Store.WriteRaw(failed);
                }
                catch (Exception writeError) when (writeError is IOException or UnauthorizedAccessException)
                {
                    // Ablage nicht beschreibbar: Die Meldung steht im Protokoll; der Lauf geht weiter.
                }
                kept[RunStore.RawFolderName(failed)] = failed;
            }
        }
        return [.. kept.Values];
    }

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
