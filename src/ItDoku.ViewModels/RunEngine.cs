using ItDoku.Collectors.Discovery;
using ItDoku.Collectors.Engine;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Report;
using ItDoku.Transports.Preflight;

namespace ItDoku.ViewModels;

/// <summary>Was der Assistent vom eigentlichen Lauf braucht; in Tests durch eine Attrappe ersetzbar.</summary>
public interface IRunEngine
{
    IReadOnlyList<PreflightResult> Preflight(string outputDirectory);
    IRunHandle Start(ProjectDefinition project, IProgress<RunEvent> progress);
}

/// <summary>Ein gestarteter Lauf (Laufordner ist angelegt).</summary>
public interface IRunHandle : IDisposable
{
    string Directory { get; }
    /// <summary>Kennung und Startzeit aus run.json (für die Laufliste des Kundenprofils).</summary>
    Guid RunId { get; }
    DateTimeOffset Started { get; }
    /// <param name="found">Jedes gefundene System sofort, nicht erst am Ende.</param>
    Task<IReadOnlyList<Target>> DiscoverAsync(CancellationToken ct, IProgress<Target>? found = null);
    /// <param name="deselected">Abgewählte Adressen: Die Liste der Netzwerkgeräte fügt sie nicht wieder hinzu.</param>
    /// <param name="devices">Plattform je Gerät aus dem Assistenten (ersetzt die Liste des Projekts).</param>
    Task<IReadOnlyList<CollectorOutput>> CollectAsync(IReadOnlyList<Target> targets, IReadOnlyList<CredentialProfile> profiles, CancellationToken ct,
        IReadOnlyCollection<string>? deselected = null, IReadOnlyList<NetworkDeviceEntry>? devices = null);
    ReportFiles WriteReport();
}

/// <summary>Bindeglied zu <see cref="RunSession"/>, Vorabprüfung und Dokumenterzeugung.</summary>
public sealed class RunEngine : IRunEngine
{
    public IReadOnlyList<PreflightResult> Preflight(string outputDirectory) => PreflightRunner.Run(outputDirectory);

    public IRunHandle Start(ProjectDefinition project, IProgress<RunEvent> progress) => new Handle(new RunSession(project, progress));

    private sealed class Handle(RunSession session) : IRunHandle
    {
        public string Directory => session.Store.Directory;
        public Guid RunId => session.RunId;
        public DateTimeOffset Started => session.Started;

        public Task<IReadOnlyList<Target>> DiscoverAsync(CancellationToken ct, IProgress<Target>? found = null) =>
            session.DiscoverAsync(new DiscoveryOptions(), ct, found);

        public Task<IReadOnlyList<CollectorOutput>> CollectAsync(IReadOnlyList<Target> targets, IReadOnlyList<CredentialProfile> profiles, CancellationToken ct,
            IReadOnlyCollection<string>? deselected = null, IReadOnlyList<NetworkDeviceEntry>? devices = null) =>
            session.CollectAsync(targets, profiles, ct, deselected, devices);

        public ReportFiles WriteReport() => ReportWriter.WriteWithCustomerRedaction(session.Store.Directory, session.Project.Customer, session.Started);

        public void Dispose() => session.Dispose();
    }
}

/// <summary>Aktionen, die nur die Oberfläche ausführen kann (Explorer, Ordnerauswahl).</summary>
public interface IShell
{
    void Open(string path);
    /// <param name="title">Titel des Dialogs; Standard „Ausgabeordner wählen“.</param>
    string? PickFolder(string initialDirectory, string? title = null);
    /// <summary>Auswahl von RVTools-Exporten (xlsx); leer bei Abbruch.</summary>
    IReadOnlyList<string> PickRvToolsFiles();
    /// <summary>Auswahl eines Logos (PNG oder JPEG); null bei Abbruch.</summary>
    string? PickImageFile();
    /// <summary>Rückfrage mit Ja/Nein; true nur bei „Ja“.</summary>
    bool Confirm(string message);
    /// <summary>Fenster „Firmenvorlage“ modal zeigen; true, wenn gespeichert wurde.</summary>
    bool EditCompanyTemplate(CompanyTemplateViewModel template);
}
