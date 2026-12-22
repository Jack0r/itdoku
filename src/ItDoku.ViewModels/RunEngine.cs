using ItDoku.Collectors.Discovery;
using ItDoku.Collectors.Engine;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Report;
using ItDoku.Transports.Preflight;

namespace ItDoku.ViewModels;

/// <summary>What the wizard needs from the actual run; replaceable by a fake in tests.</summary>
public interface IRunEngine
{
    IReadOnlyList<PreflightResult> Preflight(string outputDirectory);
    IRunHandle Start(ProjectDefinition project, IProgress<RunEvent> progress);
}

/// <summary>A started run (run folder is created).</summary>
public interface IRunHandle : IDisposable
{
    string Directory { get; }
    /// <summary>ID and start time from run.json (for the run list of the customer profile).</summary>
    Guid RunId { get; }
    DateTimeOffset Started { get; }
    /// <param name="found">Every found system immediately, not only at the end.</param>
    Task<IReadOnlyList<Target>> DiscoverAsync(CancellationToken ct, IProgress<Target>? found = null);
    /// <param name="deselected">Deselected addresses: the list of network devices does not add them again.</param>
    /// <param name="devices">Platform per device from the wizard (replaces the project's list).</param>
    Task<IReadOnlyList<CollectorOutput>> CollectAsync(IReadOnlyList<Target> targets, IReadOnlyList<CredentialProfile> profiles, CancellationToken ct,
        IReadOnlyCollection<string>? deselected = null, IReadOnlyList<NetworkDeviceEntry>? devices = null);
    ReportFiles WriteReport();
}

/// <summary>Link to <see cref="RunSession"/>, preflight check and document generation.</summary>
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

/// <summary>Actions only the UI can perform (Explorer, folder selection).</summary>
public interface IShell
{
    void Open(string path);
    /// <param name="title">Title of the dialog; default "Select output folder".</param>
    string? PickFolder(string initialDirectory, string? title = null);
    /// <summary>Selection of RVTools exports (xlsx); empty on cancel.</summary>
    IReadOnlyList<string> PickRvToolsFiles();
    /// <summary>Selection of a logo (PNG or JPEG); null on cancel.</summary>
    string? PickImageFile();
    /// <summary>Confirmation with yes/no; true only for "Yes".</summary>
    bool Confirm(string message);
    /// <summary>Show the "Company template" window modally; true if saved.</summary>
    bool EditCompanyTemplate(CompanyTemplateViewModel template);
}
