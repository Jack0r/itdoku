using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Core.Scope;
using ItDoku.Transports;

namespace ItDoku.Collectors.Engine;

/// <summary>
/// Ein Collector liest einen Bereich eines Zielsystems aus (z. B. Windows-Basis, Redfish).
/// Netzwerkzugriffe ausschließlich über ItDoku.Transports (Architekturtest).
/// </summary>
public interface ICollector
{
    /// <summary>Technischer Name, auch Dateiname der Rohdaten, z. B. "windows".</summary>
    string Name { get; }
    string DisplayName { get; }
    CollectorCategory Category { get; }
    /// <summary>Profilarten, mit denen dieser Collector arbeiten kann.</summary>
    IReadOnlySet<CredentialKind> CredentialKinds { get; }
    /// <summary>Entscheidung anhand der Discovery-Merkmale, ohne weitere Verbindung.</summary>
    bool AppliesTo(Target target);
    Task CollectAsync(CollectContext context, CancellationToken ct);
}

/// <summary>Alles, was ein Collector für einen Auftrag braucht, und wohin er schreibt.</summary>
public sealed class CollectContext
{
    private readonly Action<string> _step;

    private readonly Action? _authenticated;

    public CollectContext(Target target, CredentialProfile? credential, TransportSettings transport, CollectorOutput output, Action<string> step,
        CancellationToken cancellation = default, Action? authenticated = null)
    {
        Cancellation = cancellation;
        _authenticated = authenticated;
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
    /// <summary>Abbruch und Zeitlimit des Auftrags.</summary>
    public CancellationToken Cancellation { get; }

    /// <summary>
    /// Vom Collector direkt nach der ersten erfolgreichen Anmeldung aufzurufen: Ab dann darf das
    /// Profil parallel an weiteren Zielen verwendet werden, ohne das Ende dieses Auftrags abzuwarten.
    /// </summary>
    public void MarkAuthenticated() => _authenticated?.Invoke();

    /// <summary>Meldet den aktuellen Schritt an die Oberfläche („Dienste lesen“).</summary>
    public void Step(string message) => _step(message);

    /// <summary>
    /// Führt einen Teilschritt aus; scheitert er, wird das als Warnung vermerkt und der
    /// Collector macht mit dem Rest weiter (ein fehlender Teil soll nicht alles verhindern).
    /// Anmeldefehler, Abbruch sowie Verstöße gegen Nur-Lesen und Zielbereich werden nicht geschluckt:
    /// Sie sollen den Auftrag als fehlgeschlagen bzw. blockiert kennzeichnen, nicht als „mit Hinweisen“.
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

    /// <summary>Fehler, die nie zu einem Hinweis werden dürfen (siehe <see cref="SectionAsync(string, Func{Task})"/>).</summary>
    public static bool IsFatal(Exception ex) =>
        ex is AuthenticationFailedException or OperationCanceledException or ReadOnlyViolationException or ScopeViolationException;

    public Task SectionAsync(string step, Action action) => SectionAsync(step, () =>
    {
        action();
        return Task.CompletedTask;
    });
}
