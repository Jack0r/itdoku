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
    /// <summary>Welche Profile hierher dürfen: solche für alles und solche mit genau diesem Zweck (Pflicht, damit neue Collectors das entscheiden).</summary>
    CredentialPurpose Purpose { get; }
    /// <summary>Profilarten, mit denen dieser Collector arbeiten kann.</summary>
    IReadOnlySet<CredentialKind> CredentialKinds { get; }
    /// <summary>Entscheidung anhand der Discovery-Merkmale, ohne weitere Verbindung.</summary>
    bool AppliesTo(Target target);
    /// <summary>Ob ein Profil passender Art hier sinnvoll ist (z. B. am DC keine lokalen Konten).</summary>
    bool Accepts(CredentialProfile profile) => true;
    /// <summary>Wie <see cref="Accepts(CredentialProfile)"/>, für ein bestimmtes Ziel (z. B. Profilart je Firewall-Plattform).</summary>
    bool Accepts(CredentialProfile profile, Target target) => true;
    /// <summary>Reihenfolge der passenden Profile; Standard: wie vom Techniker eingetragen.</summary>
    IEnumerable<CredentialProfile> Order(IEnumerable<CredentialProfile> profiles) => profiles;

    /// <summary>
    /// Nach einer Ablehnung an einem System dort kein weiteres Profil versuchen. Für Dienste, die jeder im Netz vortäuschen
    /// kann (SSH mit Banner): Ein Server, der alles ablehnt, bekäme sonst nacheinander alle Kennwörter.
    /// </summary>
    bool StopAfterRejection => false;
    /// <summary>
    /// Ob die Ablehnungen aller Profile an einem Ziel nur heißen, dass der Dienst dort fehlt (SNMP: mit keinem Profil eine
    /// Antwort). Dann gilt der Auftrag als übersprungen, nicht als fehlgeschlagen.
    /// </summary>
    bool IsAbsent(IReadOnlyList<string> rejections) => false;
    /// <summary>Name eines Collectors, dessen Aufträge alle fertig sein müssen, bevor dieser sich anmeldet (z. B. ESXi nach vCenter).</summary>
    string? RunsAfter => null;
    /// <summary>Vor jeder Anmeldung: Grund, dieses Ziel auszulassen (z. B. schon über ein vCenter gelesen); null heißt abfragen.</summary>
    string? SkipReason(Target target, RunShared shared) => null;
    Task CollectAsync(CollectContext context, CancellationToken ct);
}

/// <summary>Alles, was ein Collector für einen Auftrag braucht, und wohin er schreibt.</summary>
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
    /// <summary>Schwellen des Projekts für USV-Hinweise; werden in die Rohdaten übernommen, damit das Dokument sie nennt.</summary>
    public UpsThresholds Ups { get; init; } = new();
    /// <summary>Einstellungen der Netzwerkkarte; der SNMP-Collector übernimmt sie in die Rohdaten.</summary>
    public NetworkMapSettings Map { get; init; } = new();
    /// <summary>SNMP-Mitschnitt des Laufs; null, wenn keiner gewählt ist.</summary>
    public Snmp.SnmpCaptureStore? SnmpCapture { get; init; }
    /// <summary>Linux: sudo -n für die Lesebefehle des Skripts, je Lauf gewählt.</summary>
    public bool LinuxSudo { get; init; }
    private readonly RunShared _shared;
    private readonly SharedWait? _sharedWait;
    private readonly List<string> _claims = [];

    /// <summary>
    /// Liest etwas, das im ganzen Lauf nur einmal gebraucht wird (siehe <see cref="RunShared.OnceAsync"/>).
    /// Beim Warten auf einen anderen Auftrag ruht das eigene Zeitlimit, und der Parallel-Platz ist frei.
    /// </summary>
    /// <returns><c>true</c>, wenn dieser Auftrag gelesen hat.</returns>
    public Task<bool> OnceAsync(string key, Func<Task<bool>> action) =>
        _shared.OnceAsync(key, async () =>
        {
            var done = await action().ConfigureAwait(false);
            if (done)
                lock (_claims) _claims.Add(key);
            return done;
        }, Cancellation, _sharedWait);

    /// <summary>Hinterlegt einen Wert für spätere Aufträge (siehe <see cref="RunShared.Publish"/>).</summary>
    public void Publish(string key, string value, bool replace = false) => _shared.Publish(key, value, Target.DisplayName, replace);

    /// <summary>Hinterlegte Werte mit dem Auftrag, der sie hinterlegt hat (siehe <see cref="RunShared.Published"/>).</summary>
    public IReadOnlyDictionary<string, string> Published(string key) => _shared.Published(key);

    /// <summary>Vom Runner, bevor er die Daten dieses Versuchs verwirft: Das Gelesene muss ein anderer erneut lesen.</summary>
    public void ReleaseShared()
    {
        lock (_claims)
        {
            foreach (var key in _claims) _shared.Release(key);
            _claims.Clear();
        }
    }

    /// <summary>Abbruch und Zeitlimit des Auftrags.</summary>
    public CancellationToken Cancellation { get; }

    /// <summary>
    /// Vom Collector direkt nach der ersten erfolgreichen Anmeldung aufzurufen: Ab dann darf das
    /// Profil parallel an weiteren Zielen verwendet werden, ohne das Ende dieses Auftrags abzuwarten.
    /// </summary>
    public void MarkAuthenticated() => _authenticated?.Invoke();

    /// <summary>
    /// Die Anmeldung wurde angenommen, aber über einen nicht bestätigten Kanal (z. B. selbstsigniertes Zertifikat, beim ersten Kontakt ungeprüft): Das Profil
    /// gilt nicht als bestätigt, die nächste Anmeldung mit ihm darf aber schon beginnen (weiter eine nach der anderen).
    /// </summary>
    public void MarkLoginAccepted() => _loginAccepted?.Invoke();

    private readonly Func<bool>? _credentialVerified;

    /// <summary>
    /// Das Profil hat sich in diesem Lauf schon irgendwo angemeldet: Sein Kennwort ist richtig. Eine Ablehnung
    /// heißt dann „keine Rechte hier“ und darf das Profil nicht für den ganzen Lauf sperren.
    /// </summary>
    public bool CredentialVerified => _credentialVerified?.Invoke() ?? false;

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
    public static bool IsFatal(Exception ex)
    {
        // Auch eingepackt: HttpClient meldet einen Zielbereich-Verstoß aus dem Verbindungsaufbau als HttpRequestException.
        for (var e = ex; e is not null; e = e.InnerException)
            // Ein geändertes TLS-Zertifikat betrifft das ganze Ziel, nicht einen Abschnitt: kein „Teilergebnis“ mit Lücken.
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
