using System.Text.RegularExpressions;
using ItDoku.Core;
using Microsoft.Management.Infrastructure;
using Microsoft.Management.Infrastructure.Options;

namespace ItDoku.Transports.Windows;

public enum CimProtocol { WsMan, Dcom }

/// <summary>
/// Lesender CIM-Zugriff, wie ihn die Collectors sehen. Einzige echte Umsetzung ist <see cref="SafeCim"/>
/// (Read-only-, Klassen- und Methodenprüfung, Audit); die Schnittstelle gibt es, damit die Auswertung
/// mit aufgezeichneten Beispieldaten getestet werden kann.
/// </summary>
public interface ICimReader
{
    string Computer { get; }
    IReadOnlyList<IReadOnlyDictionary<string, object?>> Query(string cimNamespace, string wql);
    IReadOnlyDictionary<string, object?> InvokeReadMethod(string cimNamespace, string className, string methodName, IReadOnlyDictionary<string, object> parameters);
}

/// <summary>
/// CIM/WMI nur lesend: WQL-SELECT-Abfragen und eine feste Liste lesender Methoden
/// (StdRegProv-Leseaufrufe, weil installierte Software in der Registry steht).
/// Win32_Product ist gesperrt: Die Abfrage löst auf dem Ziel eine MSI-Konsistenzprüfung
/// mit möglicher Reparatur aus, also eine Änderung.
/// </summary>
public sealed partial class SafeCim : ICimReader, IDisposable
{
    private static readonly HashSet<string> AllowedMethods = new(StringComparer.OrdinalIgnoreCase)
    {
        "StdRegProv.EnumKey",
        "StdRegProv.EnumValues",
        "StdRegProv.GetStringValue",
        "StdRegProv.GetExpandedStringValue",
        "StdRegProv.GetMultiStringValue",
        "StdRegProv.GetDWORDValue",
        "StdRegProv.GetQWORDValue",
        "StdRegProv.GetBinaryValue",
        // Bewusst nicht: CheckAccess (öffnet Schlüssel mit angefragten, auch schreibenden Rechten; wird nicht gebraucht).
    };

    private readonly CimSession _session;
    private readonly TransportSettings _ctx;
    // Abbruch und Zeitlimit des Auftrags gelten für alle Abfragen dieser Verbindung.
    private readonly CancellationToken _ct;
    private readonly CredentialProfile? _credential;
    public string Computer { get; }

    private SafeCim(CimSession session, TransportSettings ctx, string computer, CredentialProfile? credential, CancellationToken ct)
    {
        _credential = credential;
        _session = session;
        _ctx = ctx;
        Computer = computer;
        _ct = ct;
    }

    /// <summary>
    /// Verbindet sich mit einem Windows-System. "localhost" fragt den eigenen Rechner ohne Netzwerk ab.
    /// Hinweis: WinRM/DCOM verbinden über den Windows-Netzwerkstapel per Name (Kerberos braucht ihn).
    /// Geprüft wird die aufgelöste Adresse direkt davor; eine DNS-Änderung genau dazwischen ist ein
    /// bekanntes Restrisiko (siehe Datenblatt).
    /// </summary>
    public static async Task<SafeCim> ConnectAsync(TransportSettings ctx, string computer, CimProtocol protocol, CredentialProfile? credential, CancellationToken ct)
    {
        AuthErrors.EnsureUsable(credential);
        var isLocal = ScopedResolver.IsLocalName(computer);
        if (!isLocal)
            await ScopedResolver.EnsureAllAddressesAllowedAsync(computer, ctx.Scope, ct).ConfigureAwait(false);

        using var options = CreateOptions(protocol, ctx.Timeout);
        if (credential is { Kind: CredentialKind.UserPassword, Secret: not null })
        {
            var (domain, user) = SplitUser(credential.UserName ?? "");
            options.AddDestinationCredentials(new CimCredential(PasswordAuthenticationMechanism.Default, domain, user, credential.Secret));
        }

        var session = await Task.Run(() => CimSession.Create(isLocal ? null : computer, options), ct).ConfigureAwait(false);
        try
        {
            // Erste echte Anfrage prüft Erreichbarkeit und Anmeldung. TestConnection() ohne Parameter
            // liefert nur false und wirft nicht; ohne Ausnahme würde ein falsches Kennwort nicht erkannt.
            await Task.Run(() =>
            {
                if (!session.TestConnection(out var instance, out var error))
                    throw (Exception?)error ?? new IOException($"{computer}: keine CIM-Verbindung");
                instance?.Dispose();
            }, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (AuthErrors.IsAuthFailure(ex))
        {
            session.Dispose();
            ctx.Audit.Record(computer, $"CIM/{protocol}", "Verbindung", "Anmeldung abgelehnt");
            throw AuthErrors.Fail(credential, computer, $"CIM/{protocol}", ex);
        }
        catch
        {
            session.Dispose();
            throw;
        }
        ctx.Audit.Record(computer, $"CIM/{protocol}", "Verbindung", "ok");
        return new SafeCim(session, ctx, computer, credential, ct);
    }

    public IReadOnlyList<IReadOnlyDictionary<string, object?>> Query(string cimNamespace, string wql)
    {
        try
        {
            ValidateQuery(wql);
        }
        catch (ReadOnlyViolationException ex)
        {
            _ctx.Audit.Record(Computer, "CIM", $"{cimNamespace}: {wql}", "blockiert", ex.Message);
            throw;
        }
        _ct.ThrowIfCancellationRequested();
        using var options = new CimOperationOptions { Timeout = _ctx.Timeout, CancellationToken = _ct };
        try
        {
            var result = _session.QueryInstances(cimNamespace, "WQL", wql, options)
                .Select(CimConvert.ToDictionary)
                .ToArray();
            _ctx.Audit.Record(Computer, "CIM", $"{cimNamespace}: {wql}", $"{result.Length} Objekte");
            return result;
        }
        catch (Exception ex)
        {
            _ctx.Audit.Record(Computer, "CIM", $"{cimNamespace}: {wql}", "Fehler", ex.GetType().Name);
            ThrowIfLogonFailure(ex);
            throw;
        }
    }

    /// <summary>
    /// Ein echter Anmeldefehler mitten im Lesen (z. B. Kennwort während des Laufs geändert) darf nicht als
    /// Hinweis untergehen, sonst folgt je Abfrage ein weiterer Fehlversuch. Reines „Zugriff verweigert“
    /// (z. B. ein geschützter Namespace) bleibt ein Hinweis des Abschnitts.
    /// </summary>
    private void ThrowIfLogonFailure(Exception ex)
    {
        if (ex is not AuthenticationFailedException && AuthErrors.IsAuthFailure(ex) && !AuthErrors.IsAccessDeniedOnly(ex))
            throw AuthErrors.Fail(_credential, Computer, "CIM", ex);
    }

    /// <summary>Ruft eine der freigegebenen, lesenden Methoden auf (z. B. StdRegProv.GetStringValue).</summary>
    public IReadOnlyDictionary<string, object?> InvokeReadMethod(string cimNamespace, string className, string methodName, IReadOnlyDictionary<string, object> parameters)
    {
        // Im Audit steht, was gelesen wurde (Schlüssel und Wertname), nie der Wert selbst.
        var key = $"{className}.{methodName}";
        var what = $"Methode {key}";
        try
        {
            // WMI behandelt Parameternamen ohne Rücksicht auf Groß-/Kleinschreibung: Prüfung und Aufruf
            // arbeiten deshalb auf derselben, so normalisierten Kopie ("SSUBKEYNAME" darf nicht vorbeigehen).
            parameters = NormalizeParameters(parameters);
            if (parameters.TryGetValue("sSubKeyName", out var sub))
                what += $" {sub}" + (parameters.TryGetValue("sValueName", out var val) ? $" [{val}]" : "");
            ValidateMethod(className, methodName, parameters);
        }
        catch (ReadOnlyViolationException ex)
        {
            _ctx.Audit.Record(Computer, "CIM", what, "blockiert", ex.Message);
            throw;
        }
        _ct.ThrowIfCancellationRequested();
        using var args = new CimMethodParametersCollection();
        foreach (var (name, value) in parameters)
            args.Add(CimMethodParameter.Create(name, value, CimFlags.In));
        using var options = new CimOperationOptions { Timeout = _ctx.Timeout, CancellationToken = _ct };
        CimMethodResult invoked;
        try
        {
            invoked = _session.InvokeMethod(cimNamespace, className, methodName, args, options);
        }
        catch (Exception ex)
        {
            _ctx.Audit.Record(Computer, "CIM", what, "Fehler", ex.GetType().Name);
            ThrowIfLogonFailure(ex);
            throw;
        }
        using var result = invoked;
        var dict = result.OutParameters.ToDictionary(p => p.Name, p => CimConvert.ToValue(p.Value), StringComparer.OrdinalIgnoreCase);
        dict["ReturnValue"] = CimConvert.ToValue(result.ReturnValue?.Value);
        _ctx.Audit.Record(Computer, "CIM", what, "ok");
        return dict;
    }

    private const uint Hklm = 0x80000002;

    /// <summary>
    /// Registry-Stellen, an denen Geheimnisse liegen. Die Collectors brauchen sie nie; die Sperre hier
    /// verhindert, dass ein künftiger Lesepfad sie versehentlich in Rohdaten bringt.
    /// Gesperrte Schlüssel (ganze Namen, mit allen Unterschlüsseln): LSA-Geheimnisse, Kontodatenbank und
    /// SNMP-Community-Namen (ValidCommunities; bei TrapConfiguration sind die Unterschlüssel selbst die
    /// Communities), auch über ControlSet001 usw. und per Gruppenrichtlinie verteilt.
    /// </summary>
    [GeneratedRegex(@"^(SECURITY|SAM|SYSTEM\\(CurrentControlSet|ControlSet\d+)\\Services\\SNMP\\Parameters\\(ValidCommunities|TrapConfiguration)|SOFTWARE\\Policies\\SNMP\\Parameters\\(ValidCommunities|TrapConfiguration))(\\|$)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SecretKey();

    /// <summary>
    /// Gesperrte Wertnamen, egal unter welchem Schlüssel: Winlogon-Autologon, ODBC-Kennwörter (PWD/Password),
    /// VNC-Kennwörter (nur verschleiert gespeichert), TeamViewer-Kennwörter und -Schlüssel.
    /// Kein Doku-Inhalt liest solche Werte; die Sperre schützt vor künftigen Lesepfaden.
    /// </summary>
    [GeneratedRegex(@"^(DefaultPassword|AltDefaultPassword|PWD|Password|PasswordViewOnly|ControlPassword|SecurityPasswordExported|\w*PasswordAES|\w*KeyAES)$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SecretValue();

    [GeneratedRegex(@"\\{2,}", RegexOptions.CultureInvariant)]
    private static partial Regex RepeatedBackslash();

    private static readonly HashSet<string> RegistryParameters = new(StringComparer.OrdinalIgnoreCase) { "hDefKey", "sSubKeyName", "sValueName" };

    /// <summary>Kopie mit Parameternamen ohne Unterscheidung der Schreibweise; doppelte Namen (z. B. "a" und "A") sind gesperrt.</summary>
    internal static IReadOnlyDictionary<string, object> NormalizeParameters(IReadOnlyDictionary<string, object> parameters)
    {
        var result = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
        foreach (var (name, value) in parameters)
            if (!result.TryAdd(name, value))
                throw new ReadOnlyViolationException($"CIM-Parameter {name} ist doppelt angegeben.");
        return result;
    }

    /// <summary>Nur freigegebene, lesende Methoden; Registry nur HKLM und nicht an bekannten Geheimnis-Stellen.</summary>
    internal static void ValidateMethod(string className, string methodName, IReadOnlyDictionary<string, object> parameters)
    {
        var key = $"{className}.{methodName}";
        if (!AllowedMethods.Contains(key))
            throw new ReadOnlyViolationException($"CIM-Methode {key} ist nicht freigegeben (nur lesen)");
        if (!className.Equals("StdRegProv", StringComparison.OrdinalIgnoreCase)) return;
        parameters = NormalizeParameters(parameters);
        if (parameters.Keys.FirstOrDefault(p => !RegistryParameters.Contains(p)) is { } unknown)
            throw new ReadOnlyViolationException($"Registry: Parameter {unknown} ist nicht vorgesehen.");
        if (!parameters.TryGetValue("hDefKey", out var hive) || hive is not (uint)Hklm)
            throw new ReadOnlyViolationException("Registry: nur HKEY_LOCAL_MACHINE wird gelesen.");
        if (parameters.GetValueOrDefault("sSubKeyName") is not string rawPath)
            throw new ReadOnlyViolationException("Registry: Schlüsselname fehlt oder ist keine Zeichenkette.");
        var value = parameters.TryGetValue("sValueName", out var v)
            ? v as string ?? throw new ReadOnlyViolationException("Registry: Wertname ist keine Zeichenkette.")
            : null;
        // Steuerzeichen (auch \0, an dem die native Schnittstelle abschneiden kann) haben in Doku-Pfaden nichts zu suchen.
        if (rawPath.Any(char.IsControl) || value is not null && value.Any(char.IsControl))
            throw new ReadOnlyViolationException("Registry: Steuerzeichen in Schlüssel- oder Wertname.");
        // Doppelte Trenner zusammenfassen, sonst ginge "SAM\\\\Domains" an der Sperre vorbei.
        var path = RepeatedBackslash().Replace(rawPath, @"\").Trim('\\', ' ');
        // Ganze Schlüsselnamen vergleichen: "SAM" sperrt "SAM\…", aber nicht "SAMPLE".
        if (SecretKey().IsMatch(path) || value is not null && SecretValue().IsMatch(value.Trim()))
            throw new ReadOnlyViolationException($"Registry {path} [{value}] ist gesperrt: dort liegen Geheimnisse.");
    }

    internal static CimSessionOptions CreateOptions(CimProtocol protocol, TimeSpan timeout)
    {
        CimSessionOptions options = protocol == CimProtocol.Dcom
            // Verschlüsselt (Packet Privacy): root\MSCluster verlangt es, und Antworten wie Dienstkonten gehören nicht im Klartext ins Netz.
            // WinRM verschlüsselt mit Kerberos/Negotiate ohnehin (kein NoEncryption).
            ? new DComSessionOptions { PacketPrivacy = true, PacketIntegrity = true }
            : new WSManSessionOptions { ProxyType = ProxyType.None };
        options.Timeout = timeout;
        return options;
    }

    internal static void ValidateQuery(string wql)
    {
        if (!SelectPattern().IsMatch(wql))
            throw new ReadOnlyViolationException("Nur WQL-SELECT-Abfragen sind erlaubt.");
        if (CimClassPolicy.BlockedClassIn(wql) is { } blocked)
            throw new ReadOnlyViolationException($"{blocked} ist gesperrt: MSI-Klassen und CIM-Basisklassen lösen auf dem Ziel Konsistenzprüfungen und Reparaturen aus.");
    }

    private static (string Domain, string User) SplitUser(string user)
    {
        var i = user.IndexOf('\\');
        return i > 0 ? (user[..i], user[(i + 1)..]) : ("", user);
    }


    [GeneratedRegex(@"^\s*SELECT\s", RegexOptions.IgnoreCase)]
    private static partial Regex SelectPattern();


    public void Dispose() => _session.Dispose();
}

internal static class CimConvert
{
    public static IReadOnlyDictionary<string, object?> ToDictionary(CimInstance instance)
    {
        var dict = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in instance.CimInstanceProperties)
            dict[p.Name] = ToValue(p.Value);
        instance.Dispose();
        return dict;
    }

    public static object? ToValue(object? value) => value switch
    {
        null => null,
        CimInstance nested => ToDictionary(nested),
        CimInstance[] many => many.Select(ToDictionary).ToArray(),
        string s => s,
        Array arr when value is not byte[] => arr.Cast<object?>().Select(ToValue).ToArray(),
        _ => value,
    };
}
