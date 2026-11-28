using System.Text.RegularExpressions;
using ItDoku.Core;
using Microsoft.Management.Infrastructure;
using Microsoft.Management.Infrastructure.Options;

namespace ItDoku.Transports.Windows;

public enum CimProtocol { WsMan, Dcom }

/// <summary>
/// CIM/WMI nur lesend: WQL-SELECT-Abfragen und eine feste Liste lesender Methoden
/// (StdRegProv-Leseaufrufe, weil installierte Software in der Registry steht).
/// Win32_Product ist gesperrt: Die Abfrage löst auf dem Ziel eine MSI-Konsistenzprüfung
/// mit möglicher Reparatur aus, also eine Änderung.
/// </summary>
public sealed partial class SafeCim : IDisposable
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
        "StdRegProv.CheckAccess",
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

        using CimSessionOptions options = protocol == CimProtocol.Dcom
            ? new DComSessionOptions()
            : new WSManSessionOptions { ProxyType = ProxyType.None };
        options.Timeout = ctx.Timeout;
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
        ValidateQuery(wql);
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
        var key = $"{className}.{methodName}";
        if (!AllowedMethods.Contains(key))
        {
            _ctx.Audit.Record(Computer, "CIM", $"Methode {key}", "blockiert", "nicht in der Liste lesender Methoden");
            throw new ReadOnlyViolationException($"CIM-Methode {key} ist nicht freigegeben (nur lesen)");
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
            _ctx.Audit.Record(Computer, "CIM", $"Methode {key}", "Fehler", ex.GetType().Name);
            ThrowIfLogonFailure(ex);
            throw;
        }
        using var result = invoked;
        var dict = result.OutParameters.ToDictionary(p => p.Name, p => CimConvert.ToValue(p.Value), StringComparer.OrdinalIgnoreCase);
        dict["ReturnValue"] = CimConvert.ToValue(result.ReturnValue?.Value);
        _ctx.Audit.Record(Computer, "CIM", $"Methode {key}", "ok");
        return dict;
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
