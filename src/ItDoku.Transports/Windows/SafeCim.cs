using System.Text.RegularExpressions;
using ItDoku.Core;
using Microsoft.Management.Infrastructure;
using Microsoft.Management.Infrastructure.Options;

namespace ItDoku.Transports.Windows;

public enum CimProtocol { WsMan, Dcom }

/// <summary>
/// Read-only CIM access as the collectors see it. The only real implementation is <see cref="SafeCim"/> (read-only, class and
/// method check, audit); the interface exists so that the evaluation can be tested with recorded sample data.
/// </summary>
public interface ICimReader
{
    string Computer { get; }
    IReadOnlyList<IReadOnlyDictionary<string, object?>> Query(string cimNamespace, string wql);
    IReadOnlyDictionary<string, object?> InvokeReadMethod(string cimNamespace, string className, string methodName, IReadOnlyDictionary<string, object> parameters);
}

/// <summary>
/// CIM/WMI read-only: WQL SELECT queries and a fixed list of read methods (StdRegProv read calls, because installed software is
/// in the registry).
/// Win32_Product is blocked: the query triggers an MSI consistency check with possible repair on the target, i.e. a change.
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
        // Deliberately not: CheckAccess (opens keys with requested, including write, permissions; not needed).
    };

    private readonly CimSession _session;
    private readonly TransportSettings _ctx;
    // Cancellation and time limit of the job apply to all queries of this connection.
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
    /// Connects to a Windows system. "localhost" queries the own computer without network.
    /// Note: WinRM/DCOM connect by name via the Windows network stack (Kerberos needs it). The resolved address is checked
    /// directly before; a DNS change exactly in between is a known residual risk (see data sheet).
    /// </summary>
    public static Task<SafeCim> ConnectAsync(TransportSettings ctx, string computer, CimProtocol protocol, CredentialProfile? credential, CancellationToken ct)
    {
        // Not in the method below: it cannot even start without the files.
        CimRuntime.EnsurePresent();
        return OpenAsync(ctx, computer, protocol, credential, ct);
    }

    private static async Task<SafeCim> OpenAsync(TransportSettings ctx, string computer, CimProtocol protocol, CredentialProfile? credential, CancellationToken ct)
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
            // The first real request checks reachability and logon. TestConnection() without parameters only returns false and
            // does not throw; without an exception a wrong password would not be detected.
            await Task.Run(() =>
            {
                if (!session.TestConnection(out var instance, out var error))
                    throw (Exception?)error ?? new IOException(Tr($"{computer}: no CIM connection"));
                instance?.Dispose();
            }, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (AuthErrors.IsAuthFailure(ex))
        {
            session.Dispose();
            ctx.Audit.Record(computer, $"CIM/{protocol}", Tr("Connection"), Tr("Logon rejected"));
            throw AuthErrors.Fail(credential, computer, $"CIM/{protocol}", ex);
        }
        catch
        {
            session.Dispose();
            throw;
        }
        ctx.Audit.Record(computer, $"CIM/{protocol}", Tr("Connection"), "ok");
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
            _ctx.Audit.Record(Computer, "CIM", $"{cimNamespace}: {wql}", Tr("blocked"), ex.Message);
            throw;
        }
        _ct.ThrowIfCancellationRequested();
        using var options = new CimOperationOptions { Timeout = _ctx.Timeout, CancellationToken = _ct };
        try
        {
            var result = _session.QueryInstances(cimNamespace, "WQL", wql, options)
                .Select(CimConvert.ToDictionary)
                .ToArray();
            _ctx.Audit.Record(Computer, "CIM", $"{cimNamespace}: {wql}", Tr($"{result.Length} objects"));
            return result;
        }
        catch (Exception ex)
        {
            _ctx.Audit.Record(Computer, "CIM", $"{cimNamespace}: {wql}", Tr("Error"), ex.GetType().Name);
            ThrowIfLogonFailure(ex);
            throw;
        }
    }

    /// <summary>
    /// A real logon error in the middle of reading (e.g. password changed during the run) must not get lost as a note,
    /// otherwise another failed attempt follows per query. A plain "access denied" (e.g. a protected namespace) stays a note of
    /// the section.
    /// </summary>
    private void ThrowIfLogonFailure(Exception ex)
    {
        if (ex is not AuthenticationFailedException && AuthErrors.IsAuthFailure(ex) && !AuthErrors.IsAccessDeniedOnly(ex))
            throw AuthErrors.Fail(_credential, Computer, "CIM", ex);
    }

    /// <summary>Calls one of the allowed read methods (e.g. StdRegProv.GetStringValue).</summary>
    public IReadOnlyDictionary<string, object?> InvokeReadMethod(string cimNamespace, string className, string methodName, IReadOnlyDictionary<string, object> parameters)
    {
        // The audit records what was read (key and value name), never the value itself.
        var key = $"{className}.{methodName}";
        var what = Tr($"Method {key}");
        try
        {
            // WMI treats parameter names case-insensitively: check and call therefore work on the same copy normalized that
            // way ("SSUBKEYNAME" must not slip past).
            parameters = NormalizeParameters(parameters);
            if (parameters.TryGetValue("sSubKeyName", out var sub))
                what += $" {sub}" + (parameters.TryGetValue("sValueName", out var val) ? $" [{val}]" : "");
            ValidateMethod(className, methodName, parameters);
        }
        catch (ReadOnlyViolationException ex)
        {
            _ctx.Audit.Record(Computer, "CIM", what, Tr("blocked"), ex.Message);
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
            _ctx.Audit.Record(Computer, "CIM", what, Tr("Error"), ex.GetType().Name);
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
    /// Registry locations that hold secrets. The collectors never need them; the block here prevents a future read path from
    /// accidentally bringing them into raw data.
    /// Blocked keys (whole names, with all subkeys): LSA secrets, account database and SNMP community names (ValidCommunities;
    /// with TrapConfiguration the subkeys themselves are the communities), also via ControlSet001 etc. and distributed by group
    /// policy.
    /// </summary>
    [GeneratedRegex(@"^(SECURITY|SAM|SYSTEM\\(CurrentControlSet|ControlSet\d+)\\Services\\SNMP\\Parameters\\(ValidCommunities|TrapConfiguration)|SOFTWARE\\Policies\\SNMP\\Parameters\\(ValidCommunities|TrapConfiguration))(\\|$)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SecretKey();

    /// <summary>
    /// Blocked value names, no matter under which key: Winlogon autologon, ODBC passwords (PWD/Password), VNC passwords (stored
    /// only obfuscated), TeamViewer passwords and keys.
    /// No documentation content reads such values; the block protects against future read paths.
    /// </summary>
    [GeneratedRegex(@"^(DefaultPassword|AltDefaultPassword|PWD|Password|PasswordViewOnly|ControlPassword|SecurityPasswordExported|\w*PasswordAES|\w*KeyAES)$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SecretValue();

    [GeneratedRegex(@"\\{2,}", RegexOptions.CultureInvariant)]
    private static partial Regex RepeatedBackslash();

    private static readonly HashSet<string> RegistryParameters = new(StringComparer.OrdinalIgnoreCase) { "hDefKey", "sSubKeyName", "sValueName" };

    /// <summary>Copy with case-insensitive parameter names; duplicate names (e.g. "a" and "A") are blocked.</summary>
    internal static IReadOnlyDictionary<string, object> NormalizeParameters(IReadOnlyDictionary<string, object> parameters)
    {
        var result = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
        foreach (var (name, value) in parameters)
            if (!result.TryAdd(name, value))
                throw new ReadOnlyViolationException(Tr($"CIM parameter {name} is specified twice."));
        return result;
    }

    /// <summary>Only allowed read methods; registry only HKLM and not at known secret locations.</summary>
    internal static void ValidateMethod(string className, string methodName, IReadOnlyDictionary<string, object> parameters)
    {
        var key = $"{className}.{methodName}";
        if (!AllowedMethods.Contains(key))
            throw new ReadOnlyViolationException(Tr($"CIM method {key} is not permitted (read only)"));
        if (!className.Equals("StdRegProv", StringComparison.OrdinalIgnoreCase)) return;
        parameters = NormalizeParameters(parameters);
        if (parameters.Keys.FirstOrDefault(p => !RegistryParameters.Contains(p)) is { } unknown)
            throw new ReadOnlyViolationException(Tr($"Registry: parameter {unknown} is not supported."));
        if (!parameters.TryGetValue("hDefKey", out var hive) || hive is not (uint)Hklm)
            throw new ReadOnlyViolationException(Tr("Registry: only HKEY_LOCAL_MACHINE is read."));
        if (parameters.GetValueOrDefault("sSubKeyName") is not string rawPath)
            throw new ReadOnlyViolationException(Tr("Registry: key name is missing or not a string."));
        var value = parameters.TryGetValue("sValueName", out var v)
            ? v as string ?? throw new ReadOnlyViolationException(Tr("Registry: value name is not a string."))
            : null;
        // Control characters (also \0, at which the native interface can truncate) have no business in documentation paths.
        if (rawPath.Any(char.IsControl) || value is not null && value.Any(char.IsControl))
            throw new ReadOnlyViolationException(Tr("Registry: control characters in key or value name."));
        // Collapse duplicate separators, otherwise "SAM\\Domains" would get past the block.
        var path = RepeatedBackslash().Replace(rawPath, @"\").Trim('\\', ' ');
        // Compare whole key names: "SAM" blocks "SAM\…", but not "SAMPLE".
        if (SecretKey().IsMatch(path) || value is not null && SecretValue().IsMatch(value.Trim()))
            throw new ReadOnlyViolationException(Tr($"Registry {path} [{value}] is blocked: it holds secrets."));
    }

    internal static CimSessionOptions CreateOptions(CimProtocol protocol, TimeSpan timeout)
    {
        CimSessionOptions options = protocol == CimProtocol.Dcom
            // Encrypted (packet privacy): root\MSCluster requires it, and responses such as service accounts do not belong on
            // the network in clear text. WinRM encrypts with Kerberos/Negotiate anyway (no NoEncryption).
            ? new DComSessionOptions { PacketPrivacy = true, PacketIntegrity = true }
            : new WSManSessionOptions { ProxyType = ProxyType.None };
        options.Timeout = timeout;
        return options;
    }

    internal static void ValidateQuery(string wql)
    {
        if (!SelectPattern().IsMatch(wql))
            throw new ReadOnlyViolationException(Tr("Only WQL SELECT queries are allowed."));
        if (CimClassPolicy.BlockedClassIn(wql) is { } blocked)
            throw new ReadOnlyViolationException(Tr($"{blocked} is blocked: MSI classes and CIM base classes trigger consistency "
                                                    + $"checks and repairs on the target."));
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
