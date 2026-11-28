using System.ComponentModel;
using System.DirectoryServices.Protocols;
using System.Globalization;
using System.Management.Automation.Remoting;
using System.Text.RegularExpressions;
using ItDoku.Core;
using Microsoft.Management.Infrastructure;

namespace ItDoku.Transports;

/// <summary>
/// Erkennt Anmeldefehler sprachunabhängig über Windows-Fehlercodes (nicht über Meldungstexte),
/// damit ein falsches Kennwort auf jedem Zielsystem zur Profilsperre führt.
/// </summary>
public static partial class AuthErrors
{
    // ERROR_ACCESS_DENIED, LOGON_FAILURE, ACCOUNT_RESTRICTION, INVALID_LOGON_HOURS, INVALID_WORKSTATION,
    // PASSWORD_EXPIRED, ACCOUNT_DISABLED, PASSWORD_MUST_CHANGE, ACCOUNT_LOCKED_OUT, WRONG_PASSWORD, ACCOUNT_EXPIRED
    private static readonly HashSet<int> Win32Codes = [5, 1326, 1327, 1328, 1329, 1330, 1331, 1907, 1909, 86, 1793];

    // SSPI meldet ein falsches Kennwort bei Negotiate/Kerberos als SEC_E_LOGON_DENIED, nicht als 0x8007xxxx.
    private const int SecELogonDenied = unchecked((int)0x8009030C);

    private const int AccessDeniedCode = 5;

    public static bool IsAuthFailure(Exception ex) => Classify(ex) != AuthFailureKind.None;

    /// <summary>
    /// Nur „Zugriff verweigert“ (Code 5) und kein echter Anmeldefehler: Das Konto ist gültig,
    /// hat aber auf diesem System keine Rechte.
    /// </summary>
    public static bool IsAccessDeniedOnly(Exception ex) => Classify(ex) == AuthFailureKind.AccessDenied;

    internal enum AuthFailureKind { None, AccessDenied, LogonFailure }

    internal static AuthFailureKind Classify(Exception ex)
    {
        var codes = new HashSet<int>();
        for (var e = ex; e is not null; e = e.InnerException)
        {
            if (e is AuthenticationFailedException a)
                codes.Add(a.AccessDenied ? AccessDeniedCode : 1326);
            if (e is Win32Exception w) codes.Add(w.NativeErrorCode);
            if (e is PSRemotingTransportException t) codes.Add(t.ErrorCode);
            // LDAP meldet eigene Ergebniscodes: 49 = ungültige Anmeldedaten (auch gesperrt/abgelaufen), 50 = keine Rechte.
            if (e is LdapException { ErrorCode: Ldap.SafeLdap.InvalidCredentials }) codes.Add(1326);
            if (e is LdapException { ErrorCode: Ldap.SafeLdap.InsufficientAccessRights }
                || e is DirectoryOperationException { Response.ResultCode: ResultCode.InsufficientAccessRights })
                codes.Add(AccessDeniedCode);
            if (e is CimException c)
            {
                if (c.NativeErrorCode == NativeErrorCode.AccessDenied) codes.Add(AccessDeniedCode);
                if (CimErrorCode(c) is { } cimCode) codes.Add(cimCode);
            }
            if (Win32FromHResult(e.HResult) is { } h) codes.Add(h);
            if (e.HResult == SecELogonDenied) codes.Add(1326);
            // Manche Schichten nennen den Code nur im Text als 0x8007xxxx; das ist sprachunabhängig.
            foreach (Match m in HexCode().Matches(e.Message))
            {
                var value = int.Parse(m.Groups[1].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
                if (value == SecELogonDenied) codes.Add(1326);
                else if (Win32FromHResult(value) is { } t2) codes.Add(t2);
            }
        }
        codes.IntersectWith(Win32Codes);
        if (codes.Count == 0) return AuthFailureKind.None;
        return codes.All(c => c == AccessDeniedCode) ? AuthFailureKind.AccessDenied : AuthFailureKind.LogonFailure;
    }

    /// <summary>Win32-Code (z. B. 1326) oder HRESULT der Form 0x8007xxxx mit einem Anmelde-Code.</summary>
    internal static bool IsAuthCode(long code) => ToWin32(code) is { } w && Win32Codes.Contains(w);

    /// <summary>Win32-Code aus einem nackten Code oder einem HRESULT der Form 0x8007xxxx.</summary>
    private static int? ToWin32(long code) =>
        code is >= 0 and < 0x10000 ? (int)code : Win32FromHResult(unchecked((int)code));

    // Als uint vergleichen: int & 0xFFFF0000 wäre long und nie gleich dem negativen int 0x80070000.
    private static int? Win32FromHResult(int hresult) =>
        ((uint)hresult & 0xFFFF0000u) == 0x80070000u ? hresult & 0xFFFF : null;

    private static int? CimErrorCode(CimException c)
    {
        try
        {
            var code = c.ErrorData?.CimInstanceProperties["error_Code"]?.Value;
            // error_Code ist uint32 und kann ein HRESULT (0x8007xxxx) sein: als long lesen, sonst Überlauf.
            return code is null ? null : ToWin32(Convert.ToInt64(code, CultureInfo.InvariantCulture));
        }
        catch (Exception)
        {
            return null;
        }
    }

    [GeneratedRegex(@"0x(8007[0-9A-Fa-f]{4}|8009030[Cc])")]
    private static partial Regex HexCode();

    /// <summary>
    /// Liefert die Ausnahme für den Aufrufer und sperrt das Profil bei einem echten Anmeldefehler.
    /// Bei „Zugriff verweigert“ entscheidet der Runner (nur ein unbestätigtes Profil wird gesperrt).
    /// </summary>
    public static AuthenticationFailedException Fail(CredentialProfile? credential, string target, string transport, Exception? inner = null)
    {
        var accessDenied = inner is not null && IsAccessDeniedOnly(inner);
        var message = accessDenied
            ? $"{target}: Zugriff per {transport} verweigert (Konto ohne ausreichende Rechte auf diesem System)"
            : $"{target}: Anmeldung per {transport} abgelehnt";
        if (!accessDenied) credential?.Disable(message);
        return new AuthenticationFailedException(message, inner, accessDenied);
    }

    /// <summary>
    /// Ein Gerät mit eigenen Konten (BMC) lehnt das Profil ab: keine Sperre für den Lauf, nur für dieses Ziel
    /// (siehe <see cref="AuthenticationFailedException.TargetOnly"/>). Domänenkonten gehen gar nicht erst dorthin.
    /// </summary>
    public static AuthenticationFailedException RejectedHere(string target, string transport) =>
        new($"{target}: Anmeldung per {transport} abgelehnt (Konto auf diesem Gerät unbekannt oder Kennwort falsch)", targetOnly: true);

    /// <summary>Anmeldung angenommen, aber ohne Recht (z. B. HTTP 403 beim Login): sperrt nicht selbst, der Runner entscheidet.</summary>
    public static AuthenticationFailedException Denied(string target, string transport) =>
        new($"{target}: Zugriff per {transport} verweigert (Konto ohne ausreichende Rechte auf diesem System)", accessDenied: true);

    /// <summary>Vor jeder Verbindung: gesperrte Profile werden nicht mehr verwendet.</summary>
    public static void EnsureUsable(CredentialProfile? credential)
    {
        if (credential is { IsDisabled: true })
            throw new AuthenticationFailedException($"Profil '{credential.Name}' ist gesperrt: {credential.DisabledReason}");
    }
}
