using System.ComponentModel;
using System.DirectoryServices.Protocols;
using System.Globalization;
using System.Management.Automation.Remoting;
using System.Runtime.CompilerServices;
using System.Text.RegularExpressions;
using ItDoku.Core;
using ItDoku.Transports.Windows;
using Microsoft.Management.Infrastructure;

namespace ItDoku.Transports;

/// <summary>
/// Detects logon errors independently of language via Windows error codes (not via message texts), so that a wrong password on
/// any target system leads to the profile being disabled.
/// </summary>
public static partial class AuthErrors
{
    // ERROR_ACCESS_DENIED, LOGON_FAILURE, ACCOUNT_RESTRICTION, INVALID_LOGON_HOURS, INVALID_WORKSTATION,
    // PASSWORD_EXPIRED, ACCOUNT_DISABLED, PASSWORD_MUST_CHANGE, ACCOUNT_LOCKED_OUT, WRONG_PASSWORD, ACCOUNT_EXPIRED
    private static readonly HashSet<int> Win32Codes = [5, 1326, 1327, 1328, 1329, 1330, 1331, 1907, 1909, 86, 1793];

    // SSPI reports a wrong password with Negotiate/Kerberos as SEC_E_LOGON_DENIED, not as 0x8007xxxx.
    private const int SecELogonDenied = unchecked((int)0x8009030C);

    private const int AccessDeniedCode = 5;

    public static bool IsAuthFailure(Exception ex) => Classify(ex) != AuthFailureKind.None;

    /// <summary>
    /// Only "access denied" (code 5) and no real logon error: the account is valid but has no permissions on this system.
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
            // LDAP reports its own result codes: 49 = invalid credentials (also locked out/expired), 50 = no permissions.
            if (e is LdapException { ErrorCode: Ldap.SafeLdap.InvalidCredentials }) codes.Add(1326);
            if (e is LdapException { ErrorCode: Ldap.SafeLdap.InsufficientAccessRights }
                || e is DirectoryOperationException { Response.ResultCode: ResultCode.InsufficientAccessRights })
                codes.Add(AccessDeniedCode);
            // Without the CIM files no CimException exists, and naming the type would fail for every other system too.
            // Nor may an error in it: this runs in exception filters, where it would silently count as "no logon error", and the
            // wrong password would go to further systems.
            try { if (CimRuntime.IsPresent) AddCimCodes(e, codes); }
            catch (Exception) { /* the other codes still count */ }
            if (Win32FromHResult(e.HResult) is { } h) codes.Add(h);
            if (e.HResult == SecELogonDenied) codes.Add(1326);
            // Some layers name the code only in the text as 0x8007xxxx; that is language-independent.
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

    /// <summary>Win32 code (e.g. 1326) or HRESULT of the form 0x8007xxxx with a logon code.</summary>
    internal static bool IsAuthCode(long code) => ToWin32(code) is { } w && Win32Codes.Contains(w);

    /// <summary>Win32 code from a bare code or an HRESULT of the form 0x8007xxxx.</summary>
    private static int? ToWin32(long code) =>
        code is >= 0 and < 0x10000 ? (int)code : Win32FromHResult(unchecked((int)code));

    // Compare as uint: int & 0xFFFF0000 would be long and never equal to the negative int 0x80070000.
    private static int? Win32FromHResult(int hresult) =>
        ((uint)hresult & 0xFFFF0000u) == 0x80070000u ? hresult & 0xFFFF : null;

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void AddCimCodes(Exception e, HashSet<int> codes)
    {
        if (e is not CimException c) return;
        if (c.NativeErrorCode == NativeErrorCode.AccessDenied) codes.Add(AccessDeniedCode);
        if (CimErrorCode(c) is { } cimCode) codes.Add(cimCode);
    }

    private static int? CimErrorCode(CimException c)
    {
        try
        {
            var code = c.ErrorData?.CimInstanceProperties["error_Code"]?.Value;
            // error_Code is uint32 and can be an HRESULT (0x8007xxxx): read as long, otherwise overflow.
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
    /// Returns the exception for the caller and disables the profile on a real logon error. For "access denied" the runner
    /// decides (only an unconfirmed profile is disabled).
    /// </summary>
    public static AuthenticationFailedException Fail(CredentialProfile? credential, string target, string transport, Exception? inner = null)
    {
        var accessDenied = inner is not null && IsAccessDeniedOnly(inner);
        var message = accessDenied
            ? Tr($"{target}: access via {transport} denied (account lacks sufficient permissions on this system)")
            : Tr($"{target}: logon via {transport} rejected");
        if (!accessDenied) credential?.Disable(message);
        return new AuthenticationFailedException(message, inner, accessDenied);
    }

    /// <summary>
    /// A device with its own accounts (BMC) rejects the profile: no disabling for the run, only for this target (see <see
    /// cref="AuthenticationFailedException.TargetOnly"/>). Domain accounts do not even go there.
    /// </summary>
    public static AuthenticationFailedException RejectedHere(string target, string transport) =>
        new(Tr($"{target}: logon via {transport} rejected (account unknown on this device or wrong password)"), targetOnly: true);

    /// <summary>Logon accepted but without permission (e.g. HTTP 403 at login): does not disable by itself, the runner
    /// decides.</summary>
    public static AuthenticationFailedException Denied(string target, string transport) =>
        new(Tr($"{target}: access via {transport} denied (account lacks sufficient permissions on this system)"), accessDenied: true);

    /// <summary>Before every connection: disabled profiles are no longer used.</summary>
    public static void EnsureUsable(CredentialProfile? credential)
    {
        if (credential is { IsDisabled: true })
            throw new AuthenticationFailedException(Tr($"Profile '{credential.Name}' is disabled for this run: "
                                                       + $"{credential.DisabledReason}"));
    }
}
