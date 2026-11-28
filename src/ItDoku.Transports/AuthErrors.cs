using System.ComponentModel;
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
    // PASSWORD_EXPIRED, ACCOUNT_DISABLED, PASSWORD_MUST_CHANGE, ACCOUNT_LOCKED_OUT, WRONG_PASSWORD
    private static readonly HashSet<int> Win32Codes = [5, 1326, 1327, 1328, 1329, 1330, 1331, 1907, 1909, 86];

    public static bool IsAuthFailure(Exception ex)
    {
        for (var e = ex; e is not null; e = e.InnerException)
        {
            if (e is AuthenticationFailedException) return true;
            if (e is Win32Exception w && Win32Codes.Contains(w.NativeErrorCode)) return true;
            if (e is PSRemotingTransportException t && Win32Codes.Contains(t.ErrorCode)) return true;
            if (e is CimException c && (c.NativeErrorCode == NativeErrorCode.AccessDenied || FromCimErrorData(c))) return true;
            if (FromHResult(e.HResult)) return true;
            // Manche Schichten nennen den Code nur im Text als 0x8007xxxx; das ist sprachunabhängig.
            foreach (Match m in HexCode().Matches(e.Message))
                if (FromHResult(int.Parse(m.Groups[1].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture))) return true;
        }
        return false;
    }

    /// <summary>Win32-Code (z. B. 1326) oder HRESULT der Form 0x8007xxxx mit einem Anmelde-Code.</summary>
    internal static bool IsAuthCode(long code) =>
        code is >= 0 and < 0x10000 ? Win32Codes.Contains((int)code) : FromHResult(unchecked((int)code));

    // Als uint vergleichen: int & 0xFFFF0000 wäre long und nie gleich dem negativen int 0x80070000.
    private static bool FromHResult(int hresult) =>
        ((uint)hresult & 0xFFFF0000u) == 0x80070000u && Win32Codes.Contains(hresult & 0xFFFF);

    private static bool FromCimErrorData(CimException c)
    {
        try
        {
            var code = c.ErrorData?.CimInstanceProperties["error_Code"]?.Value;
            // error_Code ist uint32 und kann ein HRESULT (0x8007xxxx) sein: als long lesen, sonst Überlauf.
            return code is not null && IsAuthCode(Convert.ToInt64(code, CultureInfo.InvariantCulture));
        }
        catch (Exception)
        {
            return false;
        }
    }

    [GeneratedRegex(@"0x(8007[0-9A-Fa-f]{4})")]
    private static partial Regex HexCode();

    /// <summary>Sperrt das Profil und liefert die Ausnahme für den Aufrufer.</summary>
    public static AuthenticationFailedException Fail(CredentialProfile? credential, string target, string transport, Exception? inner = null)
    {
        var message = $"{target}: Anmeldung per {transport} abgelehnt";
        credential?.Disable(message);
        return new AuthenticationFailedException(message, inner);
    }

    /// <summary>Vor jeder Verbindung: gesperrte Profile werden nicht mehr verwendet.</summary>
    public static void EnsureUsable(CredentialProfile? credential)
    {
        if (credential is { IsDisabled: true })
            throw new AuthenticationFailedException($"Profil '{credential.Name}' ist gesperrt: {credential.DisabledReason}");
    }
}
