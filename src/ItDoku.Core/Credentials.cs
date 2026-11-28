using System.Net;
using System.Security;

namespace ItDoku.Core;

public enum CredentialKind
{
    /// <summary>Angemeldetes Windows-Konto (Kerberos/Negotiate), kein Kennwort in der App.</summary>
    CurrentUser,
    UserPassword,
    SnmpCommunity,
    SnmpV3,
    SshKey,
    ApiToken,
}

public enum SnmpAuthProtocol { None, Md5, Sha1, Sha256, Sha384, Sha512 }
public enum SnmpPrivProtocol { None, Des, Aes128, Aes192, Aes256 }

/// <summary>
/// Ein Zugangsprofil. Geheimnisse liegen nur im Arbeitsspeicher (SecureString) und werden
/// nie gespeichert oder geloggt. Schlägt eine Anmeldung fehl, wird das Profil für den Rest
/// des Laufs gesperrt, damit ein Tippfehler kein Konto beim Kunden sperrt.
/// </summary>
public sealed class CredentialProfile
{
    private string? _disabledReason;
    private readonly Lock _lock = new();

    public Guid Id { get; init; } = Guid.NewGuid();
    public required string Name { get; init; }
    public required CredentialKind Kind { get; init; }
    public string? UserName { get; init; }
    /// <summary>Kennwort, Community, Token, SNMPv3-Auth-Passphrase bzw. Passphrase des SSH-Schlüssels.</summary>
    public SecureString? Secret { get; init; }
    /// <summary>SNMPv3: Privacy-Passphrase.</summary>
    public SecureString? PrivacySecret { get; init; }
    public SnmpAuthProtocol SnmpAuth { get; init; } = SnmpAuthProtocol.None;
    public SnmpPrivProtocol SnmpPriv { get; init; } = SnmpPrivProtocol.None;
    /// <summary>SSH: Pfad zur privaten Schlüsseldatei.</summary>
    public string? KeyFile { get; init; }

    public bool IsDisabled
    {
        get { lock (_lock) return _disabledReason is not null; }
    }

    public string? DisabledReason
    {
        get { lock (_lock) return _disabledReason; }
    }

    public void Disable(string reason)
    {
        lock (_lock) _disabledReason ??= reason;
    }

    /// <summary>Klartext nur unmittelbar vor der Übergabe an eine Bibliothek, die keinen SecureString kennt.</summary>
    public string RevealSecret() => Secret is null ? "" : new NetworkCredential("", Secret).Password;

    public string RevealPrivacySecret() => PrivacySecret is null ? "" : new NetworkCredential("", PrivacySecret).Password;

    public static SecureString ToSecure(string value)
    {
        var s = new SecureString();
        foreach (var c in value) s.AppendChar(c);
        s.MakeReadOnly();
        return s;
    }

    public override string ToString() => $"{Name} ({Kind}{(UserName is null ? "" : ", " + UserName)})";
}

/// <summary>
/// Anmeldung abgelehnt: Profil wird gesperrt, keine weiteren Versuche.
/// <see cref="AccessDenied"/>: Anmeldung gültig, aber keine Rechte auf diesem System (Win32-Code 5).
/// Das zählt beim Domänencontroller nicht als Fehlversuch; der Runner sperrt dann nur ein noch unbestätigtes Profil.
/// <see cref="TargetOnly"/>: abgelehnt von einem Gerät mit eigener Kontenverwaltung (z. B. BMC). Das Profil gilt
/// nur dort als falsch; der Runner versucht dort das nächste und lässt es für die übrigen Ziele nutzbar.
/// </summary>
public sealed class AuthenticationFailedException(string message, Exception? inner = null, bool accessDenied = false, bool targetOnly = false)
    : Exception(message, inner)
{
    public bool AccessDenied { get; } = accessDenied;
    public bool TargetOnly { get; } = targetOnly;
}

/// <summary>Eine verändernde Aktion wurde blockiert (Read-only-Erzwingung).</summary>
public sealed class ReadOnlyViolationException(string message) : Exception(message);

public static class ExceptionExtensions
{
    /// <summary>Die innerste Ausnahme (eigentliche Ursache hinter HttpRequestException, AggregateException usw.).</summary>
    public static Exception Innermost(this Exception ex)
    {
        while (ex.InnerException is not null) ex = ex.InnerException;
        return ex;
    }
}
