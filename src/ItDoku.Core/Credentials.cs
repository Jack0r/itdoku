using System.Collections.Frozen;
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
    /// <summary>
    /// Einzelner API-Schlüssel ohne Benutzer (FortiGate-Token, PAN-OS-Schlüssel, UniFi-Integration-Schlüssel). Geht nur an
    /// eingetragene Geräte genau einer Plattform (Zweck <see cref="CredentialPurpose.Firewall"/> bzw.
    /// <see cref="CredentialPurpose.Wlan"/>), im Header über HTTPS.
    /// </summary>
    ApiKey,
}

/// <summary>
/// Wofür ein Profil gedacht ist. Ein BMC-Konto wie „root“ soll nicht an Windows-Servern abgelehnt werden
/// (das sperrt es für den ganzen Lauf und damit auch für die BMCs), ein Windows-Konto nicht an BMCs.
/// </summary>
public enum CredentialPurpose
{
    /// <summary>Überall versuchen, wo die Art passt (bisheriges Verhalten).</summary>
    All,
    /// <summary>Windows-Server, Active Directory, Veeam.</summary>
    Windows,
    /// <summary>Management-Boards (Redfish).</summary>
    Bmc,
    /// <summary>Virtualisierung: vCenter und ESXi; Proxmox-API-Tokens haben fest diesen Zweck.</summary>
    Virtualization,
    /// <summary>
    /// Linux per SSH. Profile für „alle Systeme“ gehen bewusst nicht an SSH: Das Windows-Kennwort ginge sonst an jeden
    /// Rechner mit offenem Port 22.
    /// </summary>
    Linux,
    /// <summary>
    /// Switches und Router per SSH-CLI. Wie bei Linux gehen Profile für „alle Systeme“ nicht hierher; ein Linux-Profil auch
    /// nicht (ein Switch soll das Linux-Kennwort nicht sehen und umgekehrt).
    /// </summary>
    Network,
    /// <summary>
    /// Speichersysteme per SSH-CLI (MSA, PowerVault ME, Nimble, ETERNUS) und per API (NetApp ONTAP, nur eingetragene Systeme);
    /// wie Linux und Netzwerk nur ausdrücklich. Ein Zweck für beide Wege: Am System ist es meist dasselbe Konto.
    /// </summary>
    Storage,
    /// <summary>
    /// Firewalls über ihre API (FortiGate, Palo Alto, Sophos), nur an eingetragene Geräte. Profile für „alle Systeme“ gehen
    /// nicht hierher: Ein Windows-Kennwort hat an der Firewall nichts zu suchen.
    /// </summary>
    Firewall,
    /// <summary>
    /// WLAN-Controller über ihre API (UniFi, später weitere), nur an eingetragene Controller; wie Firewalls nie mit Profilen
    /// für „alle Systeme“. Bewusst am Ende: Gespeicherte Profile tragen den Zahlenwert.
    /// </summary>
    Wlan,
}

public static class CredentialPurposes
{
    public static IReadOnlyList<CredentialPurpose> Values { get; } =
        [CredentialPurpose.All, CredentialPurpose.Windows, CredentialPurpose.Bmc, CredentialPurpose.Virtualization, CredentialPurpose.Linux, CredentialPurpose.Network, CredentialPurpose.Storage, CredentialPurpose.Firewall, CredentialPurpose.Wlan];

    public static string Label(CredentialPurpose purpose) => purpose switch
    {
        CredentialPurpose.Windows => "Nur Windows (Server, AD, Veeam)",
        CredentialPurpose.Bmc => "Nur Management-Boards (BMC)",
        // Proxmox nicht: Dorthin gehen nur API-Tokens, ein eigener Profiltyp.
        CredentialPurpose.Virtualization => "Nur Virtualisierung (vCenter, ESXi)",
        CredentialPurpose.Linux => "Nur Linux (SSH)",
        CredentialPurpose.Network => "Nur Netzwerkgeräte (SSH)",
        CredentialPurpose.Storage => "Nur Speichersysteme (SSH, API)",
        CredentialPurpose.Firewall => "Nur Firewalls (API)",
        CredentialPurpose.Wlan => "Nur WLAN-Controller (API)",
        CredentialPurpose.All => "Alle Systeme außer SSH, Firewalls und WLAN-Controller",
        _ => throw new ArgumentOutOfRangeException(nameof(purpose), purpose, "Zweck ohne Text"),
    };

    /// <summary>Kurznamen für die Befehlszeile: alle, windows, bmc, virtualisierung, linux, netzwerk, speicher, firewall, wlan.</summary>
    public static CredentialPurpose? Parse(string? text) => text?.Trim().ToLowerInvariant() switch
    {
        null or "" or "alle" or "all" => CredentialPurpose.All,
        "windows" => CredentialPurpose.Windows,
        "bmc" => CredentialPurpose.Bmc,
        "virtualisierung" or "vsphere" => CredentialPurpose.Virtualization,
        "linux" or "ssh" => CredentialPurpose.Linux,
        "netzwerk" or "network" => CredentialPurpose.Network,
        "speicher" or "storage" => CredentialPurpose.Storage,
        "firewall" => CredentialPurpose.Firewall,
        "wlan" => CredentialPurpose.Wlan,
        _ => null,
    };
}

/// <summary>
/// Proxmox-API-Token (<see cref="CredentialKind.ApiToken"/>): Token-ID „benutzer@realm!name“ als Benutzer, die UUID als Secret.
/// Die Prüfung steht hier, weil Assistent, Befehlszeile und Transport-Schicht dieselbe Regel brauchen: Was hier
/// durchgeht, landet unverändert in einem HTTP-Header.
/// </summary>
public static partial class ProxmoxTokens
{
    public const string Example = "itdoku@pve!doku";

    /// <summary>Fehlertext oder null.</summary>
    public static string? IdProblem(string? tokenId) => tokenId is not null && IdPattern().IsMatch(tokenId)
        ? null
        : $"Token-ID bitte als benutzer@realm!tokenname angeben (z. B. {Example}).";

    /// <summary>Proxmox erzeugt das Secret als UUID; alles andere ist ein Kopierfehler (oder ein Versuch, Header einzuschleusen).</summary>
    public static bool IsValidSecret(string? secret) => secret is { Length: 36 } && Guid.TryParseExact(secret, "D", out _);

    /// <summary>Wie <see cref="IsValidSecret(string?)"/> für die Eingabe aus Assistent und Befehlszeile.</summary>
    public static bool IsValidSecret(SecureString? secret) =>
        secret is { Length: 36 } && IsValidSecret(new NetworkCredential("", secret).Password);

    /// <summary>
    /// Dieselbe Token-ID zweimal ist ein Eingabefehler (das zweite Secret würde nur einmal mehr abgelehnt). Proxmox
    /// unterscheidet Groß- und Kleinschreibung, daher genauer Vergleich.
    /// </summary>
    public static string? DuplicateProblem(IEnumerable<string?> existingIds, string tokenId) =>
        existingIds.Any(id => string.Equals(id, tokenId, StringComparison.Ordinal)) ? $"Die Token-ID {tokenId} ist schon eingetragen." : null;

    public const string SecretProblem = "Das Token-Secret ist eine UUID (36 Zeichen, z. B. 01234567-89ab-cdef-0123-456789abcdef).";

    // Wie pve-access-control (Auth/Plugin.pm): Benutzer ohne Leerzeichen, „:“ und „/“ (ein @ ist erlaubt, z. B. bei
    // AD-Realms „max@firma.de@ad“; der Realm folgt dem letzten @), hier zusätzlich nur druckbares ASCII ohne die Trennzeichen
    // des Headers; Realm und Tokenname: Buchstabe, dann Buchstaben, Ziffern, . - _. \z statt $: $ ließe ein \n am Ende zu.
    [System.Text.RegularExpressions.GeneratedRegex(@"\A(?=[!-~]+\z)[^:/=,;""!]{1,64}@[A-Za-z][A-Za-z0-9.\-_]{1,31}![A-Za-z][A-Za-z0-9.\-_]{1,63}\z")]
    private static partial System.Text.RegularExpressions.Regex IdPattern();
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
    public CredentialPurpose Purpose { get; init; } = CredentialPurpose.All;
    /// <summary>Kennwort, Community, Token, SNMPv3-Auth-Passphrase bzw. Passphrase des SSH-Schlüssels.</summary>
    public SecureString? Secret { get; init; }
    /// <summary>SNMPv3: Privacy-Passphrase.</summary>
    public SecureString? PrivacySecret { get; init; }
    public SnmpAuthProtocol SnmpAuth { get; init; } = SnmpAuthProtocol.None;
    public SnmpPrivProtocol SnmpPriv { get; init; } = SnmpPrivProtocol.None;
    /// <summary>SSH: Pfad zur privaten Schlüsseldatei.</summary>
    public string? KeyFile { get; init; }
    /// <summary>Netzwerkgeräte: optionales enable-Kennwort (Cisco IOS), nur bei Zweck <see cref="CredentialPurpose.Network"/>.</summary>
    public SecureString? EnableSecret { get; init; }

    /// <summary>
    /// Nur an diese Adressen (im Assistenten markierte Geräte); null = an alle passenden Ziele wie bisher. Schränkt nur ein:
    /// Art, Zweck und alle übrigen Regeln gelten zusätzlich. Unveränderlich, weil laufende Abfragen das Profil lesen, während
    /// die Oberfläche bedienbar bleibt. Adressen ohne Leerraum, Groß-/Kleinschreibung egal (wie DeviceList.SameAddress).
    /// Verglichen wird die Adresse des Ziels. Windows, AD und Veeam verbinden aber über dessen DNS-Namen (Target.ConnectName, aus
    /// der Rückwärtsauflösung der Suche, nur wenn Windows den Namen auf genau diese eine Adresse auflöst; siehe DnsNames).
    /// </summary>
    public IReadOnlySet<string>? RestrictTo
    {
        get => _restrictTo;
        init => _restrictTo = value?.Select(a => a.Trim()).Where(a => a.Length > 0).ToFrozenSet(StringComparer.OrdinalIgnoreCase);
    }

    private readonly FrozenSet<string>? _restrictTo;

    /// <summary>Ob das Profil an diese Adresse darf (ohne Einschränkung immer).</summary>
    public bool AppliesTo(string address) => _restrictTo is null || _restrictTo.Contains(address.Trim());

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

    public bool HasEnableSecret => EnableSecret is { Length: > 0 };

    public string RevealEnableSecret() => EnableSecret is null ? "" : new NetworkCredential("", EnableSecret).Password;

    /// <summary>Gibt alle Geheimnisse des Profils frei (Kennwort, SNMP-Privacy, enable).</summary>
    public void DisposeSecrets()
    {
        Secret?.Dispose();
        PrivacySecret?.Dispose();
        EnableSecret?.Dispose();
    }

    /// <summary>Ob ein Geheimnis einem Text gleicht (z. B. eine Community, die als Profilname eingetippt wurde).</summary>
    public static bool SecretEquals(SecureString secret, string text) => new NetworkCredential("", secret).Password == text;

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

/// <summary>
/// Das Profil passt an diesem Ziel nicht, ohne dass es abgelehnt wurde (z. B. API-Schlüssel an einem Controller ohne diese API,
/// Konto mit Zwei-Faktor-Anmeldung). Kein Anmeldefehler: Der Runner versucht dort das nächste Profil, ohne Zähler und ohne Sperre.
/// </summary>
public sealed class ProfileNotSuitableException(string message) : Exception(message);

/// <summary>Eine verändernde Aktion wurde blockiert (Read-only-Erzwingung).</summary>
public sealed class ReadOnlyViolationException(string message) : Exception(message);

/// <summary>
/// TLS-Zertifikat oder SSH-Host-Schlüssel eines Ziels weicht vom gespeicherten ab (möglicher Mittelsmann). Die Verbindung brach
/// vor der Anmeldung ab, Zugangsdaten wurden nicht gesendet. Bewusst keine IOException: Collectors fangen die oft je Abschnitt ab und machen
/// weiter; diese Ausnahme soll bis zum Runner durchgehen (kein weiteres Profil an diesem Ziel, keine Profilsperre).
/// </summary>
public sealed class IdentityChangedException(string message) : Exception(message);

public static class ExceptionExtensions
{
    /// <summary>Die innerste Ausnahme (eigentliche Ursache hinter HttpRequestException, AggregateException usw.).</summary>
    public static Exception Innermost(this Exception ex)
    {
        while (ex.InnerException is not null) ex = ex.InnerException;
        return ex;
    }

    /// <summary>
    /// Keine Verbindung zustande gekommen (Port zu, Gerät aus, Zeitüberschreitung). Hier und nicht in den Collectors: Die dürfen
    /// keine Netzwerk-Typen kennen (Architekturtest), auch nicht die Ausnahmen.
    /// </summary>
    public static bool IsConnectionFailure(this Exception ex) => ex.Innermost() is System.Net.Sockets.SocketException or TimeoutException;
}
