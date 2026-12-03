using System.Security;
using ItDoku.Core;
using ItDoku.Core.Model;

namespace ItDoku.Collectors.Engine;

/// <summary>
/// Baut ein Zugangsprofil aus Angaben ohne Geheimnis (Formular, Kundenprofil, Tresor) und den Geheimnissen. Eine Stelle für
/// Assistent und Befehlszeile: Pflichtfelder, Geheimnis-Regeln je Art und doppelte Namen gelten überall gleich.
/// </summary>
public static class CredentialFactory
{
    /// <summary>Pflichtfelder und Geheimnisse je Art; Benutzer, Zweck und Schlüsseldatei prüft danach der Katalog.</summary>
    /// <param name="existing">Schon vorhandene Profile dieses Laufs (doppelte Namen, doppelte Proxmox-Token).</param>
    public static string? SecretProblem(CredentialKind kind, string name, string user, SecureString password, SecureString? privacy,
        IReadOnlyCollection<CredentialProfile> existing)
    {
        var duplicateName = existing.Any(c => string.Equals(c.Name, name, StringComparison.OrdinalIgnoreCase))
            ? $"Ein Profil '{name}' gibt es schon." + (kind == CredentialKind.SnmpCommunity ? " Bitte einen Profilnamen angeben." : "")
            : null;
        switch (kind)
        {
            case CredentialKind.ApiToken:
                return user.Length == 0 ? $"Token-ID fehlt (z. B. {ProxmoxTokens.Example})."
                    : password.Length == 0 ? "Secret fehlt."
                    : !ProxmoxTokens.IsValidSecret(password) ? ProxmoxTokens.SecretProblem
                    : duplicateName
                    ?? ProxmoxTokens.DuplicateProblem(existing.Where(c => c.Kind == CredentialKind.ApiToken).Select(c => c.UserName), user);
            case CredentialKind.SnmpV3:
                return user.Length == 0 ? "SNMPv3-Benutzer fehlt."
                    : password.Length == 0 ? "Auth-Passphrase fehlt."
                    : privacy is null || privacy.Length == 0 ? "Privacy-Passphrase fehlt."
                    : !SnmpProfiles.IsValidPassphrase(password) || !SnmpProfiles.IsValidPassphrase(privacy) ? SnmpProfiles.PassphraseProblem
                    : duplicateName;
            case CredentialKind.SshKey:
                // Die Passphrase darf leer sein (Schlüssel ohne Passphrase); Datei und Zweck prüft der Katalog.
                return user.Length == 0 ? "SSH-Benutzer fehlt." : duplicateName;
            case CredentialKind.ApiKey:
                return password.Length == 0 ? "API-Schlüssel fehlt."
                    : duplicateName is not null ? duplicateName + " Bitte einen Profilnamen angeben."
                    : null;
            case CredentialKind.SnmpCommunity:
                return password.Length == 0 ? "Community fehlt."
                    // Der Profilname steht in Protokoll, Rohdaten und Dokument.
                    : CredentialProfile.SecretEquals(password, name) ? "Profilname ist gleich der Community. Bitte einen anderen Namen wählen."
                    : duplicateName;
            default:
                return user.Length == 0 ? "Benutzername fehlt (z. B. FIRMA\\admin oder admin@firma.local)."
                    : password.Length == 0 ? "Kennwort fehlt."
                    : duplicateName;
        }
    }

    /// <summary>
    /// Profil zur Prüfung durch den Katalog, ohne eigene Geheimnisse: Nur bei Firewalls und WLAN-Controllern prüft der Katalog
    /// Schlüssel bzw. Kennwort mit (wie beim Verbinden); dafür wird <paramref name="password"/> nur geliehen, nicht kopiert.
    /// </summary>
    public static CredentialProfile Candidate(SavedCredential spec, SecureString password, IReadOnlySet<string>? restrictTo) => new()
    {
        Name = spec.Name, Kind = spec.Kind, UserName = string.IsNullOrEmpty(spec.UserName) ? null : spec.UserName, Purpose = spec.Purpose,
        KeyFile = spec.KeyFile, SnmpAuth = spec.SnmpAuth, SnmpPriv = spec.SnmpPriv,
        Secret = spec.Purpose is CredentialPurpose.Firewall or CredentialPurpose.Wlan ? password : null,
        RestrictTo = restrictTo,
    };

    /// <summary>
    /// Das fertige Profil mit eigenen, schreibgeschützten Kopien der Geheimnisse; die übergebenen gibt der Aufrufer frei.
    /// Das enable-Kennwort nur bei Netzwerkgeräten, die Privacy-Passphrase nur bei SNMPv3.
    /// </summary>
    public static CredentialProfile Build(SavedCredential spec, SecureString password, SecureString? privacy, SecureString? enable,
        IReadOnlySet<string>? restrictTo)
    {
        var secret = ReadOnlyCopy(password)!;
        var enableSecret = spec.Purpose == CredentialPurpose.Network && enable is { Length: > 0 } ? ReadOnlyCopy(enable) : null;
        var privacySecret = spec.Kind == CredentialKind.SnmpV3 ? ReadOnlyCopy(privacy) : null;
        return new CredentialProfile
        {
            Name = spec.Name, Kind = spec.Kind, UserName = string.IsNullOrEmpty(spec.UserName) ? null : spec.UserName, Secret = secret,
            PrivacySecret = privacySecret, Purpose = spec.Purpose, SnmpAuth = spec.SnmpAuth, SnmpPriv = spec.SnmpPriv, KeyFile = spec.KeyFile,
            EnableSecret = enableSecret, RestrictTo = restrictTo,
        };
    }

    /// <summary>Prüfen und bauen in einem (ohne Gerätebindung): Fehlertext oder null.</summary>
    public static string? TryCreate(SavedCredential spec, SecureString password, SecureString? privacy, SecureString? enable,
        IReadOnlyCollection<CredentialProfile> existing, out CredentialProfile? profile)
    {
        profile = null;
        var problem = SecretProblem(spec.Kind, spec.Name, spec.UserName ?? "", password, privacy, existing)
                      ?? CollectorCatalog.ProfileProblem(Candidate(spec, password, null));
        if (problem is not null) return problem;
        profile = Build(spec, password, privacy, enable, null);
        return null;
    }

    private static SecureString? ReadOnlyCopy(SecureString? s)
    {
        if (s is null) return null;
        var copy = s.Copy();
        copy.MakeReadOnly();
        return copy;
    }
}
