using System.Security;
using ItDoku.Core;
using ItDoku.Core.Model;

namespace ItDoku.Collectors.Engine;

/// <summary>
/// Builds a credential profile from details without a secret (form, customer profile, vault) and the secrets. One place for
/// wizard and command line: required fields, secret rules per kind and duplicate names apply the same everywhere.
/// </summary>
public static class CredentialFactory
{
    /// <summary>Required fields and secrets per kind; user, purpose and key file are checked afterwards by the
    /// catalog.</summary>
    /// <param name="existing">Profiles already present in this run (duplicate names, duplicate Proxmox tokens).</param>
    public static string? SecretProblem(CredentialKind kind, string name, string user, SecureString password, SecureString? privacy,
        IReadOnlyCollection<CredentialProfile> existing)
    {
        var duplicateName = existing.Any(c => string.Equals(c.Name, name, StringComparison.OrdinalIgnoreCase))
            ? Tr($"A profile '{name}' already exists.{(kind == CredentialKind.SnmpCommunity ? Tr(" Enter a profile name.") : "")}")
            : null;
        switch (kind)
        {
            case CredentialKind.ApiToken:
                return user.Length == 0 ? Tr($"Token ID is missing (e.g. {ProxmoxTokens.Example}).")
                    : password.Length == 0 ? Tr("Secret is missing.")
                    : !ProxmoxTokens.IsValidSecret(password) ? ProxmoxTokens.SecretProblem
                    : duplicateName
                    ?? ProxmoxTokens.DuplicateProblem(existing.Where(c => c.Kind == CredentialKind.ApiToken).Select(c => c.UserName), user);
            case CredentialKind.SnmpV3:
                return user.Length == 0 ? Tr("SNMPv3 user is missing.")
                    : password.Length == 0 ? Tr("Auth passphrase is missing.")
                    : privacy is null || privacy.Length == 0 ? Tr("Privacy passphrase is missing.")
                    : !SnmpProfiles.IsValidPassphrase(password) || !SnmpProfiles.IsValidPassphrase(privacy) ? SnmpProfiles.PassphraseProblem
                    : duplicateName;
            case CredentialKind.SshKey:
                // The passphrase may be empty (key without passphrase); file and purpose are checked by the catalog.
                return user.Length == 0 ? Tr("SSH user is missing.") : duplicateName;
            case CredentialKind.ApiKey:
                return password.Length == 0 ? Tr("API key is missing.")
                    : duplicateName is not null ? Tr($"{duplicateName} Enter a profile name.")
                    : null;
            case CredentialKind.SnmpCommunity:
                return password.Length == 0 ? Tr("Community is missing.")
                    // The profile name appears in log, raw data and document.
                    : CredentialProfile.SecretEquals(password, name) ? Tr("The profile name is the same as the community. Choose a "
                                                                         + "different name.")
                    : duplicateName;
            default:
                return user.Length == 0 ? Tr("User name is missing (e.g. COMPANY\\admin or admin@company.local).")
                    : password.Length == 0 ? Tr("Password is missing.")
                    : duplicateName;
        }
    }

    /// <summary>
    /// Profile for the check by the catalog, without secrets of its own: only for firewalls and Wi-Fi controllers does the
    /// catalog also check key or password (as on connecting); for that, <paramref name="password"/> is only borrowed, not
    /// copied.
    /// </summary>
    public static CredentialProfile Candidate(SavedCredential spec, SecureString password, IReadOnlySet<string>? restrictTo) => new()
    {
        Name = spec.Name, Kind = spec.Kind, UserName = string.IsNullOrEmpty(spec.UserName) ? null : spec.UserName, Purpose = spec.Purpose,
        KeyFile = spec.KeyFile, SnmpAuth = spec.SnmpAuth, SnmpPriv = spec.SnmpPriv,
        Secret = spec.Purpose is CredentialPurpose.Firewall or CredentialPurpose.Wlan ? password : null,
        RestrictTo = restrictTo,
    };

    /// <summary>
    /// The finished profile with its own read-only copies of the secrets; the passed ones are released by the caller.
    /// The enable password only for network devices, the privacy passphrase only for SNMPv3.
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

    /// <summary>Check and build in one (without device binding): error text or null.</summary>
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
