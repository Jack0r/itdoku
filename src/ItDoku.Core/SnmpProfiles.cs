using System.Security;

namespace ItDoku.Core;

/// <summary>Validation rules for SNMP profiles, in one place for wizard, command line and catalog.</summary>
public static class SnmpProfiles
{
    /// <summary>RFC 3414: an agent derives no key from shorter passphrases (Net-SNMP rejects them).</summary>
    public const int MinPassphraseLength = 8;
    /// <summary>SnmpAdminString of the USM user name: 1 to 32 characters.</summary>
    public const int MaxUserLength = 32;

    public static string PassphraseProblem => Tr("SNMPv3 passphrases need at least 8 characters.");

    /// <summary>Names for the command line; default SHA-256 and AES-128 (supported by most current devices).</summary>
    public static IReadOnlyDictionary<string, SnmpAuthProtocol> AuthNames { get; } = new Dictionary<string, SnmpAuthProtocol>(StringComparer.OrdinalIgnoreCase)
    {
        ["sha256"] = SnmpAuthProtocol.Sha256, ["sha384"] = SnmpAuthProtocol.Sha384, ["sha512"] = SnmpAuthProtocol.Sha512,
        ["sha1"] = SnmpAuthProtocol.Sha1, ["md5"] = SnmpAuthProtocol.Md5,
    };

    public static IReadOnlyDictionary<string, SnmpPrivProtocol> PrivNames { get; } = new Dictionary<string, SnmpPrivProtocol>(StringComparer.OrdinalIgnoreCase)
    {
        ["aes128"] = SnmpPrivProtocol.Aes128, ["aes192"] = SnmpPrivProtocol.Aes192, ["aes256"] = SnmpPrivProtocol.Aes256, ["des"] = SnmpPrivProtocol.Des,
    };

    public const SnmpAuthProtocol DefaultAuth = SnmpAuthProtocol.Sha256;
    public const SnmpPrivProtocol DefaultPriv = SnmpPrivProtocol.Aes128;

    /// <summary>Error text on user and algorithms of an SNMP profile, or null (secrets are checked by <see
    /// cref="IsValidPassphrase"/>).</summary>
    public static string? Problem(CredentialProfile profile)
    {
        if (profile.Kind != CredentialKind.SnmpV3) return null;
        var user = profile.UserName ?? "";
        if (user.Length == 0) return Tr("SNMPv3 user is missing.");
        if (user.Length > MaxUserLength || user.Trim() != user || user.Any(c => c is < '!' or > '~' && c != ' '))
            return Tr($"SNMPv3 user: 1 to {MaxUserLength} characters (letters, digits, punctuation), without leading or trailing "
                      + $"spaces.");
        // Without encryption the data read (configuration, addresses) would go over the network in plain text; in that case
        // better choose v2c openly, so that the data sheet names the risk.
        if (profile.SnmpAuth == SnmpAuthProtocol.None || profile.SnmpPriv == SnmpPrivProtocol.None)
            return Tr("SNMPv3 only with authentication and encryption (authPriv).");
        return null;
    }

    public static bool IsValidPassphrase(SecureString secret) => secret.Length >= MinPassphraseLength;
}
