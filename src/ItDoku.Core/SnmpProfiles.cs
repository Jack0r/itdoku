using System.Security;

namespace ItDoku.Core;

/// <summary>Prüfregeln für SNMP-Profile, an einer Stelle für Assistent, Befehlszeile und Katalog.</summary>
public static class SnmpProfiles
{
    /// <summary>RFC 3414: Aus kürzeren Passphrasen leitet ein Agent keinen Schlüssel ab (Net-SNMP lehnt sie ab).</summary>
    public const int MinPassphraseLength = 8;
    /// <summary>SnmpAdminString des USM-Benutzernamens: 1 bis 32 Zeichen.</summary>
    public const int MaxUserLength = 32;

    public const string PassphraseProblem = "SNMPv3-Passphrasen brauchen mindestens 8 Zeichen.";

    /// <summary>Namen für die Befehlszeile; Standard SHA-256 bzw. AES-128 (von den meisten aktuellen Geräten unterstützt).</summary>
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

    /// <summary>Fehlertext zu Benutzer und Verfahren eines SNMP-Profils oder null (Geheimnisse prüft <see cref="IsValidPassphrase"/>).</summary>
    public static string? Problem(CredentialProfile profile)
    {
        if (profile.Kind != CredentialKind.SnmpV3) return null;
        var user = profile.UserName ?? "";
        if (user.Length == 0) return "SNMPv3-Benutzer fehlt.";
        if (user.Length > MaxUserLength || user.Trim() != user || user.Any(c => c is < '!' or > '~' && c != ' '))
            return $"SNMPv3-Benutzer: 1 bis {MaxUserLength} Zeichen (Buchstaben, Ziffern, Satzzeichen), ohne Leerzeichen am Anfang oder Ende.";
        // Ohne Verschlüsselung gingen die gelesenen Daten (Konfiguration, Adressen) im Klartext über das Netz; dann lieber
        // offen v2c wählen, damit das Datenblatt das Risiko nennt.
        if (profile.SnmpAuth == SnmpAuthProtocol.None || profile.SnmpPriv == SnmpPrivProtocol.None)
            return "SNMPv3 nur mit Authentifizierung und Verschlüsselung (authPriv).";
        return null;
    }

    public static bool IsValidPassphrase(SecureString secret) => secret.Length >= MinPassphraseLength;
}
