using System.Text.RegularExpressions;
using ItDoku.Core;

namespace ItDoku.Transports.Ldap;

/// <summary>
/// Prüft LDAP-Suchen, bevor sie den Rechner verlassen. Collectors lesen nur Struktur und Statistik;
/// Geheimnisse im Verzeichnis (Kennwort-Hashes, LAPS-Kennwörter, BitLocker-Schlüssel, gMSA-Kennwörter)
/// dürfen weder angefordert noch über einen Suchfilter erraten werden.
/// </summary>
internal static partial class LdapPolicy
{
    /// <summary>
    /// Attribute mit Geheimnissen (lDAPDisplayName, ohne Rücksicht auf Groß-/Kleinschreibung).
    /// Ablaufzeiten wie ms-Mcs-AdmPwdExpirationTime sind kein Geheimnis und bleiben lesbar.
    /// </summary>
    private static readonly HashSet<string> SecretAttributes = new(StringComparer.OrdinalIgnoreCase)
    {
        // Kennwörter und Hashes
        "unicodePwd", "userPassword", "unixUserPassword", "dBCSPwd", "ntPwdHistory", "lmPwdHistory",
        "supplementalCredentials", "msSFU30Password", "orclCommonAttribute", "msDS-ExecuteScriptPassword",
        // Schlüssel zur Kennwortverschlüsselung im Domänenobjekt; Samba-Schemaerweiterung aus Migrationen
        "pekList", "sambaNTPassword", "sambaLMPassword", "sambaPasswordHistory",
        // LAPS (alt und Windows LAPS); die verschlüsselten Varianten über das Präfix unten
        "ms-Mcs-AdmPwd", "msLAPS-Password",
        // Gruppenverwaltete Dienstkonten und ihr Stammschlüssel
        "msDS-ManagedPassword", "msKds-RootKeyData",
        // Windows Hello / Schlüsselvertrauensstellung (Shadow Credentials)
        "msDS-KeyCredentialLink",
        // Zertifikats-Roaming und DPAPI (msPKIRoamingTimeStamp ist selbst kein Geheimnis, gehört aber zur
        // Roaming-Gruppe und wird nie gebraucht: lieber mit sperren)
        "msPKIAccountCredentials", "msPKIDPAPIMasterKeys", "msPKIRoamingTimeStamp", "msPKI-CredentialRoamingTokens", "userPKCS12",
        // LSA-Geheimnisse (z. B. DPAPI-Sicherungsschlüssel) und Vertrauensstellungs-Kennwörter
        "currentValue", "priorValue", "trustAuthIncoming", "trustAuthOutgoing", "initialAuthIncoming", "initialAuthOutgoing",
    };

    /// <summary>Ganze Attributfamilien: BitLocker-Wiederherstellung, TPM-Besitzer, verschlüsselte LAPS-Kennwörter.</summary>
    private static readonly string[] SecretPrefixes = ["msFVE-", "msTPM-", "msLAPS-Encrypted"];

    /// <summary>
    /// Objektklassen, die nur Geheimnisse tragen; ihre gezielte Suche ist gesperrt. objectClass nennt den
    /// lDAPDisplayName, objectCategory den Schema-CN ("CN=ms-FVE-RecoveryInformation,…"): beide Formen.
    /// Das erschwert nur, verhindert nicht: Platzhalter oder eine Unterbaumsuche unter einem Computer finden
    /// solche Objekte trotzdem. Preisgegeben würden dabei nur DN und Existenz; die Attribute bleiben gesperrt.
    /// </summary>
    private static readonly string[] SecretClasses =
    [
        "msFVE-RecoveryInformation", "ms-FVE-RecoveryInformation",
        "msTPM-InformationObject", "ms-TPM-Information-Object",
        "msKds-ProvRootKey", "ms-Kds-Prov-RootKey",
    ];

    // lDAPDisplayName: beginnt mit einem Buchstaben. Damit sind OID-Schreibweisen ("1.2.840.113556.1.4.90"
    // ist unicodePwd), "*", "+", "1.1" und Optionen wie ";binary" ausgeschlossen.
    [GeneratedRegex(@"^[A-Za-z][A-Za-z0-9-]{0,127}$", RegexOptions.CultureInvariant)]
    private static partial Regex AttributeName();

    // Regel einer erweiterten Suche (z. B. 1.2.840.113556.1.4.803 für Bit-Und): OID oder Name.
    [GeneratedRegex(@"^([0-9]+(\.[0-9]+)*|[A-Za-z][A-Za-z0-9-]*)$", RegexOptions.CultureInvariant)]
    private static partial Regex MatchingRule();

    private const int MaxFilterLength = 4096;
    private const int MaxDepth = 32;

    public static bool IsSecret(string attribute)
    {
        // Rückgaben können Optionen tragen ("member;range=0-1499"); maßgeblich ist der Name davor.
        var name = attribute.Split(';', 2)[0].Trim();
        return SecretAttributes.Contains(name)
               || SecretPrefixes.Any(p => name.StartsWith(p, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>Prüft eine Suche vollständig; wirft bei jedem Verstoß.</summary>
    public static void ValidateSearch(string baseDn, string filter, IReadOnlyList<string> attributes)
    {
        if (baseDn.Any(char.IsControl))
            throw new ReadOnlyViolationException("LDAP: Steuerzeichen im Suchpfad.");
        ValidateAttributes(attributes);
        ValidateFilter(filter);
    }

    public static void ValidateAttributes(IReadOnlyList<string> attributes)
    {
        // Ohne Liste liefert der Server alle Attribute, auch künftige oder unerwartet lesbare Geheimnisse.
        if (attributes.Count == 0)
            throw new ReadOnlyViolationException("LDAP: Attribute müssen einzeln angegeben werden.");
        foreach (var a in attributes)
        {
            if (a is null || !AttributeName().IsMatch(a))
                throw new ReadOnlyViolationException($"LDAP: Attributname \"{a}\" ist nicht zulässig (nur Namen, keine OIDs, Platzhalter oder Optionen).");
            if (IsSecret(a))
                throw new ReadOnlyViolationException($"LDAP: Attribut {a} ist gesperrt: dort liegen Geheimnisse.");
        }
    }

    /// <summary>
    /// Zerlegt den Filter nach RFC 4515 und prüft jedes darin verwendete Attribut. Sonst ließe sich ein
    /// gesperrter Wert über Ja/Nein-Antworten erraten, z. B. (ms-Mcs-AdmPwd=a*), (ms-Mcs-AdmPwd=b*) …
    /// </summary>
    public static void ValidateFilter(string filter)
    {
        if (string.IsNullOrEmpty(filter) || filter.Length > MaxFilterLength)
            throw new ReadOnlyViolationException("LDAP: Suchfilter fehlt oder ist zu lang.");
        var pos = 0;
        ParseFilter(filter, ref pos, 0);
        if (pos != filter.Length)
            throw Invalid(filter, "Zeichen nach dem Filterende");
    }

    private static void ParseFilter(string f, ref int pos, int depth)
    {
        if (depth > MaxDepth) throw Invalid(f, "zu tief verschachtelt");
        Expect(f, ref pos, '(');
        if (pos >= f.Length) throw Invalid(f, "unvollständig");
        switch (f[pos])
        {
            case '&' or '|':
                pos++;
                var count = 0;
                while (pos < f.Length && f[pos] == '(')
                {
                    ParseFilter(f, ref pos, depth + 1);
                    count++;
                }
                if (count == 0) throw Invalid(f, "leere Verknüpfung");
                break;
            case '!':
                pos++;
                ParseFilter(f, ref pos, depth + 1);
                break;
            default:
                ParseItem(f, ref pos);
                break;
        }
        Expect(f, ref pos, ')');
    }

    private static void ParseItem(string f, ref int pos)
    {
        var start = pos;
        while (pos < f.Length && f[pos] != ')' && f[pos] != '(') pos++;
        if (pos >= f.Length || f[pos] != ')') throw Invalid(f, "Klammer im Wert nicht maskiert");
        var item = f[start..pos];

        // Attribut steht vor dem ersten Operatorzeichen; bei erweiterter Suche folgen ":dn" und ":Regel".
        var opIndex = item.IndexOfAny(['=', '~', '<', '>', ':']);
        if (opIndex <= 0) throw Invalid(f, "Attribut fehlt");
        var attribute = item[..opIndex];
        string value;
        if (item[opIndex] == ':')
        {
            var assign = item.IndexOf(":=", opIndex, StringComparison.Ordinal);
            if (assign < 0) throw Invalid(f, "erweiterte Suche ohne :=");
            foreach (var part in item[(opIndex + 1)..assign].Split(':'))
                if (!part.Equals("dn", StringComparison.OrdinalIgnoreCase) && !MatchingRule().IsMatch(part))
                    throw Invalid(f, $"Regel \"{part}\" unzulässig");
            value = item[(assign + 2)..];
        }
        else
        {
            var op = item[opIndex] == '=' ? 1 : 2;
            if (op == 2 && (opIndex + 1 >= item.Length || item[opIndex + 1] != '='))
                throw Invalid(f, "unbekannter Vergleich");
            value = item[(opIndex + op)..];
        }

        if (!AttributeName().IsMatch(attribute))
            throw new ReadOnlyViolationException($"LDAP: Attribut \"{attribute}\" im Suchfilter ist nicht zulässig.");
        if (IsSecret(attribute))
            throw new ReadOnlyViolationException($"LDAP: Attribut {attribute} ist gesperrt, auch im Suchfilter.");
        // ANR durchsucht eine vom Schema bestimmte, vom Kunden erweiterbare Attributmenge: nicht prüfbar, nicht gebraucht.
        if (attribute.Equals("anr", StringComparison.OrdinalIgnoreCase))
            throw new ReadOnlyViolationException("LDAP: Mehrdeutige Namenssuche (anr) ist gesperrt.");
        var plain = Unescape(f, value);
        if ((attribute.Equals("objectClass", StringComparison.OrdinalIgnoreCase) || attribute.Equals("objectCategory", StringComparison.OrdinalIgnoreCase))
            && SecretClasses.Any(c => plain.Contains(c, StringComparison.OrdinalIgnoreCase)))
            throw new ReadOnlyViolationException($"LDAP: Suche nach {plain} ist gesperrt: diese Objekte tragen Geheimnisse.");
    }

    /// <summary>Werte dürfen nur \XX-Maskierungen enthalten; alles andere legt der Server womöglich anders aus.</summary>
    private static string Unescape(string f, string value)
    {
        var chars = new List<char>(value.Length);
        for (var i = 0; i < value.Length; i++)
        {
            var c = value[i];
            if (c == '\0' || char.IsControl(c)) throw Invalid(f, "Steuerzeichen");
            if (c != '\\')
            {
                chars.Add(c);
                continue;
            }
            if (i + 2 >= value.Length || !Uri.IsHexDigit(value[i + 1]) || !Uri.IsHexDigit(value[i + 2]))
                throw Invalid(f, "ungültige Maskierung");
            chars.Add((char)Convert.ToByte(value.Substring(i + 1, 2), 16));
            i += 2;
        }
        return new string(chars.ToArray());
    }

    private static void Expect(string f, ref int pos, char c)
    {
        if (pos >= f.Length || f[pos] != c) throw Invalid(f, $"'{c}' erwartet");
        pos++;
    }

    private static ReadOnlyViolationException Invalid(string filter, string reason) =>
        new($"LDAP: Suchfilter ungültig ({reason}): {filter}");
}
