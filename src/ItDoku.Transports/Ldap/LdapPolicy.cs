using System.Text.RegularExpressions;
using ItDoku.Core;

namespace ItDoku.Transports.Ldap;

/// <summary>
/// Checks LDAP searches before they leave the computer. Collectors read only structure and statistics; secrets in the directory
/// (password hashes, LAPS passwords, BitLocker keys, gMSA passwords) must neither be requested nor guessed via a search filter.
/// </summary>
internal static partial class LdapPolicy
{
    /// <summary>
    /// Attributes with secrets (lDAPDisplayName, case-insensitive).
    /// Expiry times such as ms-Mcs-AdmPwdExpirationTime are not a secret and remain readable.
    /// </summary>
    private static readonly HashSet<string> SecretAttributes = new(StringComparer.OrdinalIgnoreCase)
    {
        // Passwords and hashes
        "unicodePwd", "userPassword", "unixUserPassword", "dBCSPwd", "ntPwdHistory", "lmPwdHistory",
        "supplementalCredentials", "msSFU30Password", "orclCommonAttribute", "msDS-ExecuteScriptPassword",
        // Password encryption key in the domain object; Samba schema extension from migrations
        "pekList", "sambaNTPassword", "sambaLMPassword", "sambaPasswordHistory",
        // LAPS (legacy and Windows LAPS); the encrypted variants via the prefix below
        "ms-Mcs-AdmPwd", "msLAPS-Password",
        // Group managed service accounts and their root key
        "msDS-ManagedPassword", "msKds-RootKeyData",
        // Windows Hello / key trust (shadow credentials)
        "msDS-KeyCredentialLink",
        // Certificate roaming and DPAPI (msPKIRoamingTimeStamp is itself not a secret but belongs to the roaming group and is
        // never needed: better block it too)
        "msPKIAccountCredentials", "msPKIDPAPIMasterKeys", "msPKIRoamingTimeStamp", "msPKI-CredentialRoamingTokens", "userPKCS12",
        // LSA secrets (e.g. DPAPI backup keys) and trust passwords
        "currentValue", "priorValue", "trustAuthIncoming", "trustAuthOutgoing", "initialAuthIncoming", "initialAuthOutgoing",
    };

    /// <summary>Whole attribute families: BitLocker recovery, TPM owner, encrypted LAPS passwords.</summary>
    private static readonly string[] SecretPrefixes = ["msFVE-", "msTPM-", "msLAPS-Encrypted"];

    /// <summary>
    /// Object classes that carry only secrets; a targeted search for them is blocked. objectClass names the lDAPDisplayName,
    /// objectCategory the schema CN ("CN=ms-FVE-RecoveryInformation,…"): both forms.
    /// This only makes it harder, it does not prevent it: wildcards or a subtree search below a computer still find such
    /// objects. Only DN and existence would be disclosed; the attributes stay blocked.
    /// </summary>
    private static readonly string[] SecretClasses =
    [
        "msFVE-RecoveryInformation", "ms-FVE-RecoveryInformation",
        "msTPM-InformationObject", "ms-TPM-Information-Object",
        "msKds-ProvRootKey", "ms-Kds-Prov-RootKey",
    ];

    // lDAPDisplayName: starts with a letter. This excludes OID notations ("1.2.840.113556.1.4.90" is unicodePwd), "*", "+",
    // "1.1" and options such as ";binary".
    [GeneratedRegex(@"^[A-Za-z][A-Za-z0-9-]{0,127}$", RegexOptions.CultureInvariant)]
    private static partial Regex AttributeName();

    // Rule of an extensible match search (e.g. 1.2.840.113556.1.4.803 for bitwise AND): OID or name.
    [GeneratedRegex(@"^([0-9]+(\.[0-9]+)*|[A-Za-z][A-Za-z0-9-]*)$", RegexOptions.CultureInvariant)]
    private static partial Regex MatchingRule();

    private const int MaxFilterLength = 4096;
    private const int MaxDepth = 32;

    public static bool IsSecret(string attribute)
    {
        // Returned attributes can carry options ("member;range=0-1499"); the name before them is what counts.
        var name = attribute.Split(';', 2)[0].Trim();
        return SecretAttributes.Contains(name)
               || SecretPrefixes.Any(p => name.StartsWith(p, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>Checks a search completely; throws on every violation.</summary>
    public static void ValidateSearch(string baseDn, string filter, IReadOnlyList<string> attributes)
    {
        if (baseDn.Any(char.IsControl))
            throw new ReadOnlyViolationException(Tr("LDAP: control characters in the search path."));
        ValidateAttributes(attributes);
        ValidateFilter(filter);
    }

    public static void ValidateAttributes(IReadOnlyList<string> attributes)
    {
        // Without a list the server returns all attributes, including future or unexpectedly readable secrets.
        if (attributes.Count == 0)
            throw new ReadOnlyViolationException(Tr("LDAP: attributes must be listed individually."));
        foreach (var a in attributes)
        {
            if (a is null || !AttributeName().IsMatch(a))
                throw new ReadOnlyViolationException(Tr($"LDAP: attribute name \"{a}\" is not permitted (names only, no OIDs, "
                                                        + $"wildcards or options)."));
            if (IsSecret(a))
                throw new ReadOnlyViolationException(Tr($"LDAP: attribute {a} is blocked: it holds secrets."));
        }
    }

    /// <summary>
    /// Parses the filter according to RFC 4515 and checks every attribute used in it. Otherwise a blocked value could be
    /// guessed via yes/no answers, e.g. (ms-Mcs-AdmPwd=a*), (ms-Mcs-AdmPwd=b*) …
    /// </summary>
    public static void ValidateFilter(string filter)
    {
        if (string.IsNullOrEmpty(filter) || filter.Length > MaxFilterLength)
            throw new ReadOnlyViolationException(Tr("LDAP: search filter is missing or too long."));
        var pos = 0;
        ParseFilter(filter, ref pos, 0);
        if (pos != filter.Length)
            throw Invalid(filter, Tr("characters after the end of the filter"));
    }

    private static void ParseFilter(string f, ref int pos, int depth)
    {
        if (depth > MaxDepth) throw Invalid(f, Tr("nested too deeply"));
        Expect(f, ref pos, '(');
        if (pos >= f.Length) throw Invalid(f, Tr("incomplete"));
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
                if (count == 0) throw Invalid(f, Tr("empty logical operator"));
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
        if (pos >= f.Length || f[pos] != ')') throw Invalid(f, Tr("parenthesis in value not escaped"));
        var item = f[start..pos];

        // The attribute stands before the first operator character; for extensible match ":dn" and ":rule" follow.
        var opIndex = item.IndexOfAny(['=', '~', '<', '>', ':']);
        if (opIndex <= 0) throw Invalid(f, Tr("attribute missing"));
        var attribute = item[..opIndex];
        string value;
        if (item[opIndex] == ':')
        {
            var assign = item.IndexOf(":=", opIndex, StringComparison.Ordinal);
            if (assign < 0) throw Invalid(f, Tr("extensible match without :="));
            foreach (var part in item[(opIndex + 1)..assign].Split(':'))
                if (!part.Equals("dn", StringComparison.OrdinalIgnoreCase) && !MatchingRule().IsMatch(part))
                    throw Invalid(f, Tr($"rule \"{part}\" not permitted"));
            value = item[(assign + 2)..];
        }
        else
        {
            var op = item[opIndex] == '=' ? 1 : 2;
            if (op == 2 && (opIndex + 1 >= item.Length || item[opIndex + 1] != '='))
                throw Invalid(f, Tr("unknown comparison"));
            value = item[(opIndex + op)..];
        }

        if (!AttributeName().IsMatch(attribute))
            throw new ReadOnlyViolationException(Tr($"LDAP: attribute \"{attribute}\" is not permitted in the search filter."));
        if (IsSecret(attribute))
            throw new ReadOnlyViolationException(Tr($"LDAP: attribute {attribute} is blocked, also in the search filter."));
        // ANR searches a set of attributes determined by the schema and extensible by the customer: not checkable, not needed.
        if (attribute.Equals("anr", StringComparison.OrdinalIgnoreCase))
            throw new ReadOnlyViolationException(Tr("LDAP: ambiguous name resolution (anr) is blocked."));
        var plain = Unescape(f, value);
        if ((attribute.Equals("objectClass", StringComparison.OrdinalIgnoreCase) || attribute.Equals("objectCategory", StringComparison.OrdinalIgnoreCase))
            && SecretClasses.Any(c => plain.Contains(c, StringComparison.OrdinalIgnoreCase)))
            throw new ReadOnlyViolationException(Tr($"LDAP: searching for {plain} is blocked: these objects hold secrets."));
    }

    /// <summary>Values may contain only \XX escapes; the server might interpret anything else differently.</summary>
    private static string Unescape(string f, string value)
    {
        var chars = new List<char>(value.Length);
        for (var i = 0; i < value.Length; i++)
        {
            var c = value[i];
            if (c == '\0' || char.IsControl(c)) throw Invalid(f, Tr("control character"));
            if (c != '\\')
            {
                chars.Add(c);
                continue;
            }
            if (i + 2 >= value.Length || !Uri.IsHexDigit(value[i + 1]) || !Uri.IsHexDigit(value[i + 2]))
                throw Invalid(f, Tr("invalid escape sequence"));
            chars.Add((char)Convert.ToByte(value.Substring(i + 1, 2), 16));
            i += 2;
        }
        return new string(chars.ToArray());
    }

    private static void Expect(string f, ref int pos, char c)
    {
        if (pos >= f.Length || f[pos] != c) throw Invalid(f, Tr($"'{c}' expected"));
        pos++;
    }

    private static ReadOnlyViolationException Invalid(string filter, string reason) =>
        new(Tr($"LDAP: invalid search filter ({reason}): {filter}"));
}
