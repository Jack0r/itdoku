using System.Text;
using System.Text.RegularExpressions;

namespace ItDoku.Collectors.NetCli;

/// <summary>
/// Redacts secrets in a device configuration before it is stored anywhere. Principle: rather too much than too little. Rules
/// for all vendors together (a Comware line never looks harmless on Cisco):
/// - after a secret keyword (password, secret, key, community, cipher, hash …) the rest of the line is redacted, including
/// reversible Cisco type 7 passwords and hashes,
/// - certificates, keys and Comware public-key blocks spanning several lines entirely,
/// - independently of that, every word that looks like a hash ($1$, $9$, $h$6$ …), a long Base64 or hex value.
/// The unredacted configuration never leaves memory.
/// </summary>
internal static partial class ConfigRedactor
{
    public const string Mark = "<redacted>";

    /// <summary>Words followed by a secret. Whole words; "-" and "_" before them count as separators (message-digest-key, EEM
    /// "_password").</summary>
    [GeneratedRegex(@"(?<![A-Za-z0-9])(password|passwd|passphrase|secret|secrets|key|key-string|key-hash|community|community-map|psk|pre-shared-key|pre-shared|wpa-psk|wpa-passphrase|cipher|ciphertext|simple|hash|md5|sha|sha1|sha256|sha384|sha512|sha-1|sha-256|sha-512|auth|priv|auth-key|authentication-key|authentication-mode|privacy-mode|encrypted|encrypted-password|encrypted-key|plaintext|private|auth-pass|priv-pass|securityname|shared-secret|local-password|token|authorized-key|public-key|credentials?|keystring|irreversible-cipher|pwd|[a-zäöü]*kennwort|[a-zäöü]*passwort|geheimnis|schlüssel)(?=\s|$)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SecretWord();

    /// <summary>In descriptions also with a separator ("Password: X", "PSK=X"). Only words that hardly mean anything else.</summary>
    [GeneratedRegex(@"(?<![A-Za-z0-9])(?:[a-zäöü]*(?:password|passphrase|kennwort|passwort)|passwd|pwd|psk|secret|geheimnis|schlüssel)\s*[:=]\s*(?=\S)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SecretWithSeparator();

    /// <summary>Hash formats: $1$, $5$, $6$, $8$, $9$ (Cisco), $h$6$, $c$3$ (Comware), *ABC… (MySQL-like).</summary>
    [GeneratedRegex(@"(?:^|[\s""'])(\$[0-9a-z]{1,2}\$[^\s""']*)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex HashToken();

    /// <summary>Long Base64 values (24 characters or more) or hex values (16 characters or more) as a whole word.</summary>
    [GeneratedRegex(@"(?<![\w+/=.:-])(?:[A-Za-z0-9+/]{24,}={0,2}|[0-9A-Fa-f]{16,})(?![\w+/=.:-])", RegexOptions.CultureInvariant)]
    private static partial Regex OpaqueToken();

    /// <summary>
    /// Names that only look like Base64: letters, then digits with "/" (FortyGigabitEthernet1/0/1, CoreSwitchNorth01).
    /// A random Base64 value also has digits in between letters and almost never consists of letters only.
    /// </summary>
    [GeneratedRegex(@"^(?:[A-Za-z][A-Za-z-]*[0-9/.:]*|[A-Za-z]+)$", RegexOptions.CultureInvariant)]
    private static partial Regex NameLike();

    /// <summary>FHRP/NHRP passwords in plain text: "standby 1 authentication X", "vrrp 2 authentication text X", "ip nhrp
    /// authentication X".</summary>
    [GeneratedRegex(@"^(\s*(?:(?:standby|vrrp|glbp)(?:\s+\d+)?|ip\s+nhrp)\s+authentication)\s+\S", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex FhrpAuthentication();

    /// <summary>Credentials in URLs (archive path, boot system, copy targets): "scp://user:PASSWORD@host".</summary>
    [GeneratedRegex(@"([a-z][a-z0-9+.-]*://[^/\s:@]+:)[^@\s]+@", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex UrlCredentials();

    /// <summary>Hex line of the Cisco certificate data ("  3082022B 30820194 …").</summary>
    [GeneratedRegex(@"^\s*[0-9A-Fa-f]{8}(?:\s|$)", RegexOptions.CultureInvariant)]
    private static partial Regex CiscoCertificateData();

    [GeneratedRegex(@"^\s*-----BEGIN [A-Z0-9 ]+-----", RegexOptions.CultureInvariant)]
    private static partial Regex PemBegin();

    [GeneratedRegex(@"^\s*-----END [A-Z0-9 ]+-----", RegexOptions.CultureInvariant)]
    private static partial Regex PemEnd();

    /// <summary>Cisco: "certificate [ca|self-signed] …" inside "crypto pki certificate chain", followed by hex up to
    /// "quit".</summary>
    [GeneratedRegex(@"^\s*certificate\s", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CiscoCertificate();

    [GeneratedRegex(@"^\s*quit\s*$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CiscoQuit();

    /// <summary>Comware/Huawei: "public-key-code begin" … "public-key-code end"; "peer-public-key …" up to "peer-public-key
    /// end".</summary>
    [GeneratedRegex(@"^\s*(public-key-code begin|peer-public-key\s)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ComwareKeyBegin();

    [GeneratedRegex(@"^\s*(public-key-code end|peer-public-key end)\s*$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ComwareKeyEnd();

    /// <summary>Redacts the configuration; returns the text and the number of redacted places.</summary>
    public static (string Text, int Count) Redact(string config)
    {
        var sb = new StringBuilder(config.Length);
        var count = 0;
        Func<string, bool>? blockEnd = null;
        var lines = config.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
        for (var i = 0; i < lines.Length; i++)
        {
            var line = lines[i].TrimEnd('\r');
            if (blockEnd is not null)
            {
                // Inside the block: take over only the end, not the content.
                if (blockEnd(line))
                {
                    sb.Append(line).Append('\n');
                    blockEnd = null;
                }
                continue;
            }
            if (PemBegin().IsMatch(line))
            {
                sb.Append(Indent(line)).Append(Mark).Append(Tr(" (certificate/key)\n"));
                count++;
                blockEnd = l => PemEnd().IsMatch(l);
                continue;
            }
            // Dell OS10 and Comware have "certificate NAME" without a data block and without "quit": a block only if hex data
            // follows.
            if (CiscoCertificate().IsMatch(line) && i + 1 < lines.Length && CiscoCertificateData().IsMatch(lines[i + 1]))
            {
                sb.Append(RedactLine(line, ref count)).Append('\n');
                sb.Append(Indent(line)).Append("  ").Append(Mark).Append(Tr(" (certificate)\n"));
                count++;
                blockEnd = l => CiscoQuit().IsMatch(l);
                continue;
            }
            if (ComwareKeyBegin().IsMatch(line) && !ComwareKeyEnd().IsMatch(line))
            {
                sb.Append(RedactLine(line, ref count)).Append('\n');
                sb.Append(Indent(line)).Append("  ").Append(Mark).Append(Tr(" (key)\n"));
                count++;
                blockEnd = l => ComwareKeyEnd().IsMatch(l);
                continue;
            }
            sb.Append(RedactLine(line, ref count)).Append('\n');
        }
        // An unclosed block is dropped entirely (rather too much).
        var text = sb.ToString();
        return (text.EndsWith("\n\n", StringComparison.Ordinal) ? text[..^1] : text, count);
    }

    /// <summary>"snmp-server host ADDRESS … COMMUNITY": the community (v1/v2c) is at the end there without a keyword.</summary>
    [GeneratedRegex(@"^(\s*snmp-server host\s+\S+)\s+\S", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SnmpHost();

    internal static string RedactLine(string line, ref int count)
    {
        var result = line;
        if (UrlCredentials().IsMatch(result))
        {
            result = UrlCredentials().Replace(result, "$1" + Mark + "@");
            count++;
        }
        if (FhrpAuthentication().Match(result) is { Success: true } fhrp)
        {
            result = fhrp.Groups[1].Value + " " + Mark;
            count++;
        }
        if (SnmpHost().Match(result) is { Success: true } host)
        {
            result = host.Groups[1].Value + " " + Mark;
            count++;
        }
        if (SecretWord().Match(result) is { Success: true } m && result[(m.Index + m.Length)..].Trim().Length > 0)
        {
            result = result[..(m.Index + m.Length)] + " " + Mark;
            count++;
        }
        if (SecretWithSeparator().Match(result) is { Success: true } s && !result.AsSpan(s.Index + s.Length).StartsWith(Mark))
        {
            result = result[..(s.Index + s.Length)] + Mark;
            count++;
        }
        var before = result;
        result = HashToken().Replace(result, h => h.Value[..(h.Value.Length - h.Groups[1].Length)] + Mark);
        result = OpaqueToken().Replace(result, t => NameLike().IsMatch(t.Value) && !t.Value.All(char.IsAsciiHexDigit) ? t.Value : Mark);
        if (!ReferenceEquals(before, result) && before != result) count++;
        return result;
    }

    private static string Indent(string line) => line[..(line.Length - line.TrimStart().Length)];
}
