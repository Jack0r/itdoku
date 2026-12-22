using System.Collections.Frozen;
using System.Net;
using System.Security;

namespace ItDoku.Core;

public enum CredentialKind
{
    /// <summary>Signed-in Windows account (Kerberos/Negotiate), no password in the app.</summary>
    CurrentUser,
    UserPassword,
    SnmpCommunity,
    SnmpV3,
    SshKey,
    ApiToken,
    /// <summary>
    /// Single API key without a user (FortiGate token, PAN-OS key, UniFi integration key). Only goes to listed devices of
    /// exactly one platform (purpose <see cref="CredentialPurpose.Firewall"/> or <see cref="CredentialPurpose.Wlan"/>), in the
    /// header over HTTPS.
    /// </summary>
    ApiKey,
}

/// <summary>
/// What a profile is meant for. A BMC account such as "root" should not be rejected on Windows servers (that disables it for
/// the whole run and therefore also for the BMCs), a Windows account not on BMCs.
/// </summary>
public enum CredentialPurpose
{
    /// <summary>Try everywhere the kind fits (previous behavior).</summary>
    All,
    /// <summary>Windows servers, Active Directory, Veeam.</summary>
    Windows,
    /// <summary>Management boards (Redfish).</summary>
    Bmc,
    /// <summary>Virtualization: vCenter and ESXi; Proxmox API tokens always have this purpose.</summary>
    Virtualization,
    /// <summary>
    /// Linux via SSH. Profiles for "all systems" deliberately do not go to SSH: otherwise the Windows password would go to
    /// every computer with an open port 22.
    /// </summary>
    Linux,
    /// <summary>
    /// Switches and routers via SSH CLI. As with Linux, profiles for "all systems" do not go here; a Linux profile does not
    /// either (a switch should not see the Linux password and vice versa).
    /// </summary>
    Network,
    /// <summary>
    /// Storage systems via SSH CLI (MSA, PowerVault ME, Nimble, ETERNUS) and via API (NetApp ONTAP, listed systems only); like
    /// Linux and network only explicitly. One purpose for both ways: on the system it is usually the same account.
    /// </summary>
    Storage,
    /// <summary>
    /// Firewalls via their API (FortiGate, Palo Alto, Sophos), only to listed devices. Profiles for "all systems" do not go
    /// here: a Windows password has no business at the firewall.
    /// </summary>
    Firewall,
    /// <summary>
    /// WLAN controllers via their API (UniFi, others later), only to listed controllers; like firewalls never with profiles for
    /// "all systems". Deliberately at the end: saved profiles carry the numeric value.
    /// </summary>
    Wlan,
}

public static class CredentialPurposes
{
    public static IReadOnlyList<CredentialPurpose> Values { get; } =
        [CredentialPurpose.All, CredentialPurpose.Windows, CredentialPurpose.Bmc, CredentialPurpose.Virtualization, CredentialPurpose.Linux, CredentialPurpose.Network, CredentialPurpose.Storage, CredentialPurpose.Firewall, CredentialPurpose.Wlan];

    public static string Label(CredentialPurpose purpose) => purpose switch
    {
        CredentialPurpose.Windows => Tr("Windows only (servers, AD, Veeam)"),
        CredentialPurpose.Bmc => Tr("Management boards only (BMC)"),
        // Not Proxmox: only API tokens go there, a separate profile type.
        CredentialPurpose.Virtualization => Tr("Virtualization only (vCenter, ESXi)"),
        CredentialPurpose.Linux => Tr("Linux only (SSH)"),
        CredentialPurpose.Network => Tr("Network devices only (SSH)"),
        CredentialPurpose.Storage => Tr("Storage systems only (SSH, API)"),
        CredentialPurpose.Firewall => Tr("Firewalls only (API)"),
        CredentialPurpose.Wlan => Tr("WLAN controllers only (API)"),
        CredentialPurpose.All => Tr("All systems except SSH, firewalls and WLAN controllers"),
        _ => throw new ArgumentOutOfRangeException(nameof(purpose), purpose, Tr("Purpose without text")),
    };

    /// <summary>Short names for the command line: all, windows, bmc, virtualization, linux, network, storage, firewall,
    /// wlan.</summary>
    public static CredentialPurpose? Parse(string? text) => text?.Trim().ToLowerInvariant() switch
    {
        null or "" or "all" => CredentialPurpose.All,
        "windows" => CredentialPurpose.Windows,
        "bmc" => CredentialPurpose.Bmc,
        "virtualization" or "vsphere" => CredentialPurpose.Virtualization,
        "linux" or "ssh" => CredentialPurpose.Linux,
        "network" => CredentialPurpose.Network,
        "storage" => CredentialPurpose.Storage,
        "firewall" => CredentialPurpose.Firewall,
        "wlan" => CredentialPurpose.Wlan,
        _ => null,
    };
}

/// <summary>
/// Proxmox API token (<see cref="CredentialKind.ApiToken"/>): token ID "user@realm!name" as user, the UUID as secret.
/// The check lives here because wizard, command line and transport layer need the same rule: whatever passes here ends up
/// unchanged in an HTTP header.
/// </summary>
public static partial class ProxmoxTokens
{
    public const string Example = "itdoku@pve!doku";

    /// <summary>Error text or null.</summary>
    public static string? IdProblem(string? tokenId) => tokenId is not null && IdPattern().IsMatch(tokenId)
        ? null
        : Tr($"Enter the token ID as user@realm!tokenname (e.g. {Example}).");

    /// <summary>Proxmox generates the secret as a UUID; anything else is a copy error (or an attempt to inject
    /// headers).</summary>
    public static bool IsValidSecret(string? secret) => secret is { Length: 36 } && Guid.TryParseExact(secret, "D", out _);

    /// <summary>Like <see cref="IsValidSecret(string?)"/> for input from wizard and command line.</summary>
    public static bool IsValidSecret(SecureString? secret) =>
        secret is { Length: 36 } && IsValidSecret(new NetworkCredential("", secret).Password);

    /// <summary>
    /// The same token ID twice is an input error (the second secret would only be rejected once more). Proxmox is
    /// case-sensitive, hence an exact comparison.
    /// </summary>
    public static string? DuplicateProblem(IEnumerable<string?> existingIds, string tokenId) =>
        existingIds.Any(id => string.Equals(id, tokenId, StringComparison.Ordinal)) ? Tr($"The token ID {tokenId} is already entered.") : null;

    public static string SecretProblem => Tr("The token secret is a UUID (36 characters, e.g. 01234567-89ab-cdef-0123-456789abcdef).");

    // Like pve-access-control (Auth/Plugin.pm): user without spaces, ":" and "/" (an @ is allowed, e.g. for AD realms
    // "max@example.com@ad"; the realm follows the last @), here additionally only printable ASCII without the header's
    // separators; realm and token name: a letter, then letters, digits, . - _. \z instead of $: $ would allow a \n at the end.
    [System.Text.RegularExpressions.GeneratedRegex(@"\A(?=[!-~]+\z)[^:/=,;""!]{1,64}@[A-Za-z][A-Za-z0-9.\-_]{1,31}![A-Za-z][A-Za-z0-9.\-_]{1,63}\z")]
    private static partial System.Text.RegularExpressions.Regex IdPattern();
}

public enum SnmpAuthProtocol { None, Md5, Sha1, Sha256, Sha384, Sha512 }
public enum SnmpPrivProtocol { None, Des, Aes128, Aes192, Aes256 }

/// <summary>
/// A credential profile. Secrets are only held in memory (SecureString) and are never saved or logged. If a logon fails, the
/// profile is disabled for the rest of the run so that a typo does not lock an account at the customer.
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
    /// <summary>Password, community, token, SNMPv3 auth passphrase or passphrase of the SSH key.</summary>
    public SecureString? Secret { get; init; }
    /// <summary>SNMPv3: privacy passphrase.</summary>
    public SecureString? PrivacySecret { get; init; }
    public SnmpAuthProtocol SnmpAuth { get; init; } = SnmpAuthProtocol.None;
    public SnmpPrivProtocol SnmpPriv { get; init; } = SnmpPrivProtocol.None;
    /// <summary>SSH: path to the private key file.</summary>
    public string? KeyFile { get; init; }
    /// <summary>Network devices: optional enable password (Cisco IOS), only with purpose <see
    /// cref="CredentialPurpose.Network"/>.</summary>
    public SecureString? EnableSecret { get; init; }

    /// <summary>
    /// Only to these addresses (devices marked in the wizard); null = to all matching targets as before. Only restricts: kind,
    /// purpose and all other rules apply in addition. Immutable because running queries read the profile while the user
    /// interface stays usable. Addresses without whitespace, case-insensitive (like DeviceList.SameAddress).
    /// The address of the target is compared. Windows, AD and Veeam, however, connect via its DNS name (Target.ConnectName,
    /// from the reverse lookup of discovery, only if Windows resolves the name to exactly this one address; see DnsNames).
    /// </summary>
    public IReadOnlySet<string>? RestrictTo
    {
        get => _restrictTo;
        init => _restrictTo = value?.Select(a => a.Trim()).Where(a => a.Length > 0).ToFrozenSet(StringComparer.OrdinalIgnoreCase);
    }

    private readonly FrozenSet<string>? _restrictTo;

    /// <summary>Whether the profile may go to this address (without restriction always).</summary>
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

    /// <summary>Plain text only immediately before handing over to a library that does not know SecureString.</summary>
    public string RevealSecret() => Secret is null ? "" : new NetworkCredential("", Secret).Password;

    public string RevealPrivacySecret() => PrivacySecret is null ? "" : new NetworkCredential("", PrivacySecret).Password;

    public bool HasEnableSecret => EnableSecret is { Length: > 0 };

    public string RevealEnableSecret() => EnableSecret is null ? "" : new NetworkCredential("", EnableSecret).Password;

    /// <summary>Releases all secrets of the profile (password, SNMP privacy, enable).</summary>
    public void DisposeSecrets()
    {
        Secret?.Dispose();
        PrivacySecret?.Dispose();
        EnableSecret?.Dispose();
    }

    /// <summary>Whether a secret equals a text (e.g. a community that was typed in as the profile name).</summary>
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
/// Logon rejected: the profile is disabled, no further attempts.
/// <see cref="AccessDenied"/>: logon valid, but no permissions on this system (Win32 code 5). This does not count as a failed
/// attempt at the domain controller; the runner then only disables a profile that is not yet confirmed.
/// <see cref="TargetOnly"/>: rejected by a device with its own account management (e.g. BMC). The profile counts as wrong only
/// there; the runner tries the next one there and keeps it usable for the other targets.
/// </summary>
public sealed class AuthenticationFailedException(string message, Exception? inner = null, bool accessDenied = false, bool targetOnly = false)
    : Exception(message, inner)
{
    public bool AccessDenied { get; } = accessDenied;
    public bool TargetOnly { get; } = targetOnly;
}

/// <summary>
/// The profile does not fit this target without having been rejected (e.g. API key on a controller without that API, account
/// with two-factor authentication). Not a logon error: the runner tries the next profile there, without a counter and without
/// disabling.
/// </summary>
public sealed class ProfileNotSuitableException(string message) : Exception(message);

/// <summary>A modifying action was blocked (read-only enforcement).</summary>
public sealed class ReadOnlyViolationException(string message) : Exception(message);

/// <summary>
/// TLS certificate or SSH host key of a target differs from the saved one (possible man in the middle). The connection broke
/// off before the logon, credentials were not sent. Deliberately not an IOException: collectors often catch those per section
/// and carry on; this exception should pass through to the runner (no further profile on this target, profile not disabled).
/// </summary>
public sealed class IdentityChangedException(string message) : Exception(message);

public static class ExceptionExtensions
{
    /// <summary>The innermost exception (actual cause behind HttpRequestException, AggregateException etc.).</summary>
    public static Exception Innermost(this Exception ex)
    {
        while (ex.InnerException is not null) ex = ex.InnerException;
        return ex;
    }

    /// <summary>
    /// No connection was established (port closed, device off, timeout). Here and not in the collectors: they must not know any
    /// network types (architecture test), not the exceptions either.
    /// </summary>
    public static bool IsConnectionFailure(this Exception ex) => ex.Innermost() is System.Net.Sockets.SocketException or TimeoutException;
}
