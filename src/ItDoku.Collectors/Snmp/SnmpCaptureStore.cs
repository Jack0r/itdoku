using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Transports.Snmp;

namespace ItDoku.Collectors.Snmp;

/// <summary>What was captured from a device (unmasked, in memory only).</summary>
/// <param name="VendorTree">Result of the walk through the vendor subtree; null if it was not selected.</param>
internal sealed record CapturedDevice(string Key, string Target, string? HostName, IReadOnlyList<SnmpValue> Values, string? VendorTree);

/// <summary>
/// SNMP capture of a run. The devices are collected in memory and masked together and written only at the end of the run (<see
/// cref="WriteAll"/>): only this way does masking know all names and addresses, and unmasked values never reach the disk. If
/// the program aborts, there is no capture.
/// </summary>
public sealed class SnmpCaptureStore
{
    public const string FolderName = "capture";

    private readonly ConcurrentDictionary<string, CapturedDevice> _devices = new(StringComparer.Ordinal);
    private readonly byte[] _key;
    private readonly IReadOnlyList<CredentialProfile> _profiles;
    private readonly string? _customer;

    /// <param name="profiles">Credentials of the run: values that contain a secret from them are dropped; user names are
    /// replaced. Fetched in plain text only when writing.</param>
    /// <param name="customer">Customer name of the project, replaced everywhere.</param>
    public SnmpCaptureStore(SnmpCaptureMode mode, string directory, IReadOnlyList<CredentialProfile> profiles, string? customer)
        : this(mode, directory, profiles, customer, RandomNumberGenerator.GetBytes(32))
    {
    }

    /// <param name="key">Tests only: fixed key. Otherwise random per run and not stored anywhere.</param>
    internal SnmpCaptureStore(SnmpCaptureMode mode, string directory, IReadOnlyList<CredentialProfile> profiles, string? customer, byte[] key)
    {
        if (mode == SnmpCaptureMode.Off) throw new ArgumentOutOfRangeException(nameof(mode));
        Mode = mode;
        Directory = directory;
        _profiles = profiles;
        _customer = customer;
        _key = key;
    }

    public SnmpCaptureMode Mode { get; }
    public string Directory { get; }
    public int Count => _devices.Count;

    /// <summary>Unmasked, for tests only (counter-check of the leak search).</summary>
    internal IReadOnlyCollection<CapturedDevice> Devices => _devices.Values.ToArray();

    /// <summary>A device that was read; if another job reads the same device again (discarded attempt), the newer one
    /// applies.</summary>
    internal void Commit(CapturedDevice device) => _devices[device.Key] = device;

    /// <summary>Masks all devices and writes one snmprec file per device and the overview capture.json.</summary>
    /// <returns>Number of devices written.</returns>
    public int WriteAll()
    {
        var devices = _devices.Values.OrderBy(d => d.Key, StringComparer.Ordinal).ToList();
        if (devices.Count == 0) return 0;
        // All secrets, not just those of the SNMP profiles: a password can also serve as a community.
        var masker = new SnmpMasker(_key, SnmpMasker.ProfileSerialColumns(),
            _profiles.SelectMany(p => new[] { p.RevealSecret(), p.RevealPrivacySecret() }).Where(s => s.Length > 0));
        if (_customer is { Length: > 0 }) masker.LearnCustomer(_customer);
        foreach (var user in _profiles.Select(p => p.UserName).OfType<string>()) masker.LearnUser(user);
        // Values with a secret are neither learned nor written.
        var kept = devices.ToDictionary(d => d.Key, d => d.Values.Where(v => !masker.ContainsSecret(v)).ToList());
        masker.ForgetSecrets();
        foreach (var d in devices) masker.Learn(kept[d.Key], d.Target, d.HostName);

        System.IO.Directory.CreateDirectory(Directory);
        var index = new JsonArray();
        var n = 0;
        foreach (var d in devices)
        {
            n++;
            var objectId = d.Values.FirstOrDefault(v => v.Oid == "1.3.6.1.2.1.1.2.0")?.Value;
            var vendor = SnmpVendors.FromObjectId(objectId);
            var file = $"{n:00}-{Slug(vendor)}.snmprec";
            var masked = kept[d.Key].Select(masker.Mask).ToList();
            var dropped = d.Values.Count - kept[d.Key].Count;
            File.WriteAllText(Path.Combine(Directory, file), Snmprec.Write(masked), new UTF8Encoding(false));
            index.Add(new JsonObject
            {
                ["file"] = file,
                ["address"] = masker.MaskTarget(d.Target),
                ["name"] = masked.FirstOrDefault(v => v.Oid == "1.3.6.1.2.1.1.5.0")?.Value,
                ["objectId"] = objectId,
                ["vendor"] = vendor,
                ["values"] = masked.Where(v => Snmprec.IsSupported(v.Type)).Select(v => v.Oid).Distinct(StringComparer.Ordinal).Count(),
                ["vendorTree"] = d.VendorTree,
            });
            if (dropped > 0) ((JsonObject)index[^1]!)["droppedWithCredentials"] = dropped;
        }
        var summary = new JsonObject
        {
            ["mode"] = Mode == SnmpCaptureMode.VendorTree ? Tr("values read and vendor tree") : Tr("values read"),
            ["note"] = Tr("Masked: IPv4 addresses (prefix-preserving, last octet and private ranges remain), MAC addresses "
                             + "(vendor part remains), device names, location, contact, port descriptions, serial numbers, e-mail "
                             + "addresses, customer name and user names; also in texts and in OID indexes of the standard tables. In "
                             + "indexes of vendor trees only addresses and MACs that also occur elsewhere in the run. Values "
                             + "containing a credential of the run are missing. Pseudonymized, not anonymous: anyone who knows the "
                             + "network can attribute a lot. Free text from vendor trees may contain further customer data: check "
                             + "before passing it on. Replay e.g. with snmpsim (file name = community)."),
            ["devices"] = index,
        };
        File.WriteAllText(Path.Combine(Directory, "capture.json"), summary.ToJsonString(new JsonSerializerOptions
            {
                WriteIndented = true,
                // Keep umlauts readable; the file is never embedded in HTML.
                Encoder = System.Text.Encodings.Web.JavaScriptEncoder.Create(System.Text.Unicode.UnicodeRanges.All),
            }),
            new UTF8Encoding(false));
        return devices.Count;
    }

    private static string Slug(string? vendor)
    {
        var s = new string((vendor ?? Tr("unknown")).ToLowerInvariant().Select(c => char.IsAsciiLetterOrDigit(c) ? c : '-').ToArray()).Trim('-');
        while (s.Contains("--", StringComparison.Ordinal)) s = s.Replace("--", "-", StringComparison.Ordinal);
        return s.Length == 0 ? Tr("unknown") : s;
    }
}
