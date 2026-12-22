using System.Globalization;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using ItDoku.Collectors.Engine;
using ItDoku.Transports.Windows;

namespace ItDoku.Collectors.Windows;

/// <summary>
/// Further Windows sections (stage 1a), all via CIM and registry read access.
/// Pure evaluation on <see cref="ICimReader"/> so that it can be tested with sample data.
/// </summary>
internal static class WindowsDetails
{
    private const string Cimv2 = @"root\cimv2";

    /// <summary>Time window for errors and critical events (PLAN.md, section 7).</summary>
    internal static readonly TimeSpan EventWindow = TimeSpan.FromDays(7);

    /// <summary>
    /// Maximum number of event groups (source + ID) in the report; the total count is always given.
    /// Limits raw data and document for systems that write the same error thousands of times.
    /// </summary>
    internal const int MaxEventGroups = 50;

    /// <summary>Protection against overfull stores (e.g. thousands of expired autoenrollment certificates).</summary>
    internal const int MaxCertificatesPerStore = 500;

    // ---------- Scheduled tasks ----------

    /// <summary>
    /// Custom scheduled tasks. Call parameters and descriptions are taken over unchanged (decision: no masking); they may
    /// contain passwords, which the document and data sheet point out.
    /// </summary>
    public static JsonArray ReadScheduledTasks(ICimReader cim)
    {
        var rows = cim.Query(@"root\Microsoft\Windows\TaskScheduler",
            "SELECT TaskName, TaskPath, State, Author, Description, Principal, Actions FROM MSFT_ScheduledTask");
        var result = new JsonArray();
        foreach (var row in rows.OrderBy(r => $"{r.GetValueOrDefault("TaskPath")}{r.GetValueOrDefault("TaskName")}", StringComparer.OrdinalIgnoreCase))
        {
            var path = row.GetValueOrDefault("TaskPath") as string ?? "";
            // Tasks of Windows itself (\Microsoft\…) are the same on every system and hide the custom ones.
            if (path.StartsWith(@"\Microsoft\", StringComparison.OrdinalIgnoreCase)) continue;
            var principal = row.GetValueOrDefault("Principal") as IReadOnlyDictionary<string, object?>;
            var actions = (row.GetValueOrDefault("Actions") as object?[] ?? [])
                .OfType<IReadOnlyDictionary<string, object?>>()
                .Select(a => (JsonNode?)new JsonObject
                {
                    ["execute"] = a.GetValueOrDefault("Execute") as string,
                    ["arguments"] = a.GetValueOrDefault("Arguments") as string,
                    ["workingDirectory"] = a.GetValueOrDefault("WorkingDirectory") as string,
                    // COM handler actions have no program, only a class ID.
                    ["classId"] = a.GetValueOrDefault("ClassId") as string,
                }).ToArray();
            result.Add(new JsonObject
            {
                ["path"] = path,
                ["name"] = row.GetValueOrDefault("TaskName") as string,
                ["state"] = JsonConvert.ToNode(row.GetValueOrDefault("State")),
                ["author"] = row.GetValueOrDefault("Author") as string,
                ["description"] = row.GetValueOrDefault("Description") as string,
                // Tasks can be assigned to a group instead of an account (e.g. "Users").
                ["user"] = principal?.GetValueOrDefault("UserId") as string ?? principal?.GetValueOrDefault("GroupId") as string,
                ["logonType"] = JsonConvert.ToNode(principal?.GetValueOrDefault("LogonType")),
                ["runLevel"] = JsonConvert.ToNode(principal?.GetValueOrDefault("RunLevel")),
                ["actions"] = new JsonArray(actions),
            });
        }
        return result;
    }

    // ---------- Certificates ----------

    /// <summary>Computer certificate stores that matter for services (TLS, RDP, IIS).</summary>
    internal static readonly string[] CertificateStores = ["MY", "WebHosting", "Remote Desktop"];

    /// <summary>
    /// Certificates from the registry (SystemCertificates). There is no WMI class for this; the registry holds a "blob" per
    /// certificate with the DER certificate, which is evaluated locally here.
    /// Private keys are not in the registry and are not read.
    /// </summary>
    public static JsonArray ReadCertificates(ICimReader cim)
    {
        var result = new JsonArray();
        foreach (var store in CertificateStores)
        {
            var root = $@"SOFTWARE\Microsoft\SystemCertificates\{store}\Certificates";
            var thumbs = CimRegistry.SubKeys(cim, root) ?? [];
            foreach (var thumb in thumbs.Take(MaxCertificatesPerStore))
            {
                JsonObject? entry;
                try
                {
                    var blob = CimRegistry.Binary(cim, $@"{root}\{thumb}", "Blob");
                    entry = blob is null ? null : DescribeCertificate(blob);
                }
                catch (Exception ex) when (!CollectContext.IsFatal(ex))
                {
                    // A broken entry should not hide the other certificates.
                    entry = null;
                }
                if (entry is null)
                {
                    result.Add(new JsonObject { ["store"] = store, ["thumbprint"] = thumb, ["error"] = Tr("cannot be evaluated") });
                    continue;
                }
                entry["store"] = store;
                result.Add(entry);
            }
            if (thumbs.Count > MaxCertificatesPerStore)
                result.Add(new JsonObject
                {
                    ["store"] = store,
                    ["error"] = Tr($"{thumbs.Count - MaxCertificatesPerStore} more certificates not evaluated (limit "
                                   + $"{MaxCertificatesPerStore} per store)"),
                });
        }
        return result;
    }

    /// <summary>Evaluates a DER certificate; null if it is not readable.</summary>
    internal static JsonObject? DescribeCertificate(byte[] blob)
    {
        var der = CertificateFromBlob(blob);
        if (der is null) return null;
        try
        {
            using var cert = X509CertificateLoader.LoadCertificate(der);
            var san = cert.Extensions.OfType<X509SubjectAlternativeNameExtension>().FirstOrDefault();
            return new JsonObject
            {
                ["subject"] = cert.Subject,
                ["issuer"] = cert.Issuer,
                ["thumbprint"] = cert.Thumbprint,
                ["notBefore"] = new DateTimeOffset(cert.NotBefore.ToUniversalTime(), TimeSpan.Zero),
                ["notAfter"] = new DateTimeOffset(cert.NotAfter.ToUniversalTime(), TimeSpan.Zero),
                ["selfSigned"] = cert.SubjectName.RawData.AsSpan().SequenceEqual(cert.IssuerName.RawData),
                ["dnsNames"] = new JsonArray((san?.EnumerateDnsNames() ?? []).Select(n => (JsonNode?)n).ToArray()),
                ["keyAlgorithm"] = cert.PublicKey.Oid.FriendlyName,
                ["signatureAlgorithm"] = cert.SignatureAlgorithm.FriendlyName,
            };
        }
        catch (Exception ex) when (!CollectContext.IsFatal(ex))
        {
            // Foreign data: parser errors of any kind (cryptography, format errors in extensions) count as "cannot be
            // evaluated".
            return null;
        }
    }

    /// <summary>
    /// Registry blob: sequence of properties [ID (4 bytes)] [reserved (4)] [length (4)] [data].
    /// Property 0x20 (CERT_CERT_PROP_ID) is the DER-encoded certificate.
    /// </summary>
    internal static byte[]? CertificateFromBlob(byte[] blob)
    {
        const uint CertPropId = 0x20;
        var i = 0;
        while (i + 12 <= blob.Length)
        {
            var id = BitConverter.ToUInt32(blob, i);
            var length = BitConverter.ToUInt32(blob, i + 8);
            i += 12;
            if (length > blob.Length - i) return null;
            if (id == CertPropId) return blob.AsSpan(i, (int)length).ToArray();
            i += (int)length;
        }
        return null;
    }

    // ---------- Events ----------

    private sealed class EventGroup(string log, string source, long id)
    {
        public string Log { get; } = log;
        public string Source { get; } = source;
        public long Id { get; } = id;
        public int Count { get; set; }
        public DateTimeOffset? First { get; set; }
        public DateTimeOffset? Last { get; set; }
        public long? LastRecord { get; set; }
    }

    /// <summary>
    /// Errors and critical events from System and Application, grouped by log, source and ID.
    /// Two steps: first count all matches without message text (lean, even with thousands of events), then fetch the latest
    /// message per listed group via its record number. The message is taken over untruncated (decision); it may contain names,
    /// paths and passwords.
    /// </summary>
    public static JsonObject ReadEvents(ICimReader cim, DateTimeOffset now)
    {
        var since = (now - EventWindow).UtcDateTime;
        // WMI date format with minute offset to UTC.
        var wmiSince = since.ToString("yyyyMMddHHmmss", CultureInfo.InvariantCulture) + ".000000+000";
        var groups = new Dictionary<string, EventGroup>(StringComparer.OrdinalIgnoreCase);
        var total = 0;
        foreach (var log in new[] { "System", "Application" })
        {
            // EventType 1 = error; WMI also returns critical events (level 1) as type 1.
            var rows = cim.Query(Cimv2,
                $"SELECT EventCode, SourceName, TimeGenerated, RecordNumber FROM Win32_NTLogEvent WHERE Logfile = '{log}' AND EventType = 1 AND TimeGenerated >= '{wmiSince}'");
            foreach (var row in rows)
            {
                total++;
                var source = row.GetValueOrDefault("SourceName") as string ?? "";
                var id = Convert.ToInt64(row.GetValueOrDefault("EventCode") ?? 0, CultureInfo.InvariantCulture);
                var time = JsonConvert.ToTime(row.GetValueOrDefault("TimeGenerated"));
                var record = row.GetValueOrDefault("RecordNumber") is { } r ? Convert.ToInt64(r, CultureInfo.InvariantCulture) : (long?)null;
                var key = $"{log}|{source}|{id}";
                if (!groups.TryGetValue(key, out var g)) groups[key] = g = new EventGroup(log, source, id);
                g.Count++;
                if (time is not null && (g.First is null || time < g.First)) g.First = time;
                // Show the latest message; while no timestamp is known, the first one with a record number.
                var newer = time is not null && (g.Last is null || time > g.Last);
                if (newer) g.Last = time;
                if (record is not null && (newer || g.LastRecord is null)) g.LastRecord = record;
            }
        }

        var top = groups.Values.OrderByDescending(g => g.Count).ThenByDescending(g => g.Last).Take(MaxEventGroups).ToList();
        // Message texts one by one via the key (log + record number). No further attempts after the first error: with a
        // dropped connection there would otherwise be up to 50 timeouts.
        var messages = new Dictionary<EventGroup, string?>();
        string? messageError = null;
        foreach (var g in top)
        {
            if (messageError is not null || g.LastRecord is not { } n) { messages[g] = null; continue; }
            try
            {
                var rows = cim.Query(Cimv2, $"SELECT Message FROM Win32_NTLogEvent WHERE Logfile = '{g.Log}' AND RecordNumber = {n.ToString(CultureInfo.InvariantCulture)}");
                // No row: overwritten in the meantime. The count stays correct, only the text is missing.
                messages[g] = rows.Count > 0 ? rows[0].GetValueOrDefault("Message") as string : null;
            }
            catch (Exception ex) when (!CollectContext.IsFatal(ex))
            {
                messageError = ex.Message;
                messages[g] = null;
            }
        }
        return new JsonObject
        {
            ["since"] = new DateTimeOffset(since, TimeSpan.Zero),
            ["total"] = total,
            ["groupCount"] = groups.Count,
            ["groups"] = new JsonArray(top.Select(g => (JsonNode?)new JsonObject
            {
                ["log"] = g.Log,
                ["source"] = g.Source,
                ["eventId"] = g.Id,
                ["count"] = g.Count,
                ["first"] = g.First,
                ["last"] = g.Last,
                ["message"] = messages[g],
            }).ToArray()),
            ["messageError"] = messageError,
        };
    }

    // ---------- BitLocker ----------

    private const string BitLockerNs = @"root\CIMV2\Security\MicrosoftVolumeEncryption";

    /// <summary>BitLocker drives; null if BitLocker is not present on the system (e.g. server without the feature).</summary>
    public static JsonArray? ReadBitLocker(ICimReader cim)
    {
        if (!CimNamespaces.Exists(cim, BitLockerNs)) return null;
        // SELECT *: ConversionStatus and EncryptionMethod only exist as properties from newer Windows versions on.
        var rows = cim.Query(BitLockerNs, "SELECT * FROM Win32_EncryptableVolume");
        return JsonConvert.ToArray(rows, ["DriveLetter", "DeviceID", "VolumeType", "ProtectionStatus", "ConversionStatus", "EncryptionMethod", "IsVolumeInitializedForProtection"]);
    }

    // ---------- Security settings ----------

    private const string SmbNs = @"root\Microsoft\Windows\SMB";

    /// <summary>SMB server settings; null if the namespace does not exist (older Windows versions).</summary>
    public static JsonObject? ReadSmbServer(ICimReader cim)
    {
        if (!CimNamespaces.Exists(cim, SmbNs)) return null;
        var smb = cim.Query(SmbNs,
            "SELECT EnableSMB1Protocol, EnableSMB2Protocol, RequireSecuritySignature, EnableSecuritySignature, EncryptData FROM MSFT_SmbServerConfiguration");
        return smb.Count > 0 ? JsonConvert.ToObject(smb[0]) : null;
    }

    private const string SchannelProtocolsKey = @"SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols";

    /// <summary>Only explicitly set TLS/SSL values; if the key is missing, the operating system default applies.</summary>
    public static JsonObject ReadSchannel(ICimReader cim)
    {
        // Enumerated instead of fixed, so that PCT 1.0, DTLS or "Multi-Protocol Unified Hello" are noticed too.
        var tls = new JsonObject();
        foreach (var protocol in (CimRegistry.SubKeys(cim, SchannelProtocolsKey) ?? []).Order(StringComparer.OrdinalIgnoreCase))
        {
            foreach (var side in new[] { "Server", "Client" })
            {
                var key = $@"{SchannelProtocolsKey}\{protocol}\{side}";
                var enabled = CimRegistry.Dword(cim, key, "Enabled");
                var disabledByDefault = CimRegistry.Dword(cim, key, "DisabledByDefault");
                if (enabled is null && disabledByDefault is null) continue;
                tls[$"{protocol} {side}"] = new JsonObject { ["enabled"] = enabled, ["disabledByDefault"] = disabledByDefault };
            }
        }
        return tls;
    }

    public static JsonObject ReadRdp(ICimReader cim)
    {
        const string ts = @"SYSTEM\CurrentControlSet\Control\Terminal Server";
        const string rdpTcp = ts + @"\WinStations\RDP-Tcp";
        const string tsPolicy = @"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services";
        return new JsonObject
        {
            ["denyConnections"] = CimRegistry.Dword(cim, ts, "fDenyTSConnections"),
            ["networkLevelAuthentication"] = CimRegistry.Dword(cim, rdpTcp, "UserAuthentication"),
            ["securityLayer"] = CimRegistry.Dword(cim, rdpTcp, "SecurityLayer"),
            ["port"] = CimRegistry.Dword(cim, rdpTcp, "PortNumber"),
            // Group policy takes precedence over the local setting.
            ["policyDenyConnections"] = CimRegistry.Dword(cim, tsPolicy, "fDenyTSConnections"),
            ["policyNetworkLevelAuthentication"] = CimRegistry.Dword(cim, tsPolicy, "UserAuthentication"),
        };
    }

    public static JsonObject ReadUpdateSource(ICimReader cim)
    {
        const string wu = @"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate";
        return new JsonObject
        {
            ["wsusServer"] = CimRegistry.String(cim, wu, "WUServer"),
            ["targetGroup"] = CimRegistry.String(cim, wu, "TargetGroup"),
            ["useWsus"] = CimRegistry.Dword(cim, wu + @"\AU", "UseWUServer"),
            ["autoUpdateOptions"] = CimRegistry.Dword(cim, wu + @"\AU", "AUOptions"),
        };
    }

    // ---------- Server roles in detail ----------

    /// <summary>Roles that exist but can only be read via PowerShell remoting (later stage).</summary>
    internal static IReadOnlyDictionary<string, string> RolesWithoutCim => RolesWithoutCimByLanguage.Value;

    private static readonly PerLanguage<IReadOnlyDictionary<string, string>> RolesWithoutCimByLanguage = new(() => new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["DHCPServer"] = Tr("DHCP server"),
        ["W3SVC"] = Tr("IIS (web server)"),
    });

    public static JsonArray NotCollectedRoles(IReadOnlySet<string> serviceNames) =>
        new(RolesWithoutCim.Where(r => serviceNames.Contains(r.Key)).Select(r => (JsonNode?)r.Value).ToArray());

    public static bool HasDns(IReadOnlySet<string> serviceNames) => serviceNames.Contains("DNS");

    /// <summary>SQL Server: default instance MSSQLSERVER or named instances MSSQL$NAME.</summary>
    public static bool HasSql(IReadOnlySet<string> serviceNames) =>
        serviceNames.Any(s => s.Equals("MSSQLSERVER", StringComparison.OrdinalIgnoreCase) || s.StartsWith("MSSQL$", StringComparison.OrdinalIgnoreCase));

    public static bool HasCa(IReadOnlySet<string> serviceNames) => serviceNames.Contains("CertSvc");

    public static bool HasWsus(IReadOnlySet<string> serviceNames) => serviceNames.Contains("WsusService");

    public static (JsonArray Zones, JsonNode? Forwarders) ReadDns(ICimReader cim)
    {
        var zones = JsonConvert.ToArray(cim.Query(@"root\MicrosoftDNS",
            "SELECT Name, ZoneType, DsIntegrated, Reverse, AllowUpdate, Paused, Shutdown FROM MicrosoftDNS_Zone"));
        var server = cim.Query(@"root\MicrosoftDNS", "SELECT Forwarders FROM MicrosoftDNS_Server");
        return (zones, server.Count > 0 ? JsonConvert.ToNode(server[0].GetValueOrDefault("Forwarders")) : null);
    }

    public static JsonArray ReadSql(ICimReader cim)
    {
        const string sql = @"SOFTWARE\Microsoft\Microsoft SQL Server";
        const string names = sql + @"\Instance Names\SQL";
        return new JsonArray((CimRegistry.ValueNames(cim, names) ?? []).Select(name =>
        {
            // Guarded per instance: an unreadable instance should not hide the others.
            try
            {
                var id = CimRegistry.String(cim, names, name);
                var setup = $@"{sql}\{id}\Setup";
                return (JsonNode?)new JsonObject
                {
                    ["name"] = name,
                    ["id"] = id,
                    ["version"] = id is null ? null : CimRegistry.String(cim, setup, "Version"),
                    ["patchLevel"] = id is null ? null : CimRegistry.String(cim, setup, "PatchLevel"),
                    ["edition"] = id is null ? null : CimRegistry.String(cim, setup, "Edition"),
                };
            }
            catch (Exception ex) when (!CollectContext.IsFatal(ex))
            {
                return new JsonObject { ["name"] = name, ["error"] = ex.Message };
            }
        }).ToArray());
    }

    public static JsonObject ReadCertificateAuthority(ICimReader cim)
    {
        const string config = @"SYSTEM\CurrentControlSet\Services\CertSvc\Configuration";
        var active = CimRegistry.String(cim, config, "Active");
        return new JsonObject
        {
            ["name"] = active,
            // 0 enterprise (root), 1 enterprise (subordinate), 3 standalone (root), 4 standalone (subordinate)
            ["type"] = active is null ? null : CimRegistry.Dword(cim, $@"{config}\{active}", "CAType"),
            ["commonName"] = active is null ? null : CimRegistry.String(cim, $@"{config}\{active}", "CommonName"),
        };
    }

    public static JsonObject ReadWsus(ICimReader cim)
    {
        const string setup = @"SOFTWARE\Microsoft\Update Services\Server\Setup";
        return new JsonObject
        {
            ["contentDirectory"] = CimRegistry.String(cim, setup, "ContentDir"),
            ["port"] = CimRegistry.Dword(cim, setup, "PortNumber"),
            ["sqlServer"] = CimRegistry.String(cim, setup, "SqlServerName"),
        };
    }
}
