using System.Globalization;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using ItDoku.Collectors.Engine;
using ItDoku.Transports.Windows;

namespace ItDoku.Collectors.Windows;

/// <summary>
/// Weitere Windows-Abschnitte (Etappe 1a), alle über CIM und Registry-Lesezugriffe.
/// Reine Auswertung auf <see cref="ICimReader"/>, damit sie mit Beispieldaten testbar ist.
/// </summary>
internal static class WindowsDetails
{
    private const string Cimv2 = @"root\cimv2";

    /// <summary>Zeitraum für Fehler und kritische Ereignisse (PLAN.md, Abschnitt 7).</summary>
    internal static readonly TimeSpan EventWindow = TimeSpan.FromDays(7);

    /// <summary>
    /// Höchstzahl der Ereignisgruppen (Quelle + ID) im Bericht; die Gesamtzahl steht immer dabei.
    /// Begrenzt Rohdaten und Dokument bei Systemen, die tausendfach denselben Fehler schreiben.
    /// </summary>
    internal const int MaxEventGroups = 50;

    /// <summary>Schutz vor übervollen Speichern (z. B. tausende abgelaufene Autoenrollment-Zertifikate).</summary>
    internal const int MaxCertificatesPerStore = 500;

    // ---------- Geplante Aufgaben ----------

    /// <summary>
    /// Eigene geplante Aufgaben. Aufrufparameter und Beschreibungen werden unverändert übernommen
    /// (Entscheidung: keine Maskierung); sie können Kennwörter enthalten, darauf weisen Dokument und Datenblatt hin.
    /// </summary>
    public static JsonArray ReadScheduledTasks(ICimReader cim)
    {
        var rows = cim.Query(@"root\Microsoft\Windows\TaskScheduler",
            "SELECT TaskName, TaskPath, State, Author, Description, Principal, Actions FROM MSFT_ScheduledTask");
        var result = new JsonArray();
        foreach (var row in rows.OrderBy(r => $"{r.GetValueOrDefault("TaskPath")}{r.GetValueOrDefault("TaskName")}", StringComparer.OrdinalIgnoreCase))
        {
            var path = row.GetValueOrDefault("TaskPath") as string ?? "";
            // Aufgaben von Windows selbst (\Microsoft\…) sind auf jedem System gleich und verdecken die eigenen.
            if (path.StartsWith(@"\Microsoft\", StringComparison.OrdinalIgnoreCase)) continue;
            var principal = row.GetValueOrDefault("Principal") as IReadOnlyDictionary<string, object?>;
            var actions = (row.GetValueOrDefault("Actions") as object?[] ?? [])
                .OfType<IReadOnlyDictionary<string, object?>>()
                .Select(a => (JsonNode?)new JsonObject
                {
                    ["execute"] = a.GetValueOrDefault("Execute") as string,
                    ["arguments"] = a.GetValueOrDefault("Arguments") as string,
                    ["workingDirectory"] = a.GetValueOrDefault("WorkingDirectory") as string,
                    // COM-Handler-Aktionen haben kein Programm, nur eine Klassen-ID.
                    ["classId"] = a.GetValueOrDefault("ClassId") as string,
                }).ToArray();
            result.Add(new JsonObject
            {
                ["path"] = path,
                ["name"] = row.GetValueOrDefault("TaskName") as string,
                ["state"] = JsonConvert.ToNode(row.GetValueOrDefault("State")),
                ["author"] = row.GetValueOrDefault("Author") as string,
                ["description"] = row.GetValueOrDefault("Description") as string,
                // Aufgaben können statt eines Kontos einer Gruppe zugeordnet sein (z. B. „Benutzer“).
                ["user"] = principal?.GetValueOrDefault("UserId") as string ?? principal?.GetValueOrDefault("GroupId") as string,
                ["logonType"] = JsonConvert.ToNode(principal?.GetValueOrDefault("LogonType")),
                ["runLevel"] = JsonConvert.ToNode(principal?.GetValueOrDefault("RunLevel")),
                ["actions"] = new JsonArray(actions),
            });
        }
        return result;
    }

    // ---------- Zertifikate ----------

    /// <summary>Zertifikatsspeicher des Computers, die für Dienste zählen (TLS, RDP, IIS).</summary>
    internal static readonly string[] CertificateStores = ["MY", "WebHosting", "Remote Desktop"];

    /// <summary>
    /// Zertifikate aus der Registry (SystemCertificates). Es gibt dafür keine WMI-Klasse; die Registry
    /// enthält je Zertifikat einen „Blob“ mit dem DER-Zertifikat, der hier lokal ausgewertet wird.
    /// Private Schlüssel liegen nicht in der Registry und werden nicht gelesen.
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
                    // Ein kaputter Eintrag soll die übrigen Zertifikate nicht verdecken.
                    entry = null;
                }
                if (entry is null)
                {
                    result.Add(new JsonObject { ["store"] = store, ["thumbprint"] = thumb, ["error"] = "nicht auswertbar" });
                    continue;
                }
                entry["store"] = store;
                result.Add(entry);
            }
            if (thumbs.Count > MaxCertificatesPerStore)
                result.Add(new JsonObject
                {
                    ["store"] = store,
                    ["error"] = $"{thumbs.Count - MaxCertificatesPerStore} weitere Zertifikate nicht ausgewertet (Obergrenze {MaxCertificatesPerStore} je Speicher)",
                });
        }
        return result;
    }

    /// <summary>Wertet ein DER-Zertifikat aus; null, wenn es nicht lesbar ist.</summary>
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
            // Fremde Daten: Parser-Fehler jeder Art (Kryptografie, Formatfehler in Erweiterungen) gelten als „nicht auswertbar“.
            return null;
        }
    }

    /// <summary>
    /// Registry-Blob: Folge von Eigenschaften [ID (4 Byte)] [reserviert (4)] [Länge (4)] [Daten].
    /// Eigenschaft 0x20 (CERT_CERT_PROP_ID) ist das DER-kodierte Zertifikat.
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

    // ---------- Ereignisse ----------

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
    /// Fehler und kritische Ereignisse aus System und Anwendung, gruppiert nach Protokoll, Quelle und ID.
    /// Zwei Schritte: erst alle Treffer ohne Meldungstext zählen (schlank, auch bei tausenden Ereignissen),
    /// dann je aufgeführter Gruppe die jüngste Meldung über ihre Datensatznummer holen. Die Meldung wird
    /// ungekürzt übernommen (Entscheidung); sie kann Namen, Pfade und Kennwörter enthalten.
    /// </summary>
    public static JsonObject ReadEvents(ICimReader cim, DateTimeOffset now)
    {
        var since = (now - EventWindow).UtcDateTime;
        // WMI-Datumsformat mit Minutenversatz zu UTC.
        var wmiSince = since.ToString("yyyyMMddHHmmss", CultureInfo.InvariantCulture) + ".000000+000";
        var groups = new Dictionary<string, EventGroup>(StringComparer.OrdinalIgnoreCase);
        var total = 0;
        foreach (var log in new[] { "System", "Application" })
        {
            // EventType 1 = Fehler; kritische Ereignisse (Level 1) liefert WMI ebenfalls als Typ 1.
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
                // Die jüngste Meldung zeigen; solange kein Zeitstempel bekannt ist, die erste mit Datensatznummer.
                var newer = time is not null && (g.Last is null || time > g.Last);
                if (newer) g.Last = time;
                if (record is not null && (newer || g.LastRecord is null)) g.LastRecord = record;
            }
        }

        var top = groups.Values.OrderByDescending(g => g.Count).ThenByDescending(g => g.Last).Take(MaxEventGroups).ToList();
        // Meldungstexte einzeln über den Schlüssel (Protokoll + Datensatznummer). Nach dem ersten Fehler keine
        // weiteren Versuche: bei einer abgerissenen Verbindung wären es sonst bis zu 50 Zeitüberschreitungen.
        var messages = new Dictionary<EventGroup, string?>();
        string? messageError = null;
        foreach (var g in top)
        {
            if (messageError is not null || g.LastRecord is not { } n) { messages[g] = null; continue; }
            try
            {
                var rows = cim.Query(Cimv2, $"SELECT Message FROM Win32_NTLogEvent WHERE Logfile = '{g.Log}' AND RecordNumber = {n.ToString(CultureInfo.InvariantCulture)}");
                // Keine Zeile: inzwischen überschrieben. Die Zählung bleibt richtig, nur der Text fehlt.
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

    /// <summary>BitLocker-Laufwerke; null, wenn BitLocker auf dem System nicht vorhanden ist (z. B. Server ohne Feature).</summary>
    public static JsonArray? ReadBitLocker(ICimReader cim)
    {
        if (!CimNamespaces.Exists(cim, BitLockerNs)) return null;
        // SELECT *: ConversionStatus und EncryptionMethod gibt es als Eigenschaft erst ab neueren Windows-Versionen.
        var rows = cim.Query(BitLockerNs, "SELECT * FROM Win32_EncryptableVolume");
        return JsonConvert.ToArray(rows, ["DriveLetter", "DeviceID", "VolumeType", "ProtectionStatus", "ConversionStatus", "EncryptionMethod", "IsVolumeInitializedForProtection"]);
    }

    // ---------- Sicherheitseinstellungen ----------

    private const string SmbNs = @"root\Microsoft\Windows\SMB";

    /// <summary>SMB-Server-Einstellungen; null, wenn es den Namespace nicht gibt (ältere Windows-Versionen).</summary>
    public static JsonObject? ReadSmbServer(ICimReader cim)
    {
        if (!CimNamespaces.Exists(cim, SmbNs)) return null;
        var smb = cim.Query(SmbNs,
            "SELECT EnableSMB1Protocol, EnableSMB2Protocol, RequireSecuritySignature, EnableSecuritySignature, EncryptData FROM MSFT_SmbServerConfiguration");
        return smb.Count > 0 ? JsonConvert.ToObject(smb[0]) : null;
    }

    private const string SchannelProtocolsKey = @"SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols";

    /// <summary>Nur ausdrücklich gesetzte TLS/SSL-Werte; fehlt der Schlüssel, gilt der Standard des Betriebssystems.</summary>
    public static JsonObject ReadSchannel(ICimReader cim)
    {
        // Aufgezählt statt fest vorgegeben, damit auch PCT 1.0, DTLS oder „Multi-Protocol Unified Hello“ auffallen.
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
            // Gruppenrichtlinie hat Vorrang vor der lokalen Einstellung.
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

    // ---------- Serverrollen im Detail ----------

    /// <summary>Rollen, die es gibt, die aber erst per PowerShell-Remoting gelesen werden können (spätere Etappe).</summary>
    internal static readonly IReadOnlyDictionary<string, string> RolesWithoutCim = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["DHCPServer"] = "DHCP-Server",
        ["W3SVC"] = "IIS (Webserver)",
    };

    public static JsonArray NotCollectedRoles(IReadOnlySet<string> serviceNames) =>
        new(RolesWithoutCim.Where(r => serviceNames.Contains(r.Key)).Select(r => (JsonNode?)r.Value).ToArray());

    public static bool HasDns(IReadOnlySet<string> serviceNames) => serviceNames.Contains("DNS");

    /// <summary>SQL Server: Standardinstanz MSSQLSERVER oder benannte Instanzen MSSQL$NAME.</summary>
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
            // Je Instanz abgesichert: eine nicht lesbare Instanz soll die anderen nicht verdecken.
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
            // 0 Unternehmen (Stamm), 1 Unternehmen (untergeordnet), 3 eigenständig (Stamm), 4 eigenständig (untergeordnet)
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
