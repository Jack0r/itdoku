using System.Globalization;
using System.Text.Json.Nodes;
using ItDoku.Core.Model;
using static ItDoku.Report.Fmt;

namespace ItDoku.Report;

/// <summary>
/// A suggested finding. Key: rule, device and object (without measured values), so that a decision also applies in the next run;
/// Text names the values of this run. Chapter: chapter whose data it comes from (if that is hidden, it does not get into the
/// document).
/// </summary>
public sealed record FindingSuggestion(string Key, string Rule, FindingPriority Priority, string Text, string Subject, string Recommendation,
    string Chapter);

/// <summary>
/// Suggested findings from the raw data (pure function). Only what follows unambiguously from read values; ages and remaining
/// times
/// against the time of the query. A suggestion only appears in the document once the technician accepts it.
/// </summary>
public static partial class DocumentBuilder
{
    public static string PriorityText(FindingPriority p) => p switch
    {
        FindingPriority.High => Tr("High"),
        FindingPriority.Medium => Tr("Medium"),
        _ => Tr("Low"),
    };

    /// <param name="outputs">Raw data without hidden devices (see <see cref="DocumentRedaction.SuggestFindings"/>).</param>
    /// <param name="targets">Devices without hidden ones (for the DNS rules); null: without these rules.</param>
    public static IReadOnlyList<FindingSuggestion> SuggestFindings(IReadOnlyList<CollectorOutput> outputs, FindingThresholds thresholds,
        IReadOnlyList<Target>? targets = null)
    {
        var found = new Dictionary<string, FindingSuggestion>(StringComparer.OrdinalIgnoreCase);
        var t = thresholds;
        var snapshotDays = t.SnapshotDays ?? FindingThresholds.DefaultSnapshotDays;
        var certificateDays = t.CertificateDays ?? FindingThresholds.DefaultCertificateDays;
        var licenseDays = t.LicenseDays ?? FindingThresholds.DefaultLicenseDays;
        var freePercent = t.FreePercent ?? FindingThresholds.DefaultFreePercent;

        var chapter = "";

        // The same object can be reported several times (cluster from every node, VM via vCenter and ESXi): once.
        void Add(string rule, string subject, string obj, FindingPriority priority, string text, string recommendation)
        {
            // Names come from the device: mask "|" in them, otherwise different objects would produce the same key.
            var key = string.Join("|", new[] { rule, subject, obj }.Select(KeyPart)).ToLowerInvariant();
            found.TryAdd(key, new FindingSuggestion(key, rule, priority, text, subject, recommendation, chapter));
        }

        // Key from technical identifiers (obj), not from the display text: a new wording should not cost a decision.
        void Free(string subject, string obj, string what, decimal? free, decimal? size)
        {
            if (!IsLow(free, size, freePercent)) return;
            Add("free", subject, obj, FindingPriority.Medium,
                Tr($"{what}: only {Percent(free!.Value, size)} free ({Bytes(free)} of {Bytes(size)})."),
                Tr("Free up or add space before services or backups fail."));
        }

        void Snapshot(string vm, string name, DateTimeOffset? created, DateTimeOffset at, string where)
        {
            if (created is not { } c || Days(at - c) < snapshotDays) return;
            Add("snapshot", vm, name, FindingPriority.Medium,
                Tr($"Snapshot \"{name}\" of VM {vm}{where} is {Days(at - c)} days old (created {DateText(c)})."),
                Tr("Check and delete or merge: Old snapshots grow, slow down the VM and do not replace a backup."));
        }

        // Expired is a separate rule: whoever dismisses "expires soon" should see the expiry itself as new again.
        void Expiry(string rule, string subject, string obj, string what, DateTimeOffset? end, DateTimeOffset at, int warnDays, string recommendation)
        {
            if (end is not { } e) return;
            var days = Days(e - at);
            if (days < 0)
                Add(rule + "-expired", subject, obj, FindingPriority.High, Tr($"{what} expired on {DateText(e)}."), recommendation);
            else if (days <= warnDays)
                Add(rule, subject, obj, FindingPriority.Medium,
                    Tr($"{what} expires on {DateText(e)} ({days switch { 0 => Tr("today"), 1 => Tr("tomorrow"), _ => Tr($"in {days} days") }})."), recommendation);
        }

        var vsphere = VsphereSources(outputs).Read.ToHashSet();

        foreach (var o in outputs.Where(o => o.Status is CollectStatus.Ok or CollectStatus.Partial))
        {
            var at = o.CollectedAt;
            // Unexpected raw data of a device only costs its further suggestions, not the whole list.
            try
            {
                switch (o.Collector)
                {
                    case "windows" when o.Data["os"] is not null:
                    {
                        var d = o.Data;
                        var name = Name(o);
                        chapter = Chapters.Windows;
                        foreach (var cert in Rows(d, "certificates").Where(c => Str(c, "error") is null))
                            Expiry("certificate", name, CertificateKey(cert), Tr($"Certificate \"{Subject(cert)}\" ({Str(cert, "store")})"), Date(cert, "notAfter"), at, certificateDays,
                                Tr("Renew the certificate and replace it everywhere it is used."));
                        foreach (var v in Rows(d, "volumes"))
                            Free(name, Str(v, "DeviceID") ?? "", Tr($"Drive {Str(v, "DeviceID")} on {name}"), Num(v, "FreeSpace"), Num(v, "Size"));
                        if (Rows(d, "hotfixes").Select(h => Date(h, "InstalledOn")).Max() is { } newest
                            && Days(at - newest) >= (t.HotfixDays ?? FindingThresholds.DefaultHotfixDays))
                            Add("updates", name, "windows", FindingPriority.Medium,
                                Tr($"On {name}, the newest installed update is from {DateText(newest)} ({Days(at - newest)} days old)."),
                                Tr("Install updates; check whether WSUS or Windows Update works on this server."));
                        // Only if Defender is the active antivirus: next to another product its signatures age on purpose.
                        if (ActiveDefender(d["antivirus"]) is { } defender && Date(defender, "AntivirusSignatureLastUpdated") is { } sig
                            && Days(at - sig) >= (t.DefenderDays ?? FindingThresholds.DefaultDefenderDays))
                            Add("defender", name, "signatures", FindingPriority.Medium,
                                Tr($"The Defender signatures on {name} are from {DateText(sig)} ({Days(at - sig)} days old)."),
                                Tr("Check signature updating (update source, proxy, policy)."));
                        if (Bool(d["smbServer"], "EnableSMB1Protocol") == true)
                            Add("smb1", name, "server", FindingPriority.High, Tr($"SMB1 is enabled on {name}."),
                                Tr("Disable SMB1 (obsolete, attack vector e.g. for WannaCry); first check whether any old devices "
                                   + "still depend on it."));
                        foreach (var vm in Rows(d["hyperV"], "vms"))
                            foreach (var cp in Rows(vm, "checkpoints"))
                                Snapshot(Str(vm, "name") ?? "", Str(cp, "name") ?? "", Date(cp, "created"), at, Tr($" on {name}"));
                        chapter = Chapters.Cluster;
                        if (d["cluster"] is { } cluster && Str(d, "clusterName") is { } clusterName)
                            foreach (var v in Rows(cluster, "volumes"))
                                Free(clusterName, Str(v, "path") ?? Str(v, "name") ?? "", Tr($"Cluster volume {Str(v, "path") ?? Str(v, "name")} in "
                                                                         + $"cluster {clusterName}"), Num(v, "freeBytes"), Num(v, "sizeBytes"));
                        break;
                    }
                    case "activedirectory":
                    {
                        chapter = Chapters.ActiveDirectory;
                        var dc = Str(o.Data["dc"], "dnsHostName") ?? o.HostName ?? o.Target;
                        foreach (var r in Rows(o.Data, "replication").Where(r => Num(r, "lastResult") is not (null or 0)))
                            Add("ad-replication", dc, $"{Str(r, "sourceServer")}|{Str(r, "namingContext")}", FindingPriority.High,
                                Tr($"AD replication from {Str(r, "sourceServer")} to {dc} ({Str(r, "namingContext")}) is failing "
                                   + $"(error {Num(r, "lastResult"):0}{(Date(r, "lastSuccess") is { } ok ? Tr($", last successful on {DateText(ok)}).") : Tr(", never successful)."))}"),
                                Tr("Repair replication (check repadmin /showrepl, DNS and the connection between the domain "
                                   + "controllers)."));
                        var domain = o.Data["domain"];
                        if (Date(domain, "krbtgtPasswordLastSet") is { } krbtgt && Days(at - krbtgt) >= (t.KrbtgtDays ?? FindingThresholds.DefaultKrbtgtDays))
                        {
                            var dn = Str(domain, "dnsRoot") ?? Str(domain, "netbios") ?? dc;
                            Add("krbtgt", dn, "password", FindingPriority.Medium,
                                Tr($"The password of the krbtgt account in {dn} was last changed on {DateText(krbtgt)} ({Days(at - krbtgt)} "
                                   + $"days)."),
                                Tr("Reset the krbtgt password twice, one ticket lifetime apart (Microsoft script New-KrbtgtKeys)."));
                        }
                        break;
                    }
                    // Only the sources that the chapter shows too: no outdated export next to the live state.
                    case "vcenter" or "esxi" or "rvtools" when o.Data["vsphere"] is { } vs && vsphere.Contains(o):
                    {
                        chapter = Chapters.Vsphere;
                        var source = o.Collector == "rvtools" ? Tr(" (RVTools export)") : "";
                        foreach (var vm in Rows(vs, "vms"))
                            foreach (var sn in Rows(vm, "snapshots"))
                                Snapshot(Str(vm, "name") ?? "", Str(sn, "name") ?? "", Date(sn, "created"), at, source);
                        // In vCenter datastore names are unique; ESXi hosts read individually often all have a "datastore1".
                        var dsSubject = o.Collector == "esxi" ? o.HostName ?? o.Target : "vsphere";
                        foreach (var ds in Rows(vs, "datastores").Where(ds => Bool(ds, "accessible") != false))
                            Free(dsSubject, Str(ds, "name") ?? "", Tr($"Datastore {Str(ds, "name")}"), Num(ds, "freeBytes"), Num(ds, "capacityBytes"));
                        foreach (var l in Rows(vs, "licenses"))
                            Expiry("license", "vsphere", Str(l, "keyEnd") ?? LicenseName(l) ?? "",
                                Tr($"vSphere license {LicenseName(l) ?? Str(l, "keyEnd")}{(LicenseName(l) is not null && Str(l, "keyEnd") is { } end ? $" (…{end})" : "")}"),
                                Date(l, "expiration"), at, licenseDays, Tr("Renew or replace the license."));
                        break;
                    }
                    case "proxmox" when o.Data["proxmox"] is { } px:
                    {
                        chapter = Chapters.Proxmox;
                        foreach (var g in Rows(px, "guests"))
                            foreach (var sn in Rows(g, "snapshots"))
                                Snapshot(GuestLabel(g), Str(sn, "name") ?? "", Date(sn, "created"), at, "");
                        foreach (var (entry, shared, _) in StorageEntries(px).Where(e => Str(e.Entry, "status") == "available"))
                            Free("proxmox", Str(entry, "name") + (shared ? "" : "@" + Str(entry, "node")), Tr($"Proxmox storage {Str(entry, "name")}") + (shared ? "" : Tr($" on {Str(entry, "node")}")),
                                DocumentBuilder.Free(entry), Num(entry, "capacityBytes"));
                        foreach (var n in Rows(px, "nodes"))
                        {
                            if (n["subscription"] is not { } sub) continue;
                            var what = Tr($"Proxmox subscription of {Str(n, "name")}");
                            string Renew = Tr("Renew the subscription (without it there are no enterprise updates).");
                            // No subscription ("notfound") is not a finding: many environments deliberately run with the free
                            // repository.
                            if (Str(sub, "status") is "expired" or "invalid" or "suspended")
                                Add("license-expired", Str(n, "name") ?? "proxmox", "subscription", FindingPriority.High, $"{what}: {SubscriptionText(sub)}.", Renew);
                            else if (Str(sub, "status") == "active")
                                Expiry("license", Str(n, "name") ?? "proxmox", "subscription", what, Date(sub, "nextDueDate"), at, licenseDays, Renew);
                        }
                        break;
                    }
                    case "linux" when o.Data["linux"] is { } l:
                    {
                        chapter = Chapters.Linux;
                        var name = LinuxName(o);
                        foreach (var f in Rows(l, "filesystems"))
                            Free(name, Str(f, "mount") ?? "", Tr($"File system {Str(f, "mount")} on {name}"), Num(f, "freeBytes"), Num(f, "sizeBytes"));
                        foreach (var r in Rows(l, "raid").Where(r => Bool(r, "degraded") == true))
                            Add("raid", name, Str(r, "name") ?? "", FindingPriority.High, Tr($"Software RAID {Str(r, "name")} on {name} is degraded ({Str(r, "state")})."),
                                Tr("Replace the failed disk and rebuild the RAID."));
                        var security = Rows(l["packages"], "updates").Count(u => Bool(u, "security") == true);
                        if (security > 0)
                            Add("linux-updates", name, "security", FindingPriority.Medium,
                                security == 1 ? Tr($"1 security update is pending on {name}.") : Tr($"{security} security updates are pending on {name}."),
                                Tr("Install the security updates."));
                        break;
                    }
                    case "redfish" when o.Data["redfish"] is { } rf:
                    {
                        chapter = Chapters.Hardware;
                        var manager = Rows(rf, "managers").FirstOrDefault();
                        foreach (var sys in Rows(rf, "systems"))
                        {
                            var ids = Rows(sys, "chassisIds").Select(i => i.ToString()).ToHashSet(StringComparer.OrdinalIgnoreCase);
                            var chassis = Rows(rf, "chassis").Where(c => ids.Count == 0 || ids.Contains(Str(c, "id") ?? "")).ToList();
                            var faulty = Faulty(sys, chassis, manager).ToList();
                            if (faulty.Count == 0) continue;
                            var server = Str(sys, "hostName") ?? SystemTitle(sys);
                            // The faulty components are part of the key: a new fault shows up as new again.
                            Add("hardware", Serial(sys) is { Length: > 0 } serial ? serial : server,
                                string.Join(", ", faulty.Select(f => f.Key).Order(StringComparer.OrdinalIgnoreCase)), FindingPriority.High,
                                $"Server {server}: {string.Join(", ", faulty.Select(f => f.Text))}.",
                                Tr("Check and replace components (warranty or maintenance contract); review the BMC event log."));
                        }
                        break;
                    }
                    case "snmp" when o.Data["snmp"] is { } snmp:
                    {
                        // The same classification as the chapters: UPS, storage, otherwise network (SNMP).
                        chapter = IsUps(o) ? Chapters.Ups : IsStorage(o) ? Chapters.Storage : Chapters.Snmp;
                        var title = SnmpTitle(o);
                        if (Str(snmp, "version") == "v2c")
                            Add("snmpv2c", title, "", FindingPriority.Medium, Tr($"{title} was read via SNMPv2c (unencrypted, community in "
                                                                         + $"plain text)."),
                                Tr("Set up SNMPv3 with authPriv and disable SNMPv2c."));
                        if (snmp["ups"] is not { } ups) break;
                        if (Bool(ups, "replaceBattery") == true)
                            Add("ups-battery", title, "replace", FindingPriority.High, Tr($"The UPS {title} reports: replace the battery."), Tr("Replace the battery."));
                        var ageLimit = t.UpsBatteryYears ?? Threshold(ups["thresholds"], "batteryAgeYears", UpsThresholds.DefaultBatteryAgeYears);
                        if (ups["batteryAge"] is { } age && Num(age, "days") is { } days && days / DaysPerYear >= ageLimit)
                            Add("ups-battery", title, "age", FindingPriority.Medium,
                                Tr($"The battery of UPS {title} is about {(days / DaysPerYear).ToString("0.0", Texts.Culture)} years "
                                   + $"old (calculated from {Str(age, "basis")})."),
                                Tr("Plan a battery replacement; test the runtime under load."));
                        break;
                    }
                    case "netcli" when o.Data["netcli"] is { } nc && nc["summary"] is { } summary:
                        chapter = Chapters.NetCli;
                        if (Bool(summary, "telnet") == true)
                            Add("telnet", NetCliName(o), "", FindingPriority.High, Tr($"Telnet is allowed on {NetCliName(o)} (unencrypted)."),
                                Tr("Disable Telnet and allow SSH only."));
                        break;
                    case "veeam" when o.Data["veeam"] is { } v:
                    {
                        chapter = Chapters.Veeam;
                        var server = o.HostName ?? o.Target;
                        foreach (var j in Rows(v, "jobs").Where(j => Bool(j, "enabled") != false))
                        {
                            var job = Str(j, "name") ?? "";
                            if (Str(j, "lastResult") == "Failed")
                                Add("veeam-job-error", server, job, FindingPriority.High, Tr($"Veeam job \"{job}\" failed on its last run ({DateText(Date(j, "lastRun"))})."),
                                    Tr("Find the cause in the job log and run the backup again."));
                            else if (Str(j, "lastResult") == "Warning")
                                Add("veeam-job-warning", server, job, FindingPriority.Low, Tr($"Veeam job \"{job}\" last ran with a warning ({DateText(Date(j, "lastRun"))})."),
                                    Tr("Check the warning in the job log."));
                        }
                        if (v["configBackup"] is { } cb && Bool(cb, "enabled") != false && Date(cb, "lastSuccess") is { } last
                            && Days(at - last) >= (t.ConfigBackupDays ?? FindingThresholds.DefaultConfigBackupDays))
                            Add("veeam-configuration", server, "", FindingPriority.Medium,
                                Tr($"The last successful Veeam configuration backup is from {DateText(last)} ({Days(at - last)} days "
                                   + $"old)."),
                                Tr("Check the configuration backup (target reachable, schedule active)."));
                        foreach (var r in Rows(v, "repositories"))
                            Free(server, Str(r, "name") ?? "", Tr($"Veeam repository {Str(r, "name")}"), Num(r, "freeBytes"), Num(r, "capacityBytes"));
                        Expiry("license", server, "veeam", Tr("Veeam license"), Date(v["license"], "expires"), at, licenseDays, Tr("Renew the license."));
                        Expiry("license", server, "veeam-support", Tr("Veeam support"), Date(v["license"], "supportExpires"), at, licenseDays, Tr("Renew the support contract."));
                        break;
                    }
                }
            }
            catch (Exception ex) when (IsDataProblem(ex))
            {
                // Suggestions established up to then remain.
            }
        }

        // PTR only for servers: for workstations, printers and network devices it is often missing on purpose. Only after an
        // authoritative answer (no PTR, or the name points elsewhere); an unanswered query is not a finding.
        chapter = Chapters.Devices;
        foreach (var d in targets ?? [])
        {
            // Only with an answer from a DNS server of the customer: via Windows, "no PTR" and "outdated PTR" cannot be told
            // apart.
            if (d.Excluded || d.Fingerprint(TargetFacts.DnsServer) is null or TargetFacts.DnsWindows || !IsServer(d, outputs)) continue;
            // A PTR record belongs to the address, not to the device (and the MAC is missing depending on the network): the
            // key is the address.
            var subject = d.Address;
            var what = $"{TargetFacts.KindLabel(d.Kind)} {d.Address}" + (d.HostName is { } h ? $" ({h})" : "");
            switch (d.Fingerprint(TargetFacts.DnsCheck))
            {
                case TargetFacts.DnsMissing:
                    Add("dns-ptr-missing", subject, "", FindingPriority.Low, Tr($"{what}: no PTR record in DNS ({DnsSource(d)})."),
                        Tr("Create a PTR record in the reverse zone or check dynamic DNS registration: logs, monitoring and some "
                           + "applications expect it."));
                    break;
                case TargetFacts.DnsDiffers:
                    Add("dns-ptr-mismatch", subject, "", FindingPriority.Low,
                        Tr($"{what}: The PTR record names {d.Fingerprint(TargetFacts.DnsName)}, but this name does not point to "
                           + $"{d.Address} ({DnsSource(d)})."),
                        Tr("Clean up the outdated PTR or A record and check scavenging of stale records."));
                    break;
            }
        }

        return found.Values.OrderBy(f => f.Priority).ThenBy(f => f.Subject, StringComparer.CurrentCultureIgnoreCase)
            .ThenBy(f => f.Text, StringComparer.CurrentCultureIgnoreCase).ToList();
    }

    private static string DnsSource(Target d) => Tr($"queried from {d.Fingerprint(TargetFacts.DnsServer)}");

    /// <summary>
    /// Servers for the DNS rules: Linux, hypervisors, storage; Windows only as a server edition (according to the query) or
    /// with Kerberos and LDAP
    /// (domain controller). A Windows machine without a query does not count as a server (could be a workstation).
    /// </summary>
    private static bool IsServer(Target d, IReadOnlyList<CollectorOutput> outputs) => d.Kind switch
    {
        TargetKind.Linux or TargetKind.Hypervisor or TargetKind.Storage => true,
        TargetKind.Windows => (d.OpenPorts.Contains(88) && d.OpenPorts.Contains(389))
                              || outputs.Any(o => o.Collector == "windows" && string.Equals(o.Target, d.Address, StringComparison.OrdinalIgnoreCase)
                                                  && Num(o.Data["os"], "ProductType") is 2 or 3),
        _ => false,
    };

    /// <summary>Certificate by fingerprint; without it store, subject and sorted DNS names (order does not matter).</summary>
    private static string CertificateKey(JsonNode cert) =>
        Str(cert, "thumbprint") ?? string.Join(",", new[] { Str(cert, "store") ?? "", Str(cert, "subject") ?? "" }
            .Concat(Rows(cert, "dnsNames").Select(n => n.ToString()).Order(StringComparer.OrdinalIgnoreCase)));

    private static string KeyPart(string part) => part.Replace(@"\", @"\\").Replace("|", @"\|");

    /// <summary>Whole days, rounded down (like the columns "Age" and "Days until expiry").</summary>
    private static int Days(TimeSpan span) => (int)Math.Floor(span.TotalDays);
}
