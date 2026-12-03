using System.Globalization;
using System.Text.Json.Nodes;
using ItDoku.Core.Model;
using static ItDoku.Report.Fmt;

namespace ItDoku.Report;

/// <summary>
/// Ein Befundvorschlag. Key: Regel, Gerät und Objekt (ohne Messwerte), damit eine Entscheidung auch im nächsten Lauf gilt;
/// Text nennt die Werte dieses Laufs. Chapter: Kapitel, aus dessen Daten er stammt (ist es ausgeblendet, kommt er nicht ins Dokument).
/// </summary>
public sealed record FindingSuggestion(string Key, string Rule, FindingPriority Priority, string Text, string Subject, string Recommendation,
    string Chapter);

/// <summary>
/// Befundvorschläge aus den Rohdaten (reine Funktion). Nur, was eindeutig aus gelesenen Werten folgt; Alter und Restlaufzeiten
/// gegen den Zeitpunkt der Abfrage. Im Dokument erscheint ein Vorschlag erst, wenn der Techniker ihn übernimmt.
/// </summary>
public static partial class DocumentBuilder
{
    public static string PriorityText(FindingPriority p) => p switch
    {
        FindingPriority.High => "Hoch",
        FindingPriority.Medium => "Mittel",
        _ => "Niedrig",
    };

    /// <param name="outputs">Rohdaten ohne ausgeblendete Geräte (siehe <see cref="DocumentRedaction.SuggestFindings"/>).</param>
    /// <param name="targets">Geräte ohne ausgeblendete (für die DNS-Regeln); null: ohne diese Regeln.</param>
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

        // Dasselbe Objekt kann mehrfach gemeldet werden (Cluster von jedem Knoten, VM über vCenter und ESXi): einmal.
        void Add(string rule, string subject, string obj, FindingPriority priority, string text, string recommendation)
        {
            // Namen kommen vom Gerät: „|“ darin maskieren, sonst ergäben verschiedene Objekte denselben Schlüssel.
            var key = string.Join("|", new[] { rule, subject, obj }.Select(KeyPart)).ToLowerInvariant();
            found.TryAdd(key, new FindingSuggestion(key, rule, priority, text, subject, recommendation, chapter));
        }

        // Schlüssel aus technischen Kennungen (obj), nicht aus dem Anzeigetext: Eine neue Formulierung soll keine Entscheidung kosten.
        void Free(string subject, string obj, string what, decimal? free, decimal? size)
        {
            if (!IsLow(free, size, freePercent)) return;
            Add("frei", subject, obj, FindingPriority.Medium,
                $"{what}: nur {Percent(free!.Value, size)} frei ({Bytes(free)} von {Bytes(size)}).",
                "Platz schaffen oder erweitern, bevor Dienste oder Sicherungen ausfallen.");
        }

        void Snapshot(string vm, string name, DateTimeOffset? created, DateTimeOffset at, string where)
        {
            if (created is not { } c || Days(at - c) < snapshotDays) return;
            Add("snapshot", vm, name, FindingPriority.Medium,
                $"Snapshot „{name}“ der VM {vm}{where} ist {Days(at - c)} Tage alt (erstellt {DateText(c)}).",
                "Prüfen und löschen bzw. zusammenführen: Alte Snapshots wachsen, bremsen die VM und ersetzen keine Sicherung.");
        }

        // Abgelaufen ist eine eigene Regel: Wer „läuft bald ab“ verwirft, soll den Ablauf selbst wieder als neu sehen.
        void Expiry(string rule, string subject, string obj, string what, DateTimeOffset? end, DateTimeOffset at, int warnDays, string recommendation)
        {
            if (end is not { } e) return;
            var days = Days(e - at);
            if (days < 0)
                Add(rule + "-abgelaufen", subject, obj, FindingPriority.High, $"{what} ist am {DateText(e)} abgelaufen.", recommendation);
            else if (days <= warnDays)
                Add(rule, subject, obj, FindingPriority.Medium,
                    $"{what} läuft am {DateText(e)} ab ({days switch { 0 => "heute", 1 => "morgen", _ => $"in {days} Tagen" }}).", recommendation);
        }

        var vsphere = VsphereSources(outputs).Read.ToHashSet();

        foreach (var o in outputs.Where(o => o.Status is CollectStatus.Ok or CollectStatus.Partial))
        {
            var at = o.CollectedAt;
            // Unerwartete Rohdaten eines Geräts kosten nur dessen weitere Vorschläge, nicht die ganze Liste.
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
                            Expiry("zertifikat", name, CertificateKey(cert), $"Zertifikat „{Subject(cert)}“ ({Str(cert, "store")})", Date(cert, "notAfter"), at, certificateDays,
                                "Zertifikat erneuern und an allen Stellen tauschen, an denen es verwendet wird.");
                        foreach (var v in Rows(d, "volumes"))
                            Free(name, Str(v, "DeviceID") ?? "", $"Laufwerk {Str(v, "DeviceID")} auf {name}", Num(v, "FreeSpace"), Num(v, "Size"));
                        if (Rows(d, "hotfixes").Select(h => Date(h, "InstalledOn")).Max() is { } newest
                            && Days(at - newest) >= (t.HotfixDays ?? FindingThresholds.DefaultHotfixDays))
                            Add("updates", name, "windows", FindingPriority.Medium,
                                $"Auf {name} ist das neueste installierte Update vom {DateText(newest)} ({Days(at - newest)} Tage alt).",
                                "Updates einspielen; prüfen, ob WSUS oder Windows Update auf diesem Server funktioniert.");
                        // Nur, wenn Defender der aktive Virenschutz ist: Neben einem anderen Produkt veralten seine Signaturen gewollt.
                        if (ActiveDefender(d["antivirus"]) is { } defender && Date(defender, "AntivirusSignatureLastUpdated") is { } sig
                            && Days(at - sig) >= (t.DefenderDays ?? FindingThresholds.DefaultDefenderDays))
                            Add("defender", name, "signaturen", FindingPriority.Medium,
                                $"Die Defender-Signaturen auf {name} sind vom {DateText(sig)} ({Days(at - sig)} Tage alt).",
                                "Signaturaktualisierung prüfen (Updatequelle, Proxy, Richtlinie).");
                        if (Bool(d["smbServer"], "EnableSMB1Protocol") == true)
                            Add("smb1", name, "server", FindingPriority.High, $"SMB1 ist auf {name} eingeschaltet.",
                                "SMB1 abschalten (veraltet, Angriffsweg z. B. für WannaCry); vorher prüfen, ob noch alte Geräte darauf angewiesen sind.");
                        foreach (var vm in Rows(d["hyperV"], "vms"))
                            foreach (var cp in Rows(vm, "checkpoints"))
                                Snapshot(Str(vm, "name") ?? "", Str(cp, "name") ?? "", Date(cp, "created"), at, $" auf {name}");
                        chapter = Chapters.Cluster;
                        if (d["cluster"] is { } cluster && Str(d, "clusterName") is { } clusterName)
                            foreach (var v in Rows(cluster, "volumes"))
                                Free(clusterName, Str(v, "path") ?? Str(v, "name") ?? "", $"Cluster-Volume {Str(v, "path") ?? Str(v, "name")} im Cluster {clusterName}", Num(v, "freeBytes"), Num(v, "sizeBytes"));
                        break;
                    }
                    case "activedirectory":
                    {
                        chapter = Chapters.ActiveDirectory;
                        var dc = Str(o.Data["dc"], "dnsHostName") ?? o.HostName ?? o.Target;
                        foreach (var r in Rows(o.Data, "replication").Where(r => Num(r, "lastResult") is not (null or 0)))
                            Add("ad-replikation", dc, $"{Str(r, "sourceServer")}|{Str(r, "namingContext")}", FindingPriority.High,
                                $"AD-Replikation von {Str(r, "sourceServer")} nach {dc} ({Str(r, "namingContext")}) schlägt fehl (Fehler {Num(r, "lastResult"):0}"
                                + (Date(r, "lastSuccess") is { } ok ? $", zuletzt erfolgreich am {DateText(ok)})." : ", noch nie erfolgreich)."),
                                "Replikation reparieren (repadmin /showrepl, DNS und Verbindung zwischen den Domänencontrollern prüfen).");
                        var domain = o.Data["domain"];
                        if (Date(domain, "krbtgtPasswordLastSet") is { } krbtgt && Days(at - krbtgt) >= (t.KrbtgtDays ?? FindingThresholds.DefaultKrbtgtDays))
                        {
                            var dn = Str(domain, "dnsRoot") ?? Str(domain, "netbios") ?? dc;
                            Add("krbtgt", dn, "kennwort", FindingPriority.Medium,
                                $"Das Kennwort des Kontos krbtgt in {dn} wurde am {DateText(krbtgt)} zuletzt geändert ({Days(at - krbtgt)} Tage).",
                                "krbtgt-Kennwort zweimal im Abstand der Ticket-Lebensdauer zurücksetzen (Microsoft-Skript New-KrbtgtKeys).");
                        }
                        break;
                    }
                    // Nur die Quellen, die auch das Kapitel zeigt: kein veralteter Export neben dem Live-Stand.
                    case "vcenter" or "esxi" or "rvtools" when o.Data["vsphere"] is { } vs && vsphere.Contains(o):
                    {
                        chapter = Chapters.Vsphere;
                        var source = o.Collector == "rvtools" ? " (RVTools-Export)" : "";
                        foreach (var vm in Rows(vs, "vms"))
                            foreach (var sn in Rows(vm, "snapshots"))
                                Snapshot(Str(vm, "name") ?? "", Str(sn, "name") ?? "", Date(sn, "created"), at, source);
                        // Im vCenter sind Datastore-Namen eindeutig; einzeln gelesene ESXi-Hosts haben oft alle einen „datastore1“.
                        var dsSubject = o.Collector == "esxi" ? o.HostName ?? o.Target : "vsphere";
                        foreach (var ds in Rows(vs, "datastores").Where(ds => Bool(ds, "accessible") != false))
                            Free(dsSubject, Str(ds, "name") ?? "", $"Datastore {Str(ds, "name")}", Num(ds, "freeBytes"), Num(ds, "capacityBytes"));
                        foreach (var l in Rows(vs, "licenses"))
                            Expiry("lizenz", "vsphere", Str(l, "keyEnd") ?? LicenseName(l) ?? "",
                                $"vSphere-Lizenz {LicenseName(l) ?? Str(l, "keyEnd")}" + (LicenseName(l) is not null && Str(l, "keyEnd") is { } end ? $" (…{end})" : ""),
                                Date(l, "expiration"), at, licenseDays, "Lizenz verlängern oder ersetzen.");
                        break;
                    }
                    case "proxmox" when o.Data["proxmox"] is { } px:
                    {
                        chapter = Chapters.Proxmox;
                        foreach (var g in Rows(px, "guests"))
                            foreach (var sn in Rows(g, "snapshots"))
                                Snapshot(GuestLabel(g), Str(sn, "name") ?? "", Date(sn, "created"), at, "");
                        foreach (var (entry, shared, _) in StorageEntries(px).Where(e => Str(e.Entry, "status") == "available"))
                            Free("proxmox", Str(entry, "name") + (shared ? "" : "@" + Str(entry, "node")), $"Proxmox-Storage {Str(entry, "name")}" + (shared ? "" : $" auf {Str(entry, "node")}"),
                                DocumentBuilder.Free(entry), Num(entry, "capacityBytes"));
                        foreach (var n in Rows(px, "nodes"))
                        {
                            if (n["subscription"] is not { } sub) continue;
                            var what = $"Proxmox-Subscription von {Str(n, "name")}";
                            const string Renew = "Subscription verlängern (ohne sie keine Enterprise-Updates).";
                            // Ohne Subscription („notfound“) ist kein Befund: Viele Umgebungen laufen bewusst mit dem freien Repository.
                            if (Str(sub, "status") is "expired" or "invalid" or "suspended")
                                Add("lizenz-abgelaufen", Str(n, "name") ?? "proxmox", "subscription", FindingPriority.High, $"{what}: {SubscriptionText(sub)}.", Renew);
                            else if (Str(sub, "status") == "active")
                                Expiry("lizenz", Str(n, "name") ?? "proxmox", "subscription", what, Date(sub, "nextDueDate"), at, licenseDays, Renew);
                        }
                        break;
                    }
                    case "linux" when o.Data["linux"] is { } l:
                    {
                        chapter = Chapters.Linux;
                        var name = LinuxName(o);
                        foreach (var f in Rows(l, "filesystems"))
                            Free(name, Str(f, "mount") ?? "", $"Dateisystem {Str(f, "mount")} auf {name}", Num(f, "freeBytes"), Num(f, "sizeBytes"));
                        foreach (var r in Rows(l, "raid").Where(r => Bool(r, "degraded") == true))
                            Add("raid", name, Str(r, "name") ?? "", FindingPriority.High, $"Software-RAID {Str(r, "name")} auf {name} ist degradiert ({Str(r, "state")}).",
                                "Ausgefallenen Datenträger tauschen und das RAID neu aufbauen.");
                        var security = Rows(l["packages"], "updates").Count(u => Bool(u, "security") == true);
                        if (security > 0)
                            Add("linux-updates", name, "sicherheit", FindingPriority.Medium, $"Auf {name} stehen {security} Sicherheitsupdates aus.",
                                "Sicherheitsupdates einspielen.");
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
                            // Die gestörten Komponenten gehören zum Schlüssel: Eine neue Störung zeigt sich wieder als neu.
                            Add("hardware", Serial(sys) is { Length: > 0 } serial ? serial : server,
                                string.Join(", ", faulty.Order(StringComparer.OrdinalIgnoreCase)), FindingPriority.High,
                                $"Server {server}: {string.Join(", ", faulty)}.",
                                "Komponenten prüfen und tauschen (Garantie bzw. Wartungsvertrag); Ereignisprotokoll des BMC ansehen.");
                        }
                        break;
                    }
                    case "snmp" when o.Data["snmp"] is { } snmp:
                    {
                        // Dieselbe Einteilung wie die Kapitel: USV, Speicher, sonst Netzwerk (SNMP).
                        chapter = IsUps(o) ? Chapters.Ups : IsStorage(o) ? Chapters.Storage : Chapters.Snmp;
                        var title = SnmpTitle(o);
                        if (Str(snmp, "version") == "v2c")
                            Add("snmpv2c", title, "", FindingPriority.Medium, $"{title} wurde über SNMPv2c gelesen (unverschlüsselt, Community im Klartext).",
                                "SNMPv3 mit authPriv einrichten und SNMPv2c abschalten.");
                        if (snmp["ups"] is not { } ups) break;
                        if (Bool(ups, "replaceBattery") == true)
                            Add("usv-batterie", title, "tausch", FindingPriority.High, $"Die USV {title} meldet: Batterie tauschen.", "Batterie tauschen.");
                        var ageLimit = t.UpsBatteryYears ?? Threshold(ups["thresholds"], "batteryAgeYears", UpsThresholds.DefaultBatteryAgeYears);
                        if (ups["batteryAge"] is { } age && Num(age, "days") is { } days && days / DaysPerYear >= ageLimit)
                            Add("usv-batterie", title, "alter", FindingPriority.Medium,
                                $"Die Batterie der USV {title} ist etwa {(days / DaysPerYear).ToString("0.0", De)} Jahre alt (gerechnet ab {Str(age, "basis")}).",
                                "Batterietausch einplanen; Laufzeit unter Last testen.");
                        break;
                    }
                    case "netcli" when o.Data["netcli"] is { } nc && nc["summary"] is { } summary:
                        chapter = Chapters.NetCli;
                        if (Bool(summary, "telnet") == true)
                            Add("telnet", NetCliName(o), "", FindingPriority.High, $"Auf {NetCliName(o)} ist Telnet erlaubt (unverschlüsselt).",
                                "Telnet abschalten und nur SSH zulassen.");
                        break;
                    case "veeam" when o.Data["veeam"] is { } v:
                    {
                        chapter = Chapters.Veeam;
                        var server = o.HostName ?? o.Target;
                        foreach (var j in Rows(v, "jobs").Where(j => Bool(j, "enabled") != false))
                        {
                            var job = Str(j, "name") ?? "";
                            if (Str(j, "lastResult") == "Failed")
                                Add("veeam-job-fehler", server, job, FindingPriority.High, $"Veeam-Job „{job}“ ist zuletzt fehlgeschlagen ({DateText(Date(j, "lastRun"))}).",
                                    "Ursache im Job-Protokoll klären und die Sicherung nachholen.");
                            else if (Str(j, "lastResult") == "Warning")
                                Add("veeam-job-warnung", server, job, FindingPriority.Low, $"Veeam-Job „{job}“ ist zuletzt mit Warnung gelaufen ({DateText(Date(j, "lastRun"))}).",
                                    "Warnung im Job-Protokoll prüfen.");
                        }
                        if (v["configBackup"] is { } cb && Bool(cb, "enabled") != false && Date(cb, "lastSuccess") is { } last
                            && Days(at - last) >= (t.ConfigBackupDays ?? FindingThresholds.DefaultConfigBackupDays))
                            Add("veeam-konfiguration", server, "", FindingPriority.Medium,
                                $"Die letzte erfolgreiche Veeam-Konfigurationssicherung ist vom {DateText(last)} ({Days(at - last)} Tage alt).",
                                "Konfigurationssicherung prüfen (Ziel erreichbar, Zeitplan aktiv).");
                        foreach (var r in Rows(v, "repositories"))
                            Free(server, Str(r, "name") ?? "", $"Veeam-Repository {Str(r, "name")}", Num(r, "freeBytes"), Num(r, "capacityBytes"));
                        Expiry("lizenz", server, "veeam", "Veeam-Lizenz", Date(v["license"], "expires"), at, licenseDays, "Lizenz verlängern.");
                        Expiry("lizenz", server, "veeam-support", "Veeam-Support", Date(v["license"], "supportExpires"), at, licenseDays, "Supportvertrag verlängern.");
                        break;
                    }
                }
            }
            catch (Exception ex) when (IsDataProblem(ex))
            {
                // Vorschläge, die bis dahin feststanden, bleiben.
            }
        }

        // PTR nur für Server: Bei Arbeitsplätzen, Druckern und Netzwerkgeräten fehlt er oft gewollt. Nur nach verbindlicher
        // Antwort (kein PTR bzw. Name zeigt woandershin); eine ausgebliebene Antwort ist kein Befund.
        chapter = Chapters.Devices;
        foreach (var d in targets ?? [])
        {
            // Nur mit Antwort eines DNS-Servers des Kunden: Über Windows sind „kein PTR“ und „veralteter PTR“ nicht zu unterscheiden.
            if (d.Excluded || d.Fingerprint(TargetFacts.DnsServer) is null or TargetFacts.DnsWindows || !IsServer(d, outputs)) continue;
            // Ein PTR-Eintrag gehört zur Adresse, nicht zum Gerät (und die MAC fehlt je nach Netz): Schlüssel ist die Adresse.
            var subject = d.Address;
            var what = $"{TargetFacts.KindLabel(d.Kind)} {d.Address}" + (d.HostName is { } h ? $" ({h})" : "");
            switch (d.Fingerprint(TargetFacts.DnsCheck))
            {
                case TargetFacts.DnsMissing:
                    Add("dns-ptr-fehlt", subject, "", FindingPriority.Low, $"{what}: kein PTR-Eintrag im DNS ({DnsSource(d)}).",
                        "PTR-Eintrag in der Reverse-Zone anlegen oder die dynamische DNS-Registrierung prüfen: Protokolle, Überwachung und manche Anwendungen erwarten ihn.");
                    break;
                case TargetFacts.DnsDiffers:
                    Add("dns-ptr-abweichend", subject, "", FindingPriority.Low,
                        $"{what}: Der PTR-Eintrag nennt {d.Fingerprint(TargetFacts.DnsName)}, dieser Name zeigt aber nicht auf {d.Address} ({DnsSource(d)}).",
                        "Veralteten PTR- bzw. A-Eintrag bereinigen und das Aufräumen veralteter Einträge (Scavenging) prüfen.");
                    break;
            }
        }

        return found.Values.OrderBy(f => f.Priority).ThenBy(f => f.Subject, StringComparer.CurrentCultureIgnoreCase)
            .ThenBy(f => f.Text, StringComparer.CurrentCultureIgnoreCase).ToList();
    }

    private static string DnsSource(Target d) => $"gefragt bei {d.Fingerprint(TargetFacts.DnsServer)}";

    /// <summary>
    /// Server für die DNS-Regeln: Linux, Hypervisor, Storage; Windows nur als Server-Ausgabe (laut Abfrage) oder mit Kerberos und LDAP
    /// (Domänencontroller). Ein Windows ohne Abfrage gilt nicht als Server (könnte ein Arbeitsplatz sein).
    /// </summary>
    private static bool IsServer(Target d, IReadOnlyList<CollectorOutput> outputs) => d.Kind switch
    {
        TargetKind.Linux or TargetKind.Hypervisor or TargetKind.Storage => true,
        TargetKind.Windows => (d.OpenPorts.Contains(88) && d.OpenPorts.Contains(389))
                              || outputs.Any(o => o.Collector == "windows" && string.Equals(o.Target, d.Address, StringComparison.OrdinalIgnoreCase)
                                                  && Num(o.Data["os"], "ProductType") is 2 or 3),
        _ => false,
    };

    /// <summary>Zertifikat am Fingerabdruck; ohne ihn Speicher, Subject und sortierte DNS-Namen (Reihenfolge zählt nicht).</summary>
    private static string CertificateKey(JsonNode cert) =>
        Str(cert, "thumbprint") ?? string.Join(",", new[] { Str(cert, "store") ?? "", Str(cert, "subject") ?? "" }
            .Concat(Rows(cert, "dnsNames").Select(n => n.ToString()).Order(StringComparer.OrdinalIgnoreCase)));

    private static string KeyPart(string part) => part.Replace(@"\", @"\\").Replace("|", @"\|");

    /// <summary>Ganze Tage, abgerundet (wie die Spalten „Alter“ und „Tage bis Ablauf“).</summary>
    private static int Days(TimeSpan span) => (int)Math.Floor(span.TotalDays);
}
