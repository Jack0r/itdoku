using ItDoku.Collectors.ActiveDirectory;
using ItDoku.Collectors.Redfish;
using ItDoku.Collectors.Veeam;
using ItDoku.Collectors.Windows;
using ItDoku.Core;
using ItDoku.Core.Model;

namespace ItDoku.Collectors.Engine;

/// <summary>Alle verfügbaren Collectors und die Zuordnung zu Zielen und Zugangsprofilen.</summary>
public static class CollectorCatalog
{
    public static IReadOnlyList<ICollector> All { get; } = [new WindowsCollector(), new AdCollector(), new VeeamCollector(), new RedfishCollector()];

    /// <summary>
    /// Plant die Aufträge: je Ziel jeder passende Collector, mit allen Profilen passender Art
    /// in der vom Techniker festgelegten Reihenfolge.
    /// </summary>
    public static IReadOnlyList<CollectJob> Plan(IEnumerable<Target> targets, IReadOnlyList<CredentialProfile> profiles, IEnumerable<ICollector>? collectors = null)
    {
        var list = (collectors ?? All).ToArray();
        var jobs = new List<CollectJob>();
        // Doppelt eingegebene Ziele nur einmal abfragen (sonst doppelte Anmeldungen und Rohdaten).
        foreach (var target in targets.Where(t => !t.Excluded).DistinctBy(t => t.Address.Trim(), StringComparer.OrdinalIgnoreCase))
        {
            foreach (var c in list.Where(c => c.AppliesTo(target)))
            {
                IReadOnlyList<CredentialProfile?> creds = profiles.Where(p => c.CredentialKinds.Contains(p.Kind) && c.Accepts(p)).ToArray();
                // Windows ohne eigenes Profil: angemeldetes Konto (Kerberos) verwenden.
                if (creds.Count == 0 && c.CredentialKinds.Contains(CredentialKind.CurrentUser)) creds = [null];
                if (creds.Count == 0) continue;
                jobs.Add(new CollectJob(target, c, creds));
            }
        }
        return jobs;
    }
}
