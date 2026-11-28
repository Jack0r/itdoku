using System.Collections.Concurrent;

namespace ItDoku.Collectors.Engine;

/// <summary>
/// Was ein Auftrag tut, während er auf einen anderen wartet: Parallel-Platz freigeben und das eigene Zeitlimit
/// anhalten (vorher), beides zurückholen (nachher). Gewartet wird mit dem Abbruch des ganzen Laufs.
/// </summary>
public sealed record SharedWait(Action BeforeWait, Func<Task> AfterWait, CancellationToken WaitToken);

/// <summary>
/// Abstimmung zwischen den Aufträgen eines Laufs, z. B. damit domänenweite AD-Daten bei mehreren
/// Domänencontrollern nur einmal gelesen werden. Gilt genau für einen Lauf (keine statischen Daten).
/// </summary>
public sealed class RunShared
{
    private sealed class Slot
    {
        public SemaphoreSlim Lock { get; } = new(1, 1);
        public volatile bool Done;
    }

    private readonly ConcurrentDictionary<string, Slot> _slots = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Führt <paramref name="action"/> für einen Schlüssel höchstens einmal erfolgreich aus. Wer zuerst kommt,
    /// liest; die übrigen warten. Meldet die Aktion „nicht geschafft“ (<c>false</c>, z. B. Kernabfrage gescheitert)
    /// oder wirft sie, versucht es der nächste Auftrag selbst: So fehlen die Domänendaten nur, wenn kein
    /// einziger DC sie liefern konnte.
    /// </summary>
    /// <returns><c>true</c>, wenn dieser Aufruf die Aktion ausgeführt hat (auch wenn sie nicht geschafft wurde).</returns>
    public async Task<bool> OnceAsync(string key, Func<Task<bool>> action, CancellationToken ct, SharedWait? wait = null)
    {
        var slot = _slots.GetOrAdd(key, _ => new Slot());
        if (slot.Done) return false;
        if (!slot.Lock.Wait(0, CancellationToken.None))
        {
            if (wait is null)
            {
                await slot.Lock.WaitAsync(ct).ConfigureAwait(false);
            }
            else
            {
                wait.BeforeWait();
                try
                {
                    await slot.Lock.WaitAsync(wait.WaitToken).ConfigureAwait(false);
                }
                finally
                {
                    // Auch bei Abbruch: Platz und Zeitlimit zurück, damit der Aufrufer im Gleichgewicht bleibt.
                    await wait.AfterWait().ConfigureAwait(false);
                }
            }
        }
        try
        {
            if (slot.Done) return false;
            slot.Done = await action().ConfigureAwait(false);
            return true;
        }
        finally
        {
            slot.Lock.Release();
        }
    }

    /// <summary>
    /// Gibt ein erledigtes Ergebnis wieder frei, wenn der Auftrag, der es gelesen hat, seine Daten verwirft
    /// (Wechsel auf das nächste Zugangsprofil). Sonst fehlte es für den ganzen Lauf.
    /// </summary>
    public void Release(string key)
    {
        if (_slots.TryGetValue(key, out var slot)) slot.Done = false;
    }
}
