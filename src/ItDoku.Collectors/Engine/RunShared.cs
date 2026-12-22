using System.Collections.Concurrent;

namespace ItDoku.Collectors.Engine;

/// <summary>
/// What a job does while waiting for another one: release the parallel slot and pause its own time limit (before), get both
/// back (after). Waiting uses the cancellation of the whole run.
/// </summary>
public sealed record SharedWait(Action BeforeWait, Func<Task> AfterWait, CancellationToken WaitToken);

/// <summary>
/// Coordination between the jobs of a run, e.g. so that domain-wide AD data is read only once with several domain controllers.
/// Applies to exactly one run (no static data).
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
    /// Runs <paramref name="action"/> successfully at most once per key. Whoever comes first reads; the others wait. If the
    /// action reports "not managed" (<c>false</c>, e.g. core query failed) or throws, the next job tries itself: so the domain
    /// data is only missing if not a single DC could supply it.
    /// </summary>
    /// <returns><c>true</c> if this call ran the action (even if it did not succeed).</returns>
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
                    // Also on cancel: slot and time limit back, so that the caller stays balanced.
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

    private readonly ConcurrentDictionary<string, CountdownTask> _groups = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, ConcurrentDictionary<string, string>> _published = new(StringComparer.OrdinalIgnoreCase);

    private sealed class CountdownTask(int count)
    {
        private int _open = count;
        public TaskCompletionSource Done { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public void One()
        {
            if (Interlocked.Decrement(ref _open) <= 0) Done.TrySetResult();
        }
    }

    /// <summary>By the runner before the start: there are this many jobs of this collector (see <see
    /// cref="WaitForAsync"/>).</summary>
    public void Expect(string collector, int count)
    {
        var group = _groups.GetOrAdd(collector, _ => new CountdownTask(count));
        if (count <= 0) group.Done.TrySetResult();
    }

    /// <summary>By the runner at the end of every job, whatever the result.</summary>
    public void Finished(string collector)
    {
        if (_groups.TryGetValue(collector, out var group)) group.One();
    }

    /// <summary>Waits until all jobs of the collector are finished; done immediately if there are none.</summary>
    public Task WaitForAsync(string collector, CancellationToken ct) =>
        _groups.TryGetValue(collector, out var group) ? group.Done.Task.WaitAsync(ct) : Task.CompletedTask;

    /// <summary>Stores a value for other jobs (e.g. the addresses of the hosts a vCenter manages).</summary>
    /// <param name="replace">Replace the source of an already stored value (e.g. who last read a cluster after a discarded
    /// attempt was released); otherwise the first applies.</param>
    public void Publish(string key, string value, string source, bool replace = false)
    {
        var values = _published.GetOrAdd(key, _ => new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase));
        if (replace) values[value] = source;
        else values.TryAdd(value, source);
    }

    /// <summary>Stored values with their source; empty if none.</summary>
    public IReadOnlyDictionary<string, string> Published(string key) =>
        _published.TryGetValue(key, out var values) ? values : new Dictionary<string, string>();

    /// <summary>
    /// Releases a completed result again if the job that read it discards its data (switch to the next credential profile).
    /// Otherwise it would be missing for the whole run.
    /// </summary>
    public void Release(string key)
    {
        if (_slots.TryGetValue(key, out var slot)) slot.Done = false;
    }
}
