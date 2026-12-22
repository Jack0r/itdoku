namespace ItDoku.Core.Model;

public enum RunEventLevel { Info, Step, Success, Warning, Error }

/// <summary>
/// Progress message for UI, console and run.log,
/// e.g. "[12/48] srv-dc01 · windows · Reading services".
/// </summary>
public sealed record RunEvent(
    DateTimeOffset Time,
    RunEventLevel Level,
    string Message,
    string? Target = null,
    string? Collector = null,
    int? Completed = null,
    int? Total = null)
{
    public static RunEvent Info(string message) => new(DateTimeOffset.Now, RunEventLevel.Info, message);

    public string Format()
    {
        var counter = Completed is not null && Total is not null ? $"[{Completed}/{Total}] " : "";
        var where = string.Join(" · ", new[] { Target, Collector }.Where(s => !string.IsNullOrEmpty(s)));
        return $"{Time:HH:mm:ss} {counter}{(where.Length > 0 ? where + " · " : "")}{Message}";
    }
}
