namespace ItDoku.Core;

public enum CheckStatus { Ok, Info, Warning, Error }

/// <summary>Ergebnis einer Vorabprüfung, verständlich für den Techniker formuliert.</summary>
public sealed record PreflightResult(string Name, CheckStatus Status, string Message);
