namespace ItDoku.Core;

public enum CheckStatus { Ok, Info, Warning, Error }

/// <summary>Result of a preflight check, worded so the technician can understand it.</summary>
public sealed record PreflightResult(string Name, CheckStatus Status, string Message);
