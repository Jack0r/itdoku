namespace ItDoku.Collectors.Engine;

/// <summary>Textregeln, die mehrere Collectors teilen (vSphere, RVTools, Proxmox).</summary>
internal static class CollectorText
{
    /// <summary>Längere Freitexte (Notizen) werden gekürzt, damit ein einzelnes Feld das Dokument nicht sprengt.</summary>
    internal const int MaxTextLength = 4000;

    internal static string? Shorten(string? text) =>
        text is { Length: > MaxTextLength } ? text[..MaxTextLength] + "…" : text;

    /// <summary>Lizenz- und Subscription-Schlüssel: nur das Ende, nie der ganze Wert.</summary>
    internal static string? MaskKey(string key)
    {
        var clean = key.Trim();
        if (clean.Length == 0) return null;
        // Testlizenzen haben den Schlüssel „00000-…“; ein kurzer Wert wird nie ganz gezeigt.
        return clean.Length > 10 ? "…" + clean[^5..] : "…";
    }
}
