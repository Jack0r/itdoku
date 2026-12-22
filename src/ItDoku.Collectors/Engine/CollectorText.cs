using ItDoku.Core;

namespace ItDoku.Collectors.Engine;

/// <summary>Text rules shared by several collectors (vSphere, RVTools, Proxmox).</summary>
internal static class CollectorText
{
    /// <summary>Longer free texts (notes) are truncated so that a single field does not blow up the document.</summary>
    internal const int MaxTextLength = 4000;

    internal static string? Shorten(string? text) =>
        TextLimit.ShortenOrNull(text, MaxTextLength);

    /// <summary>License and subscription keys: only the end, never the whole value.</summary>
    internal static string? MaskKey(string key)
    {
        var clean = key.Trim();
        if (clean.Length == 0) return null;
        // Evaluation licenses have the key "00000-…"; a short value is never shown in full.
        return clean.Length > 10 ? "…" + clean[^5..] : "…";
    }
}
