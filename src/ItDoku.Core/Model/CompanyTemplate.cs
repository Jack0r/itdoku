using System.Text.Json;
using System.Text.Json.Serialization;

namespace ItDoku.Core.Model;

/// <summary>
/// Company template of the service provider: details, accent color and company logo for cover page, header and footer. Global
/// as company.json in the output folder; the same class serves in the document edits as an override per customer (there an
/// empty field counts as "global value"). The design itself is fixed in code; only what is here is configurable. No secrets;
/// phone and email may be personal data.
/// </summary>
public sealed class CompanyTemplate
{
    public const string FileName = "company.json";
    public const int CurrentVersion = 1;

    /// <summary>Only set in company.json (overrides per customer carry the version of the document edits).</summary>
    public int? Version { get; set; }
    public DateTimeOffset? Saved { get; set; }

    public string? Name { get; set; }
    /// <summary>Multi-line (street, town).</summary>
    public string? Address { get; set; }
    public string? Phone { get; set; }
    public string? Email { get; set; }
    public string? Web { get; set; }
    /// <summary>Accent color as #RRGGBB, as entered; the renderers make it readable if necessary (see AccentColors).</summary>
    public string? AccentColor { get; set; }
    /// <summary>Notice in the footer, e.g. "Confidential".</summary>
    public string? Confidentiality { get; set; }
    /// <summary>File name of the company logo in the same folder (only <see cref="CompanyTemplates.LogoNames"/>); null:
    /// none.</summary>
    public string? Logo { get; set; }

    /// <summary>Per customer only: deliberately no confidentiality notice, even if the company template has one. null:
    /// no.</summary>
    public bool? NoConfidentiality { get; set; }
    /// <summary>Per customer only: deliberately no company logo, even if the company template has one. null: no.</summary>
    public bool? NoLogo { get; set; }

    [JsonIgnore]
    public bool IsEmpty => Fields.All(f => string.IsNullOrWhiteSpace(f.Get(this))) && Logo is null && NoConfidentiality is null && NoLogo is null;

    /// <summary>All text fields with label and maximum length: one place for limits, merging and user interface.</summary>
    public static IReadOnlyList<(string Label, int Max, Func<CompanyTemplate, string?> Get, Action<CompanyTemplate, string?> Set)> Fields => FieldsByLanguage.Value;

    private static readonly PerLanguage<IReadOnlyList<(string Label, int Max, Func<CompanyTemplate, string?> Get, Action<CompanyTemplate, string?> Set)>> FieldsByLanguage = new(() => [
        (Tr("Company name"), RedactionLimits.MaxShortText, t => t.Name, (t, v) => t.Name = v),
        (Tr("Postal address"), MaxAddress, t => t.Address, (t, v) => t.Address = v),
        (Tr("Phone"), RedactionLimits.MaxShortText, t => t.Phone, (t, v) => t.Phone = v),
        (Tr("Email"), RedactionLimits.MaxShortText, t => t.Email, (t, v) => t.Email = v),
        ("Web", RedactionLimits.MaxShortText, t => t.Web, (t, v) => t.Web = v),
        (Tr("Accent color"), RedactionLimits.MaxShortText, t => t.AccentColor, (t, v) => t.AccentColor = v),
        (Tr("Confidentiality notice"), RedactionLimits.MaxShortText, t => t.Confidentiality, (t, v) => t.Confidentiality = v),
    ]);

    public const int MaxAddress = 2_000;

    /// <summary>Field by field: the customer's value, otherwise the global one. The logo is chosen by <see
    /// cref="CompanyTemplates"/> (these are files).</summary>
    public static CompanyTemplate Merge(CompanyTemplate? global, CompanyTemplate? customer)
    {
        var merged = new CompanyTemplate();
        foreach (var f in Fields)
            f.Set(merged, Filled(customer is null ? null : f.Get(customer)) ?? Filled(global is null ? null : f.Get(global)));
        // Clearing only works for the notice (and the logo, see ReportWriter): the other details are hardly ever wanted
        // missing.
        if (customer?.NoConfidentiality == true) merged.Confidentiality = null;
        return merged;
    }

    private static string? Filled(string? s) => string.IsNullOrWhiteSpace(s) ? null : s;

    /// <summary>"#RRGGBB" in upper case; also without "#". null: empty or not a valid color.</summary>
    public static string? NormalizeColor(string? text)
    {
        var s = text?.Trim().TrimStart('#');
        // Exactly six hex digits: the color ends up unchanged in Word XML and CSS (TryParse would let whitespace through).
        if (s is not { Length: 6 } || !s.All(char.IsAsciiHexDigit)) return null;
        return "#" + s.ToUpperInvariant();
    }

    /// <summary>Input errors as messages (length, color); empty: valid.</summary>
    public IReadOnlyList<string> Problems()
    {
        var problems = Fields.Where(f => f.Get(this) is { } v && v.Length > f.Max)
            .Select(f => Tr($"{f.Label}: longer than {f.Max} characters, shorten it.")).ToList();
        if (!string.IsNullOrWhiteSpace(AccentColor) && NormalizeColor(AccentColor) is null)
            problems.Add(Tr("Accent color: enter it as #RRGGBB (e.g. #1F3864)."));
        return problems;
    }

    /// <summary>
    /// Empty fields as null, margins trimmed, valid color unified. An invalid color stays so that <see cref="Problems"/>
    /// reports it instead of silently using the default colors.
    /// </summary>
    internal void Normalize()
    {
        foreach (var f in Fields) f.Set(this, Filled(f.Get(this)?.Trim()));
        AccentColor = NormalizeColor(AccentColor) ?? AccentColor;
        if (Logo is not null && !CompanyTemplates.LogoNames.Contains(Logo)) Logo = null;
        // Only "yes" is saved; "no" is the same as not set.
        if (NoConfidentiality != true) NoConfidentiality = null;
        if (NoLogo != true) NoLogo = null;
    }

    /// <summary>Cleaned override per customer; null if it contains nothing (one place for reading and saving the document
    /// edits).</summary>
    internal static CompanyTemplate? CleanOverride(CompanyTemplate? company)
    {
        if (company is null) return null;
        company.Normalize();
        (company.Version, company.Saved) = (null, null);
        return company.IsEmpty ? null : company;
    }

    public string ToJson() => JsonSerializer.Serialize(this, RunStore.Json);
}

/// <summary>
/// Reading and writing company.json and the company logo; the same rules as for customer.json and edits.json: no links, writing
/// via a temporary file, an unreadable or newer file is never overwritten.
/// </summary>
public static class CompanyTemplates
{
    private static readonly Lock WriteLock = new();

    /// <summary>Fixed names: the logo always lies next to the file, never a path taken from it.</summary>
    public static readonly IReadOnlyList<string> LogoNames = ["company-logo.png", "company-logo.jpg"];

    /// <summary>The file contains only short details; anything above this is broken or foreign.</summary>
    public const int MaxFileBytes = 1024 * 1024;

    /// <summary>
    /// Copy of the effective template in the run folder under its own names: a wrongly chosen run folder (customer or output
    /// folder) must never overwrite or delete company.json and the company logo.
    /// </summary>
    public const string CopyFileName = "template.json";
    public static readonly IReadOnlyList<string> CopyLogoNames = ["template-logo.png", "template-logo.jpg"];

    public static string PathIn(string directory) => Path.Combine(directory, CompanyTemplate.FileName);

    /// <summary>company.json from a folder (output folder); null if there is none. Unreadable or invalid: IOException.</summary>
    public static CompanyTemplate? LoadFrom(string directory) => Read(directory, CompanyTemplate.FileName);

    /// <summary>Copy in the run folder (<see cref="CopyFileName"/>); null if the run was created without a template.</summary>
    public static CompanyTemplate? LoadCopy(string runDirectory) => Read(runDirectory, CopyFileName);

    private static CompanyTemplate? Read(string directory, string fileName)
    {
        if (LocalPaths.IsLink(directory)) throw new IOException(Tr($"{directory} is a link: company template not read."));
        var path = Path.Combine(directory, fileName);
        if (LocalPaths.IsLink(path)) throw new IOException(Tr($"{path} is a link: not read."));
        if (!File.Exists(path)) return null;
        try
        {
            var bytes = CustomerRedactions.ReadAtMost(path, MaxFileBytes)
                        ?? throw new IOException(Tr($"{path} is larger than {MaxFileBytes / 1024 / 1024} MB: not read. The file "
                                                    + $"remains unchanged."));
            var template = JsonSerializer.Deserialize<CompanyTemplate>(CustomerRedactions.DecodeText(bytes), RunStore.Json)
                           ?? throw new IOException(Tr($"{path} is empty."));
            template.Normalize();
            if (template.Problems() is { Count: > 0 } problems)
                throw new IOException(Tr($"{path} contains invalid details: {string.Join(" ", problems)} The file remains unchanged."));
            return template;
        }
        catch (JsonException ex)
        {
            throw new IOException(Tr($"{path} is not readable ({ex.Message}). The file remains unchanged; check or rename it."), ex);
        }
        catch (UnauthorizedAccessException ex)
        {
            throw new IOException(Tr($"{path}: no access ({ex.Message})."), ex);
        }
    }

    /// <summary>Reads fresh, changes and writes as a whole; an unreadable or newer file is never overwritten.</summary>
    public static CompanyTemplate Update(string outputRoot, Action<CompanyTemplate> change)
    {
        lock (WriteLock)
        {
            var template = LoadFrom(outputRoot) ?? new CompanyTemplate();
            if (template.Version > CompanyTemplate.CurrentVersion)
                throw new IOException(Tr($"{PathIn(outputRoot)} comes from a newer ITDoku version (schema {template.Version}): not "
                                         + $"overwritten."));
            change(template);
            // The checkboxes only apply per customer; in the global file they would have no effect.
            (template.NoConfidentiality, template.NoLogo) = (null, null);
            template.Normalize();
            if (template.Problems() is { Count: > 0 } problems)
                throw new InvalidDataException(Tr($"Company template not saved: {string.Join(" ", problems)}"));
            template.Version = CompanyTemplate.CurrentVersion;
            template.Saved = DateTimeOffset.Now;
            AtomicFile.CreateDirectory(outputRoot);
            AtomicFile.RemoveStaleTemps(outputRoot);
            AtomicFile.WriteText(PathIn(outputRoot), template.ToJson());
            return template;
        }
    }

    /// <summary>
    /// Imports a company logo (PNG or JPEG, checked by the file header, at most 2 MB) into the folder and returns the file name
    /// for <see cref="CompanyTemplate.Logo"/>; the other format is removed.
    /// </summary>
    /// <param name="removeOthers">false: the other format stays until the caller has entered the new name (then <see
    /// cref="RemoveLogos"/> with keep); otherwise a failed entry would point to a deleted file.</param>
    public static string ImportLogo(string directory, byte[] content, bool removeOthers = true)
    {
        var name = LogoName(content) ?? throw new InvalidDataException(Tr("The logo must be a PNG or JPEG image."));
        if (content.Length > CustomerRedactions.MaxLogoBytes)
            throw new InvalidDataException(Tr($"The logo is larger than {CustomerRedactions.MaxLogoBytes / 1024 / 1024} MB."));
        // Only the cleaned version is saved, no matter by which route the logo arrives.
        content = ImageMetadata.Strip(content) ?? throw new InvalidDataException(Tr("The logo is not a complete PNG or JPEG image."));
        if (LocalPaths.IsLink(directory)) throw new IOException(Tr($"{directory} is a link: logo not saved."));
        AtomicFile.CreateDirectory(directory);
        AtomicFile.Write(Path.Combine(directory, name), content);
        if (removeOthers) RemoveLogos(directory, keep: name);
        return name;
    }

    /// <summary>Remove company logo files in the folder (only regular files under the fixed names).</summary>
    public static void RemoveLogos(string directory, string? keep = null) => Remove(directory, LogoNames.Where(n => n != keep));

    /// <summary>Regular files only; a link under the name is never touched.</summary>
    private static void Remove(string directory, IEnumerable<string> names)
    {
        // Independent of the callers' order: never delete anything in a linked folder.
        if (LocalPaths.IsLink(directory)) return;
        foreach (var name in names)
        {
            var path = Path.Combine(directory, name);
            if (!LocalPaths.IsLink(path) && File.Exists(path)) File.Delete(path);
        }
    }

    /// <summary>The entered company logo; null if none is entered, none is there or it is not (or no longer) valid.</summary>
    public static byte[]? ReadLogo(string directory, CompanyTemplate? template) =>
        template?.Logo is { } name && LogoNames.Contains(name) ? ReadImage(directory, name, n => n) : null;

    /// <summary>Logo of the copy in the run folder (the format is in the file name); null: none.</summary>
    public static byte[]? ReadCopyLogo(string runDirectory) =>
        CopyLogoNames.Select(n => ReadImage(runDirectory, n, CopyName)).FirstOrDefault(b => b is not null);

    /// <summary>Image under a fixed name; null if it is missing, is a link or its content does not match the name.</summary>
    private static byte[]? ReadImage(string directory, string name, Func<string, string> nameOf)
    {
        var path = Path.Combine(directory, name);
        if (LocalPaths.IsLink(path) || !File.Exists(path)) return null;
        try
        {
            var bytes = CustomerRedactions.ReadAtMost(path, CustomerRedactions.MaxLogoBytes);
            // Logos imported earlier also go into the document without metadata; an unreadable structure counts as invalid
            // (otherwise the metadata would come along precisely then).
            return bytes is not null && LogoName(bytes) is { } n && nameOf(n) == name ? ImageMetadata.Strip(bytes) : null;
        }
        catch (UnauthorizedAccessException ex)
        {
            throw new IOException(Tr($"{path}: no access ({ex.Message})."), ex);
        }
    }

    private static string CopyName(string logoName) => logoName.Replace("company-logo", "template-logo", StringComparison.Ordinal);

    /// <summary>
    /// The template effective at creation time (already merged) including logo as a copy in the run folder: the run comparison
    /// (and a rewrite when there is no template anymore, e.g. with a moved run) shows the same document as last time.
    /// </summary>
    public static void WriteCopy(string runDirectory, CompanyTemplate template, byte[]? logo)
    {
        var copy = JsonSerializer.Deserialize<CompanyTemplate>(template.ToJson(), RunStore.Json)!;
        copy.Logo = null;
        copy.Version = CompanyTemplate.CurrentVersion;
        var logoName = logo is not null && LogoName(logo) is { } n ? CopyName(n) : null;
        if (logoName is not null) AtomicFile.Write(Path.Combine(runDirectory, logoName), logo!);
        AtomicFile.WriteText(Path.Combine(runDirectory, CopyFileName), copy.ToJson());
        Remove(runDirectory, CopyLogoNames.Where(x => x != logoName));
    }

    /// <summary>Remove the copy including logo (the template has become empty).</summary>
    public static void RemoveCopy(string runDirectory) => Remove(runDirectory, [CopyFileName, .. CopyLogoNames]);

    /// <summary>File name according to the file header; null: neither PNG nor JPEG.</summary>
    public static string? LogoName(ReadOnlySpan<byte> content) =>
        CustomerRedactions.LogoName(content) is { } n ? $"company-{n}" : null;
}
