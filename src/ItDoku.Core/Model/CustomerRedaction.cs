using System.Text;
using System.Text.Json;

namespace ItDoku.Core.Model;

/// <summary>
/// Document edits per customer (edits.json in the customer folder next to customer.json): what the technician sets on the
/// document by hand and what every new run takes over. Stored next to, not inside the document, so that a new run does not
/// overwrite the work.
/// No secrets; contact persons are personal data and, like all customer data, stay in the customer folder.
/// </summary>
public sealed class CustomerRedaction
{
    public const string FileName = "edits.json";
    /// <summary>
    /// 2: with company details per customer (<see cref="Company"/>); 3: additionally with "no notice" or "no company logo". An
    /// older ITDoku then does not overwrite the file (it would not know the details and would lose them). Without them it
    /// remains 1 or 2.
    /// </summary>
    public const int CurrentVersion = 3;

    public int Version { get; set; } = CurrentVersion;
    public string Customer { get; set; } = "";
    public DateTimeOffset? Saved { get; set; }

    /// <summary>Text at the start of the document (chapter "Introduction"); empty: no chapter.</summary>
    public string? Introduction { get; set; }
    /// <summary>Per chapter (fixed ID, see DocumentBuilder): hidden, own introduction and assessment.</summary>
    public List<ChapterRedaction> Chapters { get; set; } = [];
    /// <summary>Hidden devices with the attributes by which they are recognized again in later runs.</summary>
    public List<HiddenDevice> HiddenDevices { get; set; } = [];
    public List<RedactionContact> Contacts { get; set; } = [];
    /// <summary>File name of the logo in the customer folder (only <see cref="CustomerRedactions.LogoNames"/>); null: no
    /// logo.</summary>
    public string? Logo { get; set; }

    /// <summary>Decisions on suggested findings per key (accepted or dismissed); open ones are not listed.</summary>
    public List<FindingChoice> Findings { get; set; } = [];
    /// <summary>Findings the technician enters themselves (without a rule).</summary>
    public List<ManualFinding> ManualFindings { get; set; } = [];
    /// <summary>Thresholds of the finding rules for this customer; empty: default.</summary>
    public FindingThresholds Thresholds { get; set; } = new();
    /// <summary>
    /// Company details for this customer only; every empty field counts as the value of the company template in the output
    /// folder. An own company logo only applies if <see cref="CompanyTemplate.Logo"/> names it and it lies as
    /// company-logo.png/.jpg in the customer folder.
    /// null: everything like the company template.
    /// </summary>
    public CompanyTemplate? Company { get; set; }

    public FindingChoice? Finding(string key) => Findings.FirstOrDefault(f => string.Equals(f.Key, key, StringComparison.OrdinalIgnoreCase));

    public ChapterRedaction? Chapter(string id) => Chapters.FirstOrDefault(c => string.Equals(c.Id, id, StringComparison.OrdinalIgnoreCase));

    public string ToJson() => JsonSerializer.Serialize(this, RunStore.Json);

    /// <summary>
    /// Exceeded limits (<see cref="RedactionLimits"/>) as messages, one per kind of field; empty if everything fits. Lengths
    /// are only checked for input: keys of suggestions as well as label and attributes of hidden devices come from the device,
    /// an overlong value there would otherwise prevent every save without anything one can do. For them only the size of the
    /// file applies.
    /// </summary>
    public IReadOnlyList<string> LimitProblems()
    {
        var problems = new List<string>();
        var tooLong = new Dictionary<string, (int Count, int Max)>();
        void Count(string what, int count, int max)
        {
            if (count > max) problems.Add(Tr($"{what}: {count} entries, at most {max}."));
        }
        void Text(string what, string? text, int max)
        {
            if (text is null || text.Length <= max) return;
            tooLong[what] = (tooLong.GetValueOrDefault(what).Count + 1, max);
        }
        Text(Tr("Introduction"), Introduction, RedactionLimits.MaxLongText);
        Count(Tr("Chapter"), Chapters.Count, RedactionLimits.MaxChapters);
        foreach (var c in Chapters)
        {
            Text(Tr("Identifier of a chapter"), c.Id, RedactionLimits.MaxShortText);
            Text(Tr("Introduction of a chapter"), c.Introduction, RedactionLimits.MaxLongText);
            Text(Tr("Assessment of a chapter"), c.Assessment, RedactionLimits.MaxLongText);
        }
        Count(Tr("Hidden devices"), HiddenDevices.Count, RedactionLimits.MaxHiddenDevices);
        if (HiddenDevices.Any(d => new[] { d.Serials, d.Macs, d.Names, d.Addresses }.Any(l => l.Count > RedactionLimits.MaxDeviceFacts)))
            problems.Add(Tr($"A hidden device has more than {RedactionLimits.MaxDeviceFacts} attributes of one kind."));
        Count(Tr("Contacts"), Contacts.Count, RedactionLimits.MaxContacts);
        foreach (var c in Contacts)
            foreach (var v in new[] { c.Name, c.Role, c.Phone, c.Email })
                Text(Tr("Detail of a contact"), v, RedactionLimits.MaxShortText);
        Text("Logo", Logo, RedactionLimits.MaxShortText);
        Count(Tr("Decisions on suggested findings"), Findings.Count, RedactionLimits.MaxFindingChoices);
        foreach (var f in Findings)
            Text(Tr("Recommendation for a suggested finding"), f.Recommendation, RedactionLimits.MaxFindingText);
        Count(Tr("Own findings"), ManualFindings.Count, RedactionLimits.MaxManualFindings);
        foreach (var m in ManualFindings)
        {
            Text(Tr("Text of an own finding"), m.Text, RedactionLimits.MaxFindingText);
            Text(Tr("Subject of an own finding"), m.Subject, RedactionLimits.MaxShortText);
            Text(Tr("Recommendation of an own finding"), m.Recommendation, RedactionLimits.MaxFindingText);
        }
        if (Company is not null) problems.AddRange(Company.Problems().Select(p => Tr($"Customer's company details – {p}")));
        foreach (var (what, (count, max)) in tooLong)
            problems.Add(count == 1 ? Tr($"{what}: longer than {max} characters, shorten it.") : Tr($"{what}: {count} entries longer than {max} characters, "
                                                                         + $"shorten them."));
        return problems;
    }
}

/// <summary>
/// Limits of the document edits: the file can be edited by hand and is taken into every document; a huge or damaged file should
/// not blow up memory and document. Generously chosen, far beyond normal use; deliberately not a setting (protective limit like
/// the size of the logo).
/// </summary>
public static class RedactionLimits
{
    public const int MaxFileBytes = 8 * 1024 * 1024;
    /// <summary>Introduction of the document, introduction and assessment per chapter.</summary>
    public const int MaxLongText = 20_000;
    /// <summary>Text and recommendation of a finding.</summary>
    public const int MaxFindingText = 4_000;
    /// <summary>Contact person, subject, ID of a chapter.</summary>
    public const int MaxShortText = 500;
    public const int MaxChapters = 100;
    public const int MaxHiddenDevices = 5_000;
    public const int MaxDeviceFacts = 100;
    public const int MaxContacts = 50;
    /// <summary>A decision needs about 150–300 bytes indented: so the file stays below <see cref="MaxFileBytes"/>.</summary>
    public const int MaxFindingChoices = 20_000;
    public const int MaxManualFindings = 1_000;
}

public sealed class ChapterRedaction
{
    public string Id { get; set; } = "";
    public bool Hidden { get; set; }
    /// <summary>Appears at the start of the chapter.</summary>
    public string? Introduction { get; set; }
    /// <summary>Appears at the end of the chapter under "Assessment".</summary>
    public string? Assessment { get; set; }

    public bool IsEmpty => !Hidden && string.IsNullOrWhiteSpace(Introduction) && string.IsNullOrWhiteSpace(Assessment);
}

/// <summary>Attributes as in the run comparison: serial number before MAC before name before address.</summary>
public sealed class HiddenDevice
{
    /// <summary>Display name at the time of hiding (only for the list, never for recognition).</summary>
    public string Label { get; set; } = "";
    public List<string> Serials { get; set; } = [];
    public List<string> Macs { get; set; } = [];
    public List<string> Names { get; set; } = [];
    public List<string> Addresses { get; set; } = [];
}

public enum ContactSide { Customer, Provider }

public enum FindingPriority { High, Medium, Low }

public enum FindingDecision { Accepted, Rejected }

/// <summary>Decision on a suggestion; applies across runs because the key contains only rule, device and object.</summary>
public sealed class FindingChoice
{
    public string Key { get; set; } = "";
    public FindingDecision Decision { get; set; }
    /// <summary>Own priority; null: that of the rule.</summary>
    public FindingPriority? Priority { get; set; }
    /// <summary>Own recommendation; null: that of the rule.</summary>
    public string? Recommendation { get; set; }
}

public sealed class ManualFinding
{
    public FindingPriority Priority { get; set; } = FindingPriority.Medium;
    public string Text { get; set; } = "";
    public string? Subject { get; set; }
    public string? Recommendation { get; set; }
}

/// <summary>
/// Thresholds of the finding rules per customer; null: default. The defaults match the notes the document already gives (10%
/// free; UPS battery age from the run), otherwise common values.
/// </summary>
public sealed class FindingThresholds
{
    public const int DefaultSnapshotDays = 30;
    public const int DefaultCertificateDays = 30;
    public const int DefaultLicenseDays = 60;
    public const int DefaultFreePercent = 10;
    public const int DefaultConfigBackupDays = 7;
    public const int DefaultKrbtgtDays = 180;
    public const int DefaultHotfixDays = 60;
    public const int DefaultDefenderDays = 7;

    public int? SnapshotDays { get; set; }
    /// <summary>null: the UPS threshold of the run (like the note in the UPS chapter).</summary>
    public int? UpsBatteryYears { get; set; }
    public int? CertificateDays { get; set; }
    public int? LicenseDays { get; set; }
    public int? FreePercent { get; set; }
    public int? ConfigBackupDays { get; set; }
    public int? KrbtgtDays { get; set; }
    public int? HotfixDays { get; set; }
    public int? DefenderDays { get; set; }

    /// <summary>All thresholds with limits: one place for checking, cleanup and user interface.</summary>
    /// <remarks>Default null: for UPS battery age the threshold of the run.</remarks>
    public static IReadOnlyList<(string Label, string Unit, int? Default, int Min, int Max, Func<FindingThresholds, int?> Get, Action<FindingThresholds, int?> Set)> Fields => FieldsByLanguage.Value;

    private static readonly PerLanguage<IReadOnlyList<(string Label, string Unit, int? Default, int Min, int Max, Func<FindingThresholds, int?> Get, Action<FindingThresholds, int?> Set)>> FieldsByLanguage = new(() => [
        (Tr("Snapshot age"), Tr("days"), DefaultSnapshotDays, 1, 3650, t => t.SnapshotDays, (t, v) => t.SnapshotDays = v),
        (Tr("UPS battery age"), Tr("years"), null, 1, 15, t => t.UpsBatteryYears, (t, v) => t.UpsBatteryYears = v),
        (Tr("Certificate expiry"), Tr("days"), DefaultCertificateDays, 1, 3650, t => t.CertificateDays, (t, v) => t.CertificateDays = v),
        (Tr("License expiry"), Tr("days"), DefaultLicenseDays, 1, 3650, t => t.LicenseDays, (t, v) => t.LicenseDays = v),
        (Tr("Free space"), "%", DefaultFreePercent, 1, 99, t => t.FreePercent, (t, v) => t.FreePercent = v),
        (Tr("Configuration backup"), Tr("days"), DefaultConfigBackupDays, 1, 3650, t => t.ConfigBackupDays, (t, v) => t.ConfigBackupDays = v),
        (Tr("krbtgt password"), Tr("days"), DefaultKrbtgtDays, 1, 3650, t => t.KrbtgtDays, (t, v) => t.KrbtgtDays = v),
        (Tr("Windows updates"), Tr("days"), DefaultHotfixDays, 1, 3650, t => t.HotfixDays, (t, v) => t.HotfixDays = v),
        (Tr("Defender signatures"), Tr("days"), DefaultDefenderDays, 1, 3650, t => t.DefenderDays, (t, v) => t.DefenderDays = v),
    ]);

    /// <summary>Errors as text; empty: valid.</summary>
    public IEnumerable<string> Validate() =>
        Fields.Where(f => f.Get(this) is { } v && (v < f.Min || v > f.Max)).Select(f => Tr($"{f.Label}: {f.Min} to {f.Max} {f.Unit}."));

    /// <summary>Values outside the limits count as default.</summary>
    public void Sanitize()
    {
        foreach (var f in Fields)
            if (f.Get(this) is { } v && (v < f.Min || v > f.Max)) f.Set(this, null);
    }
}

public sealed class RedactionContact
{
    public ContactSide Side { get; set; }
    public string Name { get; set; } = "";
    public string? Role { get; set; }
    public string? Phone { get; set; }
    public string? Email { get; set; }
}

/// <summary>Reading and writing edits.json and the logo; the same rules as for customer.json.</summary>
public static class CustomerRedactions
{
    private static readonly Lock WriteLock = new();

    /// <summary>Fixed file names: the logo always lies in the customer folder, never a path taken from the file.</summary>
    public static readonly IReadOnlyList<string> LogoNames = ["logo.png", "logo.jpg"];

    /// <summary>Upper limit for the logo: it is in every document (Word and as data in the HTML file).</summary>
    public const int MaxLogoBytes = 2 * 1024 * 1024;

    public static string PathIn(string customerDirectory) => Path.Combine(customerDirectory, CustomerRedaction.FileName);

    /// <summary>Document edits of the customer; null if there are none. Unreadable or foreign: IOException.</summary>
    public static CustomerRedaction? Load(string outputRoot, string customer) => LoadFrom(RunStore.CustomerDirectory(outputRoot, customer), customer);

    /// <summary>Like <see cref="Load"/>, from a folder: the customer folder or the copy in the run folder.</summary>
    public static CustomerRedaction? LoadFrom(string dir, string customer)
    {
        // As with the customer profile: a folder that is a link may point to a share.
        if (LocalPaths.IsLink(dir)) throw new IOException(Tr($"{dir} is a link: document edits not read."));
        var path = PathIn(dir);
        var redaction = Read(path);
        if (redaction is not null && !CustomerProfiles.SameCustomer(redaction.Customer, customer))
            throw new IOException(Tr($"{path} belongs to the customer \"{redaction.Customer}\" (same folder name)."));
        return redaction;
    }

    /// <summary>Reads fresh, changes and writes as a whole; an unreadable or newer file is never overwritten.</summary>
    public static CustomerRedaction Update(string outputRoot, string customer, Action<CustomerRedaction> change)
    {
        var dir = RunStore.CustomerDirectory(outputRoot, customer);
        lock (WriteLock)
        {
            var redaction = Load(outputRoot, customer) ?? new CustomerRedaction { Customer = customer };
            if (redaction.Version > CustomerRedaction.CurrentVersion)
                throw new IOException(Tr($"{PathIn(dir)} comes from a newer ITDoku version (schema {redaction.Version}): not "
                                         + $"overwritten."));
            var name = redaction.Customer.Length > 0 ? redaction.Customer : customer;
            change(redaction);
            redaction.Customer = name;
            redaction.Chapters = redaction.Chapters.Where(c => !c.IsEmpty).ToList();
            redaction.Company = CompanyTemplate.CleanOverride(redaction.Company);
            if (redaction.LimitProblems() is { Count: > 0 } problems)
                throw new InvalidDataException(Tr($"Invalid document edits: {string.Join(" ", problems)}"));
            // Structure 2 only with company details: only then would an older ITDoku lose something when saving and must not
            // overwrite.
            redaction.Version = redaction.Company switch
            {
                null => 1,
                { NoConfidentiality: true } or { NoLogo: true } => 3,
                _ => 2,
            };
            redaction.Saved = DateTimeOffset.Now;
            var json = redaction.ToJson();
            // Never write a file that reading rejects afterwards: the document edits would then be blocked.
            if (Encoding.UTF8.GetByteCount(json) > RedactionLimits.MaxFileBytes)
                throw new InvalidDataException(Tr($"Too large for the document edits: the file would be larger than "
                                                  + $"{RedactionLimits.MaxFileBytes / 1024 / 1024} MB."));
            AtomicFile.CreateDirectory(dir);
            AtomicFile.RemoveStaleTemps(dir);
            AtomicFile.WriteText(PathIn(dir), json);
            return redaction;
        }
    }

    /// <summary>
    /// Imports a logo (PNG or JPEG, checked by the file header, not by the extension) into the customer folder and returns the
    /// file name for <see cref="CustomerRedaction.Logo"/>. The other format is removed so that only one logo is there.
    /// </summary>
    public static string ImportLogo(string outputRoot, string customer, byte[] content)
    {
        var name = LogoName(content) ?? throw new InvalidDataException(Tr("The logo must be a PNG or JPEG image."));
        if (content.Length > MaxLogoBytes) throw new InvalidDataException(Tr($"The logo is larger than {MaxLogoBytes / 1024 / 1024} MB."));
        // Only the cleaned version is saved, no matter by which route the logo arrives.
        content = ImageMetadata.Strip(content) ?? throw new InvalidDataException(Tr("The logo is not a complete PNG or JPEG image."));
        var dir = RunStore.CustomerDirectory(outputRoot, customer);
        if (LocalPaths.IsLink(dir)) throw new IOException(Tr($"{dir} is a link: logo not saved."));
        AtomicFile.CreateDirectory(dir);
        AtomicFile.Write(Path.Combine(dir, name), content);
        RemoveOtherLogos(dir, name);
        return name;
    }

    /// <summary>
    /// Copy of the document edits applied at creation time including logo in the run folder: a later rewrite (run comparison,
    /// <c>report</c>) shows the same document, even if the customer's document edits have changed in the meantime.
    /// </summary>
    public static void WriteCopy(string runDirectory, CustomerRedaction redaction, byte[]? logo)
    {
        var name = logo is null ? null : LogoName(logo);
        var copy = JsonSerializer.Deserialize<CustomerRedaction>(redaction.ToJson(), RunStore.Json)!;
        copy.Logo = name;
        if (name is not null) AtomicFile.Write(Path.Combine(runDirectory, name), logo!);
        AtomicFile.WriteText(PathIn(runDirectory), copy.ToJson());
        RemoveOtherLogos(runDirectory, name);
    }

    /// <summary>Delete only a regular file; a link under the name is never touched.</summary>
    private static void RemoveOtherLogos(string dir, string? keep)
    {
        foreach (var other in LogoNames.Where(n => n != keep))
        {
            var path = Path.Combine(dir, other);
            if (!LocalPaths.IsLink(path) && File.Exists(path)) File.Delete(path);
        }
    }

    /// <summary>The customer's logo; null if none is entered, none is there or it is not (or no longer) valid.</summary>
    public static byte[]? ReadLogo(string customerDirectory, CustomerRedaction redaction)
    {
        if (redaction.Logo is not { } name || !LogoNames.Contains(name)) return null;
        var path = Path.Combine(customerDirectory, name);
        if (LocalPaths.IsLink(path) || !File.Exists(path)) return null;
        try
        {
            var bytes = ReadAtMost(path, MaxLogoBytes);
            // Logos imported earlier also go into the document without metadata; an unreadable structure counts as invalid
            // (otherwise the metadata would come along precisely then).
            return bytes is not null && LogoName(bytes) == name ? ImageMetadata.Strip(bytes) : null;
        }
        catch (UnauthorizedAccessException ex)
        {
            throw new IOException(Tr($"{path}: no access ({ex.Message})."), ex);
        }
    }

    /// <summary>
    /// Reads a file in one go and at most <paramref name="max"/> bytes; null if it is larger. The size is checked while
    /// reading, not before: the file may change in between.
    /// </summary>
    public static byte[]? ReadAtMost(string path, int max)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        // Buffer by the current size, not by the limit: otherwise 8 MB every time for a small file.
        using var content = new MemoryStream((int)Math.Min(stream.Length, max) + 1);
        var chunk = new byte[81_920];
        int read;
        while ((read = stream.Read(chunk, 0, chunk.Length)) > 0)
        {
            if (content.Length + read > max) return null;
            content.Write(chunk, 0, read);
        }
        return content.ToArray();
    }

    /// <summary>
    /// Text according to the byte order mark (UTF-8, UTF-16, UTF-32), otherwise UTF-8: files saved by hand with Windows
    /// PowerShell 5.1 are UTF-16 and should stay readable.
    /// </summary>
    internal static string DecodeText(byte[] bytes)
    {
        using var reader = new StreamReader(new MemoryStream(bytes), Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
        return reader.ReadToEnd();
    }

    /// <summary>File name according to the file header; null: neither PNG nor JPEG.</summary>
    public static string? LogoName(ReadOnlySpan<byte> content) =>
        content.StartsWith((ReadOnlySpan<byte>)[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]) ? "logo.png"
        : content.StartsWith((ReadOnlySpan<byte>)[0xFF, 0xD8, 0xFF]) ? "logo.jpg"
        : null;

    private static CustomerRedaction? Read(string path)
    {
        if (LocalPaths.IsLink(path)) throw new IOException(Tr($"{path} is a link: not read."));
        if (!File.Exists(path)) return null;
        try
        {
            var bytes = ReadAtMost(path, RedactionLimits.MaxFileBytes)
                        ?? throw new IOException(Tr($"{path} is larger than {RedactionLimits.MaxFileBytes / 1024 / 1024} MB: not "
                                                    + $"read. The file remains unchanged; check or rename it."));
            var redaction = JsonSerializer.Deserialize<CustomerRedaction>(DecodeText(bytes), RunStore.Json)
                            ?? throw new IOException(Tr($"{path} is empty."));
            Normalize(redaction);
            // Do not silently truncate texts that are too long: they would be lost at the next save.
            if (redaction.LimitProblems() is { Count: > 0 } problems)
                throw new IOException(Tr($"{path} exceeds limits: {string.Join(" ", problems)} The file remains unchanged."));
            return redaction;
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

    /// <summary>Files edited by hand may contain null lists and empty entries.</summary>
    private static void Normalize(CustomerRedaction r)
    {
        r.Customer ??= "";
        r.Chapters = (r.Chapters ?? []).Where(c => c is not null && !string.IsNullOrWhiteSpace(c.Id)).ToList();
        r.HiddenDevices = (r.HiddenDevices ?? []).Where(d => d is not null).ToList();
        foreach (var d in r.HiddenDevices)
        {
            d.Label ??= "";
            d.Serials = CustomerProfiles.Clean(d.Serials);
            d.Macs = CustomerProfiles.Clean(d.Macs);
            d.Names = CustomerProfiles.Clean(d.Names);
            d.Addresses = CustomerProfiles.Clean(d.Addresses);
        }
        // Without a single attribute the entry could never be matched.
        r.HiddenDevices.RemoveAll(d => d.Serials.Count + d.Macs.Count + d.Names.Count + d.Addresses.Count == 0);
        r.Contacts = (r.Contacts ?? []).Where(c => c is not null && !string.IsNullOrWhiteSpace(c.Name)).ToList();
        r.Company = CompanyTemplate.CleanOverride(r.Company);
        // Values entered by hand: unknown decisions are dropped, unknown priorities count as that of the rule, duplicate keys
        // count once (the first, as when looking up).
        r.Findings = (r.Findings ?? []).Where(f => f is not null && !string.IsNullOrWhiteSpace(f.Key) && Enum.IsDefined(f.Decision))
            .DistinctBy(f => f.Key, StringComparer.OrdinalIgnoreCase).ToList();
        foreach (var f in r.Findings.Where(f => f.Priority is { } p && !Enum.IsDefined(p))) f.Priority = null;
        r.ManualFindings = (r.ManualFindings ?? []).Where(f => f is not null && !string.IsNullOrWhiteSpace(f.Text)).ToList();
        foreach (var m in r.ManualFindings.Where(m => !Enum.IsDefined(m.Priority))) m.Priority = FindingPriority.Medium;
        r.Thresholds ??= new FindingThresholds();
        // Invalid thresholds (entered by hand) count as default instead of silently switching rules off.
        r.Thresholds.Sanitize();
    }
}
