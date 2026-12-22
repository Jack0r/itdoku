using CommunityToolkit.Mvvm.ComponentModel;
using ItDoku.Core;
using ItDoku.Core.Model;

namespace ItDoku.ViewModels;

/// <summary>Entry of the language selection; each language is written in itself.</summary>
public sealed record LanguageOption(Language Value, string Label)
{
    public static IReadOnlyList<LanguageOption> Options { get; } = [new(Language.English, "English"), new(Language.German, "Deutsch")];

    public override string ToString() => Label;
}

/// <summary>
/// Language of the user interface and of the next run. Can only be changed in the first step: a run has one language from the
/// first message to the document.
/// </summary>
public sealed partial class WizardViewModel
{
    /// <summary>The view reads its texts once when it is built and has to be built again.</summary>
    public event EventHandler? LanguageChanged;

    public LanguageOption SelectedLanguage
    {
        get => LanguageOption.Options.Single(o => o.Value == Texts.Current);
        set
        {
            // A ComboBox writes null while its list is being replaced.
            if (value is not null) SelectLanguage(value.Value);
        }
    }

    public bool CanChangeLanguage => Step == WizardStep.Project && !IsBusy && !VaultBusy;

    private void SelectLanguage(Language language)
    {
        if (language == Texts.Current || !CanChangeLanguage) return;
        // Selections hold their label: find the same value again in the new language.
        var (kind, auth, priv, capture) = (NewKind.Value, NewSnmpAuth.Value, NewSnmpPriv.Value, SnmpCapture.Value);
        Texts.SetDefault(language);
        NewKind = KindOption.Options.Single(o => o.Value == kind);
        NewSnmpAuth = SnmpAuthOption.Options.Single(o => o.Value == auth);
        NewSnmpPriv = SnmpPrivOption.Options.Single(o => o.Value == priv);
        SnmpCapture = SnmpCaptureOption.Options.Single(o => o.Value == capture);
        // Messages were written in the previous language.
        Error = null;
        ProfileStatus = DnsSuggestStatus = VaultStatus = "";
        ProfileSaveNote = VaultSaveNote = CredentialTemplateNote = "";
        LogoStatus = Tr("No logo.");
        // Lists with texts are fetched again on request.
        DnsSuggestions.Clear();
        KnownPeerItems.Clear();
        KnownPeersStatus = "";
        OnPropertyChanged(string.Empty);
        LanguageChanged?.Invoke(this, EventArgs.Empty);
    }
}
