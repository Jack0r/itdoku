using ItDoku.Collectors.Discovery;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.ViewModels;

namespace ItDoku.Tests;

/// <summary>These tests change the language of the whole process and therefore never run next to others.</summary>
[CollectionDefinition(nameof(ProcessLanguageCollection), DisableParallelization = true)]
public sealed class ProcessLanguageCollection;

[Collection(nameof(ProcessLanguageCollection))]
public sealed class WizardLanguageTests : IDisposable
{
    private readonly Language _before = Texts.Current;

    public WizardLanguageTests() => Texts.SetDefault(Language.English);

    public void Dispose() => Texts.SetDefault(_before);

    [Fact]
    public void Changing_the_language_keeps_everything_entered()
    {
        var vm = WizardViewModelTests.CreateViewModel();
        var changed = 0;
        vm.LanguageChanged += (_, _) => changed++;
        vm.Customer = "ZZZ QA";
        vm.RangesText = "10.0.0.0/24";
        vm.NewKind = KindOption.Options.Single(o => o.Value == CredentialKind.SnmpV3);
        vm.SnmpCapture = SnmpCaptureOption.Options.Single(o => o.Value == SnmpCaptureMode.Read);

        vm.DnsSuggestions.Add(new DnsSuggestionItem(new DnsSuggestion("192.0.2.53", "ZZZ QA reason", null)));
        vm.KnownPeersStatus = "3 stored.";

        vm.SelectedLanguage = LanguageOption.Options.Single(o => o.Value == Language.German);

        // Lists and messages with texts of the previous language are gone.
        Assert.Equal((0, ""), (vm.DnsSuggestions.Count, vm.KnownPeersStatus));
        Assert.Equal(1, changed);
        Assert.Equal(("ZZZ QA", "10.0.0.0/24"), (vm.Customer, vm.RangesText));
        // The same choice, but as an entry of the new list: otherwise the ComboBox would show nothing.
        Assert.Equal((CredentialKind.SnmpV3, SnmpCaptureMode.Read), (vm.NewKind.Value, vm.SnmpCapture.Value));
        Assert.Contains(vm.NewKind, KindOption.Options);
        Assert.Contains(vm.SnmpCapture, SnmpCaptureOption.Options);
        Assert.Equal("Kein Logo.", vm.LogoStatus);
    }

    [Fact]
    public void Language_is_fixed_once_the_first_step_is_left()
    {
        var vm = WizardViewModelTests.CreateViewModel();
        Assert.True(vm.CanChangeLanguage);
        vm.Step = WizardStep.Preflight;
        Assert.False(vm.CanChangeLanguage);
        vm.SelectedLanguage = LanguageOption.Options.Single(o => o.Value == Language.German);
        Assert.Equal(Language.English, Texts.Current);
        vm.Step = WizardStep.Project; // positive control
        vm.SelectedLanguage = LanguageOption.Options.Single(o => o.Value == Language.German);
        Assert.Equal(Language.German, Texts.Current);
    }
}
