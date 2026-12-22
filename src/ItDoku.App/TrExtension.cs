using System.Windows.Markup;
using ItDoku.Core;

namespace ItDoku.App;

/// <summary>
/// Translated text in XAML: Text="{local:Tr 'English text'}", also as StringFormat of a binding. Read once when the view is
/// built; after a change of the language the main window builds its views again.
/// </summary>
[MarkupExtensionReturnType(typeof(string))]
public sealed class TrExtension(string text) : MarkupExtension
{
    [ConstructorArgument("text")]
    public string Text { get; set; } = text;

    public override object ProvideValue(IServiceProvider serviceProvider) => Texts.Tr(Text);
}
