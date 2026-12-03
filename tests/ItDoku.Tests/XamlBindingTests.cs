using System.Collections;
using System.Reflection;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using ItDoku.ViewModels;

namespace ItDoku.Tests;

/// <summary>
/// Prüft die Bindungspfade der Oberfläche (Views, Hauptfenster) gegen die ViewModel-Typen. WPF meldet einen falschen Pfad
/// nur still im Ausgabefenster; die Oberfläche zeigt dann einfach nichts an. Der Datenkontext wird beim Durchlaufen der XAML
/// verfolgt: das ViewModel, in Listen der Elementtyp der Quelle, in Gruppenköpfen die Gruppe.
/// </summary>
public sealed partial class XamlBindingTests
{
    /// <summary>Gruppenkopf einer gruppierten Liste (CollectionViewGroup); der Typ liegt in WPF, das die Tests nicht laden.</summary>
    private sealed class GroupContext
    {
        public object? Name { get; set; }
        public int ItemCount { get; set; }
    }

    private static readonly XNamespace X = "http://schemas.microsoft.com/winfx/2006/xaml";

    [GeneratedRegex(@"^\{Binding(?<args>.*)\}$", RegexOptions.Singleline)]
    private static partial Regex BindingExpression();

    private sealed class Checker(XDocument doc, string file, Type? rootType = null)
    {
        private readonly Type _root = rootType ?? typeof(WizardViewModel);
        public List<string> Problems { get; } = [];
        public int Checked { get; private set; }
        private readonly Dictionary<string, Type> _namedItemTypes = [];
        private readonly Dictionary<string, string> _viewSources = [];
        private Type? _viewSourceItemType;
        private bool _report;

        public void Run()
        {
            foreach (var cvs in doc.Descendants().Where(e => e.Name.LocalName == "CollectionViewSource"))
                if (cvs.Attribute(X + "Key")?.Value is { } key && ParseBinding(cvs.Attribute("Source")?.Value) is { Path: { } path })
                {
                    _viewSources[key] = path;
                    _viewSourceItemType = ElementType(_root.GetProperty(path)?.PropertyType);
                }
            // Zweimal: Ein Element kann sich auf eine Liste beziehen, die erst später im Dokument steht (ElementName).
            Walk(doc.Root!, _root);
            _report = true;
            Walk(doc.Root!, _root);
        }

        private void Walk(XElement element, Type? context)
        {
            if (element.Attribute("DataContext")?.Value is { } dc && ParseBinding(dc) is { } dcBinding)
                context = dcBinding.ElementName is { } name && dcBinding.Path == "SelectedItem"
                    ? _namedItemTypes.GetValueOrDefault(name)
                    : Resolve(context, dcBinding.Path, element);

            Type? itemType = null;
            if (element.Attribute("ItemsSource")?.Value is { } source)
            {
                itemType = ItemTypeOf(source, context, element);
                if (element.Attribute(X + "Name")?.Value is { } gridName && itemType is not null) _namedItemTypes[gridName] = itemType;
                if (element.Attribute("DisplayMemberPath")?.Value is { } display && itemType is not null) Check(itemType, display, element);
            }

            foreach (var attribute in element.Attributes())
            {
                if (attribute.Name.LocalName is "DataContext" or "ItemsSource") continue;
                if (ParseBinding(attribute.Value) is { } binding) CheckBinding(binding, context, element);
            }
            if (element.Name.LocalName == "Binding" && element.Attribute("Path")?.Value is { } elementPath)
                CheckBinding(new BindingInfo(elementPath, null, false), context, element);

            // Schrittnamen für StepVisible/StepState: Ein Name, den es nicht gibt, bliebe zur Laufzeit still unsichtbar.
            foreach (var attribute in element.Attributes())
                foreach (Match m in Regex.Matches(attribute.Value, @"Converter=\{StaticResource Step(Visible|State)\}, ConverterParameter=(?<step>\w+)"))
                {
                    if (_report) Checked++;
                    if (!Enum.TryParse<WizardStep>(m.Groups["step"].Value, out _)) Report(element, $"Schritt {m.Groups["step"].Value} gibt es nicht");
                }
            // Sortierung und Gruppierung der Listenansicht: Felder der Zeile.
            if (element.Name.LocalName is "SortDescription" or "PropertyGroupDescription" && element.Attribute("PropertyName")?.Value is { } sortPath
                && _viewSourceItemType is { } rowType)
                Check(rowType, sortPath, element);
            if (element.Name.LocalName == "String" && element.Parent?.Name.LocalName is { } owner && owner.Contains("Live", StringComparison.Ordinal)
                && _viewSourceItemType is { } liveType)
                Check(liveType, element.Value.Trim(), element);

            foreach (var child in element.Elements())
            {
                var childContext = context;
                var local = child.Name.LocalName;
                if (itemType is not null && (local.EndsWith(".Columns", StringComparison.Ordinal) || local.EndsWith(".ItemTemplate", StringComparison.Ordinal)
                        || local.EndsWith(".RowStyle", StringComparison.Ordinal) || local.EndsWith(".ItemContainerStyle", StringComparison.Ordinal)))
                    childContext = itemType;
                else if (local.EndsWith(".GroupStyle", StringComparison.Ordinal))
                    childContext = typeof(GroupContext);
                Walk(child, childContext);
            }
        }

        private Type? ItemTypeOf(string source, Type? context, XElement element)
        {
            if (source.StartsWith("{x:Static ", StringComparison.Ordinal))
            {
                var member = source["{x:Static ".Length..^1].Trim();
                var (type, name) = StaticMember(member, element);
                var property = type?.GetProperty(name, BindingFlags.Public | BindingFlags.Static);
                if (type is not null && property is null) Report(element, $"x:Static {member} nicht gefunden");
                return property is null ? null : ElementType(property.PropertyType);
            }
            if (ParseBinding(source) is not { } binding) return null;
            if (binding.StaticResource is { } key)
                return _viewSources.TryGetValue(key, out var viewPath) ? ElementType(Resolve(context, viewPath, element)) : null;
            return ElementType(Resolve(context, binding.Path, element));
        }

        private static (Type? Type, string Name) StaticMember(string member, XElement element)
        {
            var colon = member.IndexOf(':');
            var dot = member.LastIndexOf('.');
            var prefix = member[..colon];
            var ns = element.GetNamespaceOfPrefix(prefix)?.NamespaceName ?? "";
            var match = Regex.Match(ns, "^clr-namespace:(?<ns>[^;]+);assembly=(?<asm>.+)$");
            // Nur Typen aus Bibliotheken, die die Tests laden (ViewModels); die App selbst ist hier nicht geladen.
            var type = match.Success ? Type.GetType($"{match.Groups["ns"].Value}.{member[(colon + 1)..dot]}, {match.Groups["asm"].Value}") : null;
            return (type, member[(dot + 1)..]);
        }

        private void CheckBinding(BindingInfo binding, Type? context, XElement element)
        {
            if (binding.Path is null || binding.StaticResource is not null) return;
            if (binding.ElementName is not null) return;
            if (binding.RelativeSource)
            {
                // Befehle aus einer Zeile heraus: DataContext.X der umgebenden Liste ist das ViewModel.
                if (binding.Path.StartsWith("DataContext.", StringComparison.Ordinal))
                    Check(_root, binding.Path["DataContext.".Length..], element);
                return;
            }
            if (context is null) return;
            Check(context, binding.Path, element);
        }

        private void Check(Type context, string path, XElement element)
        {
            if (_report) Checked++;
            Resolve(context, path, element);
        }

        private Type? Resolve(Type? context, string? path, XElement element)
        {
            if (context is null || string.IsNullOrEmpty(path)) return context;
            var type = context;
            foreach (var part in path.Split('.'))
            {
                var property = AllProperties(type).FirstOrDefault(p => p.Name == part && p.GetIndexParameters().Length == 0);
                if (property is null)
                {
                    Report(element, $"„{path}“: {type.Name} hat keine Eigenschaft {part}");
                    return null;
                }
                type = property.PropertyType;
            }
            return type;
        }

        private static IEnumerable<PropertyInfo> AllProperties(Type type) =>
            type.IsInterface ? type.GetInterfaces().Prepend(type).SelectMany(i => i.GetProperties()) : type.GetProperties(BindingFlags.Public | BindingFlags.Instance);

        private static Type? ElementType(Type? collection) =>
            collection?.GetInterfaces().Prepend(collection)
                .FirstOrDefault(i => i.IsGenericType && i.GetGenericTypeDefinition() == typeof(IEnumerable<>))?.GetGenericArguments()[0];

        private void Report(XElement element, string message)
        {
            if (_report) Problems.Add($"{file}:{((System.Xml.IXmlLineInfo)element).LineNumber}: {message}");
        }
    }

    private sealed record BindingInfo(string? Path, string? ElementName, bool RelativeSource, string? StaticResource = null);

    /// <summary>Liest {Binding Pfad, Path=…, ElementName=…, RelativeSource=…, Source={StaticResource …}}; verschachtelte Klammern bleiben ganz.</summary>
    private static BindingInfo? ParseBinding(string? value)
    {
        if (value is null) return null;
        var match = BindingExpression().Match(value.Trim());
        if (!match.Success) return null;
        string? path = null, elementName = null, staticResource = null;
        var relative = false;
        foreach (var arg in SplitArgs(match.Groups["args"].Value))
        {
            var eq = arg.IndexOf('=');
            if (eq < 0)
            {
                path = arg;
                continue;
            }
            var (key, val) = (arg[..eq].Trim(), arg[(eq + 1)..].Trim());
            switch (key)
            {
                case "Path": path = val; break;
                case "ElementName": elementName = val; break;
                case "RelativeSource": relative = true; break;
                case "Source" when val.StartsWith("{StaticResource ", StringComparison.Ordinal): staticResource = val["{StaticResource ".Length..^1].Trim(); break;
                case "Source": relative = true; break; // andere Quelle: nicht gegen den Datenkontext prüfen
            }
        }
        return new BindingInfo(string.IsNullOrWhiteSpace(path) ? null : path.Trim(), elementName, relative, staticResource);
    }

    private static IEnumerable<string> SplitArgs(string args)
    {
        var depth = 0;
        var start = 0;
        for (var i = 0; i < args.Length; i++)
        {
            if (args[i] == '{') depth++;
            else if (args[i] == '}') depth--;
            else if (args[i] == ',' && depth == 0)
            {
                if (args[start..i].Trim() is { Length: > 0 } part) yield return part;
                start = i + 1;
            }
        }
        if (args[start..].Trim() is { Length: > 0 } last) yield return last;
    }

    private static string AppDirectory()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "ItDoku.slnx"))) dir = dir.Parent;
        Assert.NotNull(dir);
        return Path.Combine(dir.FullName, "src", "ItDoku.App");
    }

    private static Checker CheckXaml(string xaml, string file, Type? rootType = null)
    {
        var checker = new Checker(XDocument.Parse(xaml, LoadOptions.SetLineInfo), file, rootType);
        checker.Run();
        return checker;
    }

    [Fact]
    public void All_bindings_of_the_views_exist_on_the_view_models()
    {
        var app = AppDirectory();
        var files = Directory.GetFiles(Path.Combine(app, "Views"), "*.xaml").Append(Path.Combine(app, "MainWindow.xaml")).ToArray();
        Assert.True(files.Length >= 7, "Views nicht gefunden");
        var problems = new List<string>();
        var total = 0;
        foreach (var file in files)
        {
            var checker = CheckXaml(File.ReadAllText(file), Path.GetFileName(file));
            problems.AddRange(checker.Problems);
            total += checker.Checked;
        }
        Assert.Empty(problems);
        // Der Test prüft wirklich etwas (sonst bestünde er auch, wenn der Kontext nie erkannt würde).
        Assert.True(total > 150, $"nur {total} Bindungen geprüft");
    }

    [Fact]
    public void Bindings_of_the_company_template_window_exist_on_its_view_model()
    {
        var file = Path.Combine(AppDirectory(), "CompanyTemplateWindow.xaml");
        var checker = CheckXaml(File.ReadAllText(file), Path.GetFileName(file), typeof(CompanyTemplateViewModel));
        Assert.Empty(checker.Problems);
        Assert.True(checker.Checked > 15, $"nur {checker.Checked} Bindungen geprüft");
        // Gegenprobe: Gegen das ViewModel des Assistenten geprüft, fehlen die Felder des Fensters.
        Assert.NotEmpty(CheckXaml(File.ReadAllText(file), Path.GetFileName(file)).Problems);
    }

    private const string Head = """
        <UserControl xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
                     xmlns:vm="clr-namespace:ItDoku.ViewModels;assembly=ItDoku.ViewModels">
            <UserControl.Resources>
                <CollectionViewSource x:Key="View" Source="{Binding Targets}" />
            </UserControl.Resources>
            <StackPanel>
        """;

    private const string Tail = "</StackPanel></UserControl>";

    [Theory]
    // Gegenprobe: falscher Pfad im ViewModel, in einer Zeile (über die gruppierte Ansicht), in der Auswahl einer Liste und in einer Gruppe.
    [InlineData("""<TextBlock Text="{Binding ReadableCnt}" />""", "ReadableCnt")]
    [InlineData("""<DataGrid ItemsSource="{Binding Source={StaticResource View}}"><DataGrid.Columns><DataGridTextColumn Binding="{Binding Adress, Mode=OneWay}" /></DataGrid.Columns></DataGrid>""", "Adress")]
    [InlineData("""<ComboBox ItemsSource="{x:Static vm:PlatformOption.Options}" DisplayMemberPath="Lable" />""", "Lable")]
    [InlineData("""<TextBlock DataContext="{Binding SelectedItem, ElementName=G}" Text="{Binding Need}" /><DataGrid x:Name="G" ItemsSource="{Binding Targets}" />""", "Need")]
    [InlineData("""<DataGrid ItemsSource="{Binding Targets}"><DataGrid.GroupStyle><GroupStyle><GroupStyle.HeaderTemplate><DataTemplate><TextBlock Text="{Binding Address}" /></DataTemplate></GroupStyle.HeaderTemplate></GroupStyle></DataGrid.GroupStyle></DataGrid>""", "Address")]
    [InlineData("""<ItemsControl ItemsSource="{Binding Credentials}"><ItemsControl.ItemTemplate><DataTemplate><Button Command="{Binding DataContext.RemoveCredential, RelativeSource={RelativeSource AncestorType=ItemsControl}}" /></DataTemplate></ItemsControl.ItemTemplate></ItemsControl>""", "RemoveCredential")]
    [InlineData("""<TextBlock Visibility="{Binding Step, Converter={StaticResource StepVisible}, ConverterParameter=Credentials}" />""", "Credentials")]
    [InlineData("""<ListBox><ListBox.Resources><CollectionViewSource x:Key="V2" Source="{Binding Targets}"><CollectionViewSource.GroupDescriptions><PropertyGroupDescription PropertyName="Groop" /></CollectionViewSource.GroupDescriptions></CollectionViewSource></ListBox.Resources></ListBox>""", "Groop")]
    public void Wrong_paths_are_found(string body, string wrong)
    {
        var problem = Assert.Single(CheckXaml(Head + body + Tail, "probe.xaml").Problems);
        Assert.Contains(wrong, problem, StringComparison.Ordinal);
    }

    [Theory]
    // Positivkontrolle: dieselben Stellen mit richtigem Pfad.
    [InlineData("""<TextBlock Text="{Binding ReadableCount}" />""")]
    [InlineData("""<DataGrid ItemsSource="{Binding Source={StaticResource View}}"><DataGrid.Columns><DataGridTextColumn Binding="{Binding Address, Mode=OneWay}" /></DataGrid.Columns></DataGrid>""")]
    [InlineData("""<ComboBox ItemsSource="{x:Static vm:PlatformOption.Options}" DisplayMemberPath="Label" />""")]
    [InlineData("""<TextBlock DataContext="{Binding SelectedItem, ElementName=G}" Text="{Binding Needs}" /><DataGrid x:Name="G" ItemsSource="{Binding Targets}" />""")]
    [InlineData("""<DataGrid ItemsSource="{Binding Targets}"><DataGrid.GroupStyle><GroupStyle><GroupStyle.HeaderTemplate><DataTemplate><TextBlock Text="{Binding ItemCount}" /></DataTemplate></GroupStyle.HeaderTemplate></GroupStyle></DataGrid.GroupStyle></DataGrid>""")]
    [InlineData("""<ItemsControl ItemsSource="{Binding Credentials}"><ItemsControl.ItemTemplate><DataTemplate><Button Command="{Binding DataContext.RemoveCredentialCommand, RelativeSource={RelativeSource AncestorType=ItemsControl}}" /></DataTemplate></ItemsControl.ItemTemplate></ItemsControl>""")]
    [InlineData("""<TextBlock Visibility="{Binding Step, Converter={StaticResource StepVisible}, ConverterParameter=Targets}" />""")]
    [InlineData("""<ListBox><ListBox.Resources><CollectionViewSource x:Key="V2" Source="{Binding Targets}"><CollectionViewSource.GroupDescriptions><PropertyGroupDescription PropertyName="Group" /></CollectionViewSource.GroupDescriptions></CollectionViewSource></ListBox.Resources></ListBox>""")]
    public void Correct_paths_pass(string body)
    {
        var checker = CheckXaml(Head + body + Tail, "probe.xaml");
        Assert.Empty(checker.Problems);
        Assert.True(checker.Checked > 0);
    }
}
