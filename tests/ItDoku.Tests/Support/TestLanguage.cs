using System.Runtime.CompilerServices;
using ItDoku.Core;

namespace ItDoku.Tests;

internal static class TestLanguage
{
    [ModuleInitializer]
    internal static void Initialize() => Texts.SetDefault(Language.German);
}
