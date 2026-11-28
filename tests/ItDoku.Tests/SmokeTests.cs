namespace ItDoku.Tests;

public class SmokeTests
{
    [Fact]
    public void SnmpLibrary_supports_sha2_and_aes256()
    {
        // Viele aktuelle Switches/USVs verlangen SNMPv3 mit SHA-2 und AES-256 (Spike aus PLAN.md).
        var asm = typeof(Lextm.SharpSnmpLib.Messaging.Messenger).Assembly;
        var names = asm.GetTypes().Select(t => t.Name).ToHashSet();
        Assert.Contains("SHA256AuthenticationProvider", names);
        Assert.Contains("AES256PrivacyProvider", names);
    }
}
