namespace ItDoku.Tests;

public class SmokeTests
{
    [Fact]
    public void SnmpLibrary_supports_sha2_and_aes256()
    {
        // Many current switches/UPSs require SNMPv3 with SHA-2 and AES-256 (spike from PLAN.md).
        var asm = typeof(Lextm.SharpSnmpLib.Messaging.Messenger).Assembly;
        var names = asm.GetTypes().Select(t => t.Name).ToHashSet();
        Assert.Contains("SHA256AuthenticationProvider", names);
        Assert.Contains("AES256PrivacyProvider", names);
    }
}
