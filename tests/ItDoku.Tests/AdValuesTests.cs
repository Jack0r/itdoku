using ItDoku.Collectors.ActiveDirectory;
using ItDoku.Collectors.Engine;

namespace ItDoku.Tests;

public class AdValuesTests
{
    [Theory]
    [InlineData(0L)]
    [InlineData(-1L)]
    [InlineData(long.MaxValue)]
    public void File_time_never_values_become_null(long value)
    {
        Assert.Null(AdValues.FileTime(value));
    }

    [Fact]
    public void File_time_converts_real_values()
    {
        // Counter-check to the "never" values.
        var t = new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero);
        Assert.Equal(t, AdValues.FileTime(t.ToFileTime()));
    }

    [Fact]
    public void Intervals_are_minutes_and_never_is_null()
    {
        Assert.Equal(42L * 24 * 60, AdValues.IntervalMinutes(-36288000000000L));
        Assert.Null(AdValues.IntervalMinutes(long.MinValue));
        Assert.Equal(0L, AdValues.IntervalMinutes(0));
    }

    [Fact]
    public void Dn_parts_keep_escaped_commas()
    {
        Assert.Equal([("OU", "Vertrieb, Nord"), ("DC", "corp"), ("DC", "local")], AdValues.DnParts(@"OU=Vertrieb\, Nord,DC=corp,DC=local"));
        Assert.Equal("corp.local", AdValues.DnsName(@"OU=Vertrieb\, Nord,DC=corp,DC=local"));
    }

    [Fact]
    public void Dn_hex_escapes_are_utf8()
    {
        Assert.Equal("Bäckerei", AdValues.FirstValue(@"OU=B\C3\A4ckerei,DC=x")); // UTF-8 umlaut on purpose: tests escape decoding
        Assert.Equal(("DC1 (deleted)", null), AdValues.ServerOfDsa(@"CN=NTDS Settings\0ADEL:1,CN=DC1\0ADEL:2,CN=LostAndFoundConfig,CN=Configuration,DC=x"));
        // Counter-check: a normal NTDS DN.
        Assert.Equal(("DC1", "Headquarters"), AdValues.ServerOfDsa("CN=NTDS Settings,CN=DC1,CN=Servers,CN=Headquarters,CN=Sites,CN=Configuration,DC=x"));
    }

    [Fact]
    public void Unlimited_interval_is_flagged()
    {
        var o = new System.Text.Json.Nodes.JsonObject();
        AdValues.SetInterval(o, "maxAgeMinutes", long.MinValue);
        AdValues.SetInterval(o, "minAgeMinutes", -864000000000L);
        AdValues.SetInterval(o, "lockoutWindowMinutes", null);
        Assert.True((bool?)o["maxAgeMinutesUnlimited"]);
        Assert.Equal(1440L, (long?)o["minAgeMinutes"]);
        Assert.Null(o["minAgeMinutesUnlimited"]);
        Assert.Null(o["lockoutWindowMinutesUnlimited"]);
    }

    [Fact]
    public void Filter_escape_masks_special_characters()
    {
        // A DN with an escaped comma and parentheses: the backslash itself is escaped again for the filter.
        Assert.Equal(@"CN=a\5c, b \28x\29 \2a", AdValues.Escape(@"CN=a\, b (x) *"));
        Assert.Equal(@"\28\29\2a\5c\00", AdValues.Escape("()*\\\0"));
        // The result passes the filter check of SafeLdap (counter-check: unescaped it does not).
        ItDoku.Transports.Ldap.LdapPolicy.ValidateFilter($"(memberOf={AdValues.Escape("CN=a (x),DC=y")})");
        Assert.Throws<ItDoku.Core.ReadOnlyViolationException>(() => ItDoku.Transports.Ldap.LdapPolicy.ValidateFilter("(memberOf=CN=a (x),DC=y)"));
    }

    [Fact]
    public void Gp_link_status_flags_are_read()
    {
        var links = AdValues.GpoLinks("[LDAP://cn={a1},cn=policies,cn=system,DC=x;0][LDAP://cn={b2},cn=policies;1][LDAP://cn={c3},cn=policies;3]");
        Assert.Equal([("{A1}", false, false), ("{B2}", true, false), ("{C3}", true, true)], links);
        Assert.Empty(AdValues.GpoLinks(" "));
    }

    [Fact]
    public void Replication_neighbor_never_synced_has_no_success_time()
    {
        var n = AdValues.ReplicationNeighbor("<DS_REPL_NEIGHBOR><pszSourceDsaDN>CN=NTDS Settings,CN=DC9,CN=Servers,CN=Ost,CN=Sites,CN=Configuration,DC=x</pszSourceDsaDN>" +
                                             "<ftimeLastSyncSuccess>1601-01-01T00:00:00Z</ftimeLastSyncSuccess><dwLastSyncResult>1722</dwLastSyncResult></DS_REPL_NEIGHBOR>")!;
        Assert.Null(n["lastSuccess"]);
        Assert.Equal("DC9", (string?)n["sourceServer"]);
        Assert.Equal("Ost", (string?)n["sourceSite"]);
        Assert.Equal(1722, (long?)n["lastResult"]);
        Assert.Null(AdValues.ReplicationNeighbor("<no xml"));
    }

    [Fact]
    public void Replication_xml_with_a_dtd_is_not_processed()
    {
        // XDocument.Parse processes no DTD: entities from a foreign response are not resolved.
        Assert.Null(AdValues.ReplicationNeighbor("<!DOCTYPE a [<!ENTITY x SYSTEM \"file:///c:/windows/win.ini\">]><DS_REPL_NEIGHBOR>&x;</DS_REPL_NEIGHBOR>"));
    }
}

public class RunSharedTests
{
    [Fact]
    public async Task Only_one_of_many_parallel_callers_runs_the_action()
    {
        var shared = new RunShared();
        var runs = 0;
        var results = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => shared.OnceAsync("k", async () =>
        {
            Interlocked.Increment(ref runs);
            await Task.Yield();
            return true;
        }, CancellationToken.None)));
        Assert.Equal(1, runs);
        Assert.Single(results, r => r);
        // Counter-check: a different key runs independently.
        Assert.True(await shared.OnceAsync("other", () => Task.FromResult(true), CancellationToken.None));
    }

    [Fact]
    public async Task Failed_or_throwing_action_is_retried_by_the_next_caller()
    {
        var shared = new RunShared();
        Assert.True(await shared.OnceAsync("k", () => Task.FromResult(false), CancellationToken.None));
        await Assert.ThrowsAsync<InvalidOperationException>(() => shared.OnceAsync("k", () => throw new InvalidOperationException(), CancellationToken.None));
        Assert.True(await shared.OnceAsync("k", () => Task.FromResult(true), CancellationToken.None));
        Assert.False(await shared.OnceAsync("k", () => Task.FromResult(true), CancellationToken.None));
    }
}
