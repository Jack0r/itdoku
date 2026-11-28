using System.DirectoryServices.Protocols;
using ItDoku.Core;
using ItDoku.Core.Scope;
using ItDoku.Transports;
using ItDoku.Transports.Ldap;

namespace ItDoku.Tests;

/// <summary>
/// Sperren von SafeLdap ohne Server: Geheimnis-Attribute dürfen weder angefordert noch über den Suchfilter
/// erraten werden. Jede Sperre hat eine Gegenprobe mit einer erlaubten, ähnlichen Suche.
/// </summary>
public class LdapPolicyTests
{
    private const string Users = "(&(objectCategory=person)(objectClass=user))";

    [Theory]
    [InlineData("unicodePwd")]
    [InlineData("UNICODEPWD")]
    [InlineData("ms-Mcs-AdmPwd")]
    [InlineData("msLAPS-Password")]
    [InlineData("msLAPS-EncryptedPassword")]
    [InlineData("msLAPS-EncryptedDSRMPasswordHistory")]
    [InlineData("msFVE-RecoveryPassword")]
    [InlineData("msFVE-KeyPackage")]
    [InlineData("msTPM-OwnerInformation")]
    [InlineData("msDS-ManagedPassword")]
    [InlineData("msDS-KeyCredentialLink")]
    [InlineData("msKds-RootKeyData")]
    [InlineData("supplementalCredentials")]
    [InlineData("ntPwdHistory")]
    [InlineData("currentValue")]
    [InlineData("trustAuthOutgoing")]
    [InlineData("userPKCS12")]
    public void Secret_attributes_cannot_be_requested(string attribute)
    {
        var ex = Assert.Throws<ReadOnlyViolationException>(() => LdapPolicy.ValidateSearch("DC=corp,DC=local", Users, ["sAMAccountName", attribute]));
        Assert.Contains("gesperrt", ex.Message);
    }

    [Theory]
    [InlineData("ms-Mcs-AdmPwdExpirationTime")]
    [InlineData("msLAPS-PasswordExpirationTime")]
    [InlineData("pwdLastSet")]
    [InlineData("userAccountControl")]
    [InlineData("msDS-NCReplInboundNeighbors")]
    public void Neighbouring_harmless_attributes_stay_readable(string attribute)
    {
        // Gegenprobe: Ablaufzeiten und Status sind kein Geheimnis; die Sperre darf nicht zu breit greifen.
        LdapPolicy.ValidateSearch("DC=corp,DC=local", Users, ["sAMAccountName", attribute]);
    }

    [Theory]
    [InlineData("*")]
    [InlineData("+")]
    [InlineData("1.1")]
    [InlineData("1.2.840.113556.1.4.90")] // OID von unicodePwd
    [InlineData("OID.1.2.840.113556.1.4.90")]
    [InlineData("unicodePwd;binary")]
    [InlineData("sAMAccountName;binary")]
    [InlineData(" sAMAccountName")]
    [InlineData("")]
    public void Wildcards_oids_and_options_are_rejected(string attribute)
    {
        Assert.Throws<ReadOnlyViolationException>(() => LdapPolicy.ValidateSearch("DC=corp,DC=local", Users, [attribute]));
    }

    [Fact]
    public void Empty_attribute_list_is_rejected_because_the_server_would_return_everything()
    {
        Assert.Throws<ReadOnlyViolationException>(() => LdapPolicy.ValidateSearch("DC=corp,DC=local", Users, []));
    }

    [Theory]
    [InlineData("(ms-Mcs-AdmPwd=a*)")]
    [InlineData("(MS-MCS-ADMPWD=a*)")]
    [InlineData("(&(objectClass=computer)(ms-Mcs-AdmPwd=a*))")]
    [InlineData("(|(cn=x)(!(unicodePwd=*)))")]
    [InlineData("(msFVE-RecoveryPassword>=1)")]
    [InlineData("(msLAPS-EncryptedPassword~=x)")]
    [InlineData("(ms-Mcs-AdmPwd:1.2.840.113556.1.4.803:=1)")]
    [InlineData("(ms-Mcs-AdmPwd:dn:=a)")]
    [InlineData("(ms-Mcs-AdmPwd;binary=a*)")]
    [InlineData("(1.2.840.113556.1.4.90=*)")]
    public void Secret_attributes_cannot_be_probed_through_the_filter(string filter)
    {
        Assert.Throws<ReadOnlyViolationException>(() => LdapPolicy.ValidateSearch("DC=corp,DC=local", filter, ["cn"]));
    }

    [Theory]
    [InlineData("(objectClass=msFVE-RecoveryInformation)")]
    [InlineData("(objectClass=MSFVE-RECOVERYINFORMATION)")]
    [InlineData("(objectClass=msFVE\\2dRecoveryInformation)")]
    [InlineData("(objectCategory=CN=ms-FVE-RecoveryInformation,CN=Schema,CN=Configuration,DC=corp,DC=local)")]
    [InlineData("(objectClass=msKds-ProvRootKey)")]
    public void Searching_secret_object_classes_is_blocked(string filter)
    {
        Assert.Throws<ReadOnlyViolationException>(() => LdapPolicy.ValidateSearch("DC=corp,DC=local", filter, ["cn"]));
    }

    [Theory]
    [InlineData("(objectClass=*)")]
    [InlineData(Users)]
    [InlineData("(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=2))")]
    [InlineData("(memberOf:1.2.840.113556.1.4.1941:=CN=Domain Admins,CN=Users,DC=corp,DC=local)")]
    [InlineData("(|(sAMAccountName=MSOL_*)(sAMAccountName=AAD_*))")]
    [InlineData("(!(cn=a\\28b\\29))")]
    [InlineData("(lDAPDisplayName=ms-Mcs-AdmPwd)")] // nur der Name im Schema, kein Zugriff auf den Wert
    [InlineData("(pwdLastSet<=0)")]
    [InlineData("(cn:dn:=Users)")]
    public void Ordinary_filters_pass(string filter)
    {
        // Gegenprobe zu den Sperren: Die Filter, die der AD-Collector braucht, bleiben erlaubt.
        LdapPolicy.ValidateSearch("DC=corp,DC=local", filter, ["cn"]);
    }

    [Theory]
    [InlineData("")]
    [InlineData("objectClass=*")]
    [InlineData("(objectClass=*")]
    [InlineData("(objectClass=*))")]
    [InlineData("(cn=a(b))")]
    [InlineData("(&)")]
    [InlineData("(=x)")]
    [InlineData("(:1.2.3:=x)")]
    [InlineData("(cn=a\\zz)")]
    [InlineData("(cn=a\\2)")]
    [InlineData("(cn=a\u0000b)")]
    [InlineData("(cn:bad rule:=x)")]
    [InlineData("(cn!=x)")]
    public void Malformed_filters_are_rejected(string filter)
    {
        // Ein Filter, den unser Parser anders liest als der Server, könnte die Sperre umgehen: dann lieber gar nicht.
        Assert.Throws<ReadOnlyViolationException>(() => LdapPolicy.ValidateSearch("DC=corp,DC=local", filter, ["cn"]));
    }

    [Fact]
    public void Deeply_nested_filters_are_rejected()
    {
        var filter = string.Concat(Enumerable.Repeat("(!", 40)) + "(cn=x)" + new string(')', 40);
        Assert.Throws<ReadOnlyViolationException>(() => LdapPolicy.ValidateSearch("DC=corp,DC=local", filter, ["cn"]));
        // Gegenprobe: geringe Tiefe geht.
        LdapPolicy.ValidateSearch("DC=corp,DC=local", "(!(!(cn=x)))", ["cn"]);
    }

    [Fact]
    public void Control_characters_in_the_base_dn_are_rejected()
    {
        Assert.Throws<ReadOnlyViolationException>(() => LdapPolicy.ValidateSearch("DC=corp\0,DC=local", "(cn=x)", ["cn"]));
        LdapPolicy.ValidateSearch("", "(objectClass=*)", ["defaultNamingContext"]);
    }

    [Theory]
    [InlineData("member;range=0-1499", false)]
    [InlineData("ms-Mcs-AdmPwd;range=0-*", true)]
    [InlineData("msFVE-RecoveryPassword", true)]
    [InlineData("cn", false)]
    public void Returned_attribute_names_with_options_are_classified(string name, bool secret)
    {
        Assert.Equal(secret, LdapPolicy.IsSecret(name));
    }

    [Fact]
    public void Session_never_chases_referrals_and_always_signs_and_seals()
    {
        // Ohne Server prüfbar: Die Optionen werden vor dem Bind gesetzt, ein Verbindungsaufbau findet nicht statt.
        using var connection = new LdapConnection(new LdapDirectoryIdentifier("dc.invalid", 389, true, false));
        connection.AuthType = AuthType.Basic; // Gegenprobe: Configure muss das überschreiben
        SafeLdap.Configure(connection, TimeSpan.FromSeconds(7));
        Assert.Equal(AuthType.Negotiate, connection.AuthType);
        Assert.Equal(ReferralChasingOptions.None, connection.SessionOptions.ReferralChasing);
        Assert.True(connection.SessionOptions.Signing);
        Assert.True(connection.SessionOptions.Sealing);
        Assert.Equal(3, connection.SessionOptions.ProtocolVersion);
        Assert.False(connection.AutoBind);
        Assert.Equal(TimeSpan.FromSeconds(7), connection.Timeout);
    }

    [Fact]
    public async Task Connect_outside_scope_is_refused_before_any_ldap_traffic()
    {
        var audit = new MemoryAuditSink();
        var ctx = new TransportSettings(ItDoku.Core.Scope.ScopePolicy.Parse(["10.0.0.0/24"]), audit);
        await Assert.ThrowsAsync<ScopeViolationException>(() => SafeLdap.ConnectAsync(ctx, "192.0.2.10", null, CancellationToken.None));
        Assert.Empty(audit.Entries);
    }

    [Theory]
    [InlineData("pekList")]
    [InlineData("sambaNTPassword")]
    [InlineData("sambaPasswordHistory")]
    public void Further_secret_attributes_are_blocked(string attribute)
    {
        Assert.Throws<ReadOnlyViolationException>(() => LdapPolicy.ValidateSearch("DC=corp,DC=local", "(cn=x)", [attribute]));
    }

    [Fact]
    public void Ambiguous_name_resolution_is_blocked_in_filters()
    {
        Assert.Throws<ReadOnlyViolationException>(() => LdapPolicy.ValidateFilter("(anr=mueller)"));
        Assert.Throws<ReadOnlyViolationException>(() => LdapPolicy.ValidateFilter("(ANR=mueller)"));
        // Gegenprobe: ein ähnlich beginnender, normaler Name.
        LdapPolicy.ValidateFilter("(anrTest=x)");
    }

    [Fact]
    public void Only_requested_and_unblocked_attributes_are_kept_from_a_response()
    {
        var dropped = 0;
        IReadOnlyList<byte[]> v = [[1]];
        var kept = SafeLdap.KeepRequested(
            [("cn", v), ("member;range=0-1499", v), ("description", v), ("ms-Mcs-AdmPwd", v), ("1.2.840.113556.1.4.90", v)],
            ["cn", "member", "ms-Mcs-AdmPwdExpirationTime"], ref dropped);
        Assert.Equal(["cn", "member;range=0-1499"], kept.Select(k => k.Key));
        Assert.Equal(3, dropped);
    }

    [Fact]
    public void Connection_resolves_the_name_only_as_host_record()
    {
        // fullyQualifiedDnsHostName schaltet den DC-Locator ab (sonst wählte Windows bei einem Domänennamen irgendeinen DC).
        var id = SafeLdap.Identifier("dc1.corp.local");
        Assert.True(id.FullyQualifiedDnsHostName);
        Assert.False(id.Connectionless);
        Assert.Equal(["dc1.corp.local"], id.Servers);
        Assert.Equal(389, id.PortNumber);
    }

    [Fact]
    public void Local_error_on_bind_counts_as_logon_failure_only_with_a_typed_password()
    {
        var ex = new LdapException(SafeLdap.LocalError);
        Assert.True(SafeLdap.IsBindLocalError(ex, new System.Net.NetworkCredential("a", "b")));
        // Gegenprobe: angemeldetes Konto (kein Kennwort von uns) und andere Codes sperren nichts.
        Assert.False(SafeLdap.IsBindLocalError(ex, null));
        Assert.False(SafeLdap.IsBindLocalError(new LdapException(81), new System.Net.NetworkCredential("a", "b")));
    }

    [Theory]
    [InlineData("dc1.corp.local evil.example")]
    [InlineData("dc1.corp.local:636")]
    [InlineData("[::1]")]
    [InlineData("dc1..corp")]
    [InlineData("-dc1.corp")]
    [InlineData("dc1/x")]
    [InlineData("")]
    public void Names_the_windows_stack_would_read_differently_are_rejected(string host)
    {
        Assert.False(ScopedResolver.IsPlainHostName(host));
    }

    [Theory]
    [InlineData("dc1.corp.local")]
    [InlineData("DC1")]
    [InlineData("srv_alt.corp.local")]
    [InlineData("dc1.corp.local.")]
    [InlineData("10.0.0.5")]
    [InlineData("fd00::5")]
    public void Ordinary_names_and_addresses_pass(string host)
    {
        Assert.True(ScopedResolver.IsPlainHostName(host));
    }

    [Fact]
    public async Task A_name_with_a_server_list_is_refused_before_any_lookup()
    {
        var audit = new MemoryAuditSink();
        var ctx = new TransportSettings(ScopePolicy.Parse(["10.0.0.0/24"]), audit);
        var ex = await Assert.ThrowsAsync<ScopeViolationException>(() => SafeLdap.ConnectAsync(ctx, "dc1.invalid 10.0.0.9", null, CancellationToken.None));
        Assert.Contains("kein gültiger Rechnername", ex.Message);
        Assert.Empty(audit.Entries);
    }

    [Fact]
    public void Ldap_result_codes_are_classified_as_logon_failure_or_access_denied()
    {
        Assert.False(AuthErrors.IsAccessDeniedOnly(new LdapException(SafeLdap.InvalidCredentials)));
        Assert.True(AuthErrors.IsAuthFailure(new LdapException(SafeLdap.InvalidCredentials)));
        Assert.True(AuthErrors.IsAccessDeniedOnly(new LdapException(SafeLdap.InsufficientAccessRights)));
        // Gegenprobe: "Server nicht erreichbar" (81) ist kein Anmeldefehler und darf kein Profil sperren.
        Assert.False(AuthErrors.IsAuthFailure(new LdapException(81)));
    }
}
