using System.Net;
using ItDoku.Core;
using ItDoku.Core.Scope;
using ItDoku.Tests.Support;
using ItDoku.Transports;
using ItDoku.Transports.Http;

namespace ItDoku.Tests;

public class SafeHttpTests
{
    private static TransportSettings Ctx(MemoryAuditSink audit, string range = "127.0.0.1") =>
        new(ScopePolicy.Parse([range]), audit) { Timeout = TimeSpan.FromSeconds(5) };

    [Fact]
    public async Task Get_is_allowed_and_audited()
    {
        await using var server = new TestHttpServer();
        var audit = new MemoryAuditSink();
        using var http = new SafeHttp(Ctx(audit));
        using var resp = await http.GetAsync(new Uri(server.BaseUri, "redfish/v1"), TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        Assert.Equal(1, server.Connections);
        Assert.Contains(audit.Entries, e => e.Operation == "GET /redfish/v1" && e.Outcome == "200");
    }

    [Theory]
    [InlineData("POST")]
    [InlineData("PUT")]
    [InlineData("PATCH")]
    [InlineData("DELETE")]
    public async Task Writing_methods_are_blocked_before_any_connection(string method)
    {
        await using var server = new TestHttpServer();
        var audit = new MemoryAuditSink();
        using var http = new SafeHttp(Ctx(audit));
        var req = new HttpRequestMessage(new HttpMethod(method), new Uri(server.BaseUri, "redfish/v1/Systems/1/Actions/ComputerSystem.Reset"));
        await Assert.ThrowsAsync<ReadOnlyViolationException>(() => http.SendAsync(req, TestContext.Current.CancellationToken));
        Assert.Equal(0, server.Connections);
        Assert.Contains(audit.Entries, e => e.Outcome == "blocked");
    }

    [Fact]
    public async Task Connection_outside_scope_is_refused_at_connect()
    {
        await using var server = new TestHttpServer();
        var audit = new MemoryAuditSink();
        using var http = new SafeHttp(Ctx(audit, "10.0.0.0/8"));
        // Unwrapped so that the runner marks the job as a target range violation (not as a network error).
        await Assert.ThrowsAsync<ScopeViolationException>(() => http.GetAsync(server.BaseUri, TestContext.Current.CancellationToken));
        Assert.Equal(0, server.Connections);
    }

    [Fact]
    public async Task Redirects_are_not_followed()
    {
        await using var other = new TestHttpServer();
        await using var server = new TestHttpServer(_ => TestHttpServer.Response(302, "", $"Location: {other.BaseUri}elsewhere"));
        var audit = new MemoryAuditSink();
        using var http = new SafeHttp(Ctx(audit));
        using var resp = await http.GetAsync(server.BaseUri, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.Found, resp.StatusCode);
        Assert.Equal(0, other.Connections);
    }

    [Fact]
    public async Task System_proxy_is_ignored()
    {
        // A corporate proxy (e.g. a cloud proxy) would route the traffic out of the network.
        await using var proxy = new TestHttpServer();
        await using var target = new TestHttpServer();
        var previous = HttpClient.DefaultProxy;
        try
        {
            HttpClient.DefaultProxy = new WebProxy(proxy.BaseUri) { BypassProxyOnLocal = false };
            var ct = TestContext.Current.CancellationToken;

            // Counter-check: a normal HttpClient really uses the proxy.
            using (var plain = new HttpClient(new SocketsHttpHandler()))
            {
                try { await plain.GetAsync(target.BaseUri, ct); } catch { /* the response does not matter */ }
            }
            Assert.Equal(1, proxy.Connections);

            using var http = new SafeHttp(Ctx(new MemoryAuditSink()));
            using var resp = await http.GetAsync(target.BaseUri, ct);
            Assert.Equal(1, proxy.Connections);
            Assert.Equal(1, target.Connections);
        }
        finally
        {
            HttpClient.DefaultProxy = previous;
        }
    }

    [Fact]
    public async Task Session_login_allows_delete_of_own_session_only()
    {
        await using var server = new TestHttpServer(line => line.StartsWith("POST", StringComparison.Ordinal)
            ? TestHttpServer.Response(201, "{}", "Location: /redfish/v1/SessionService/Sessions/42", "X-Auth-Token: abc")
            : TestHttpServer.Response(200, "{}"));
        var policy = new HttpWritePolicy().AllowSessionLogin("/redfish/v1/SessionService/Sessions");
        using var http = new SafeHttp(Ctx(new MemoryAuditSink()), policy);
        var ct = TestContext.Current.CancellationToken;

        // Closing a foreign session: blocked before a session even exists
        var foreign = new HttpRequestMessage(HttpMethod.Delete, new Uri(server.BaseUri, "redfish/v1/SessionService/Sessions/7"));
        await Assert.ThrowsAsync<ReadOnlyViolationException>(() => http.SendAsync(foreign, ct));

        using var login = await http.SendAsync(new HttpRequestMessage(HttpMethod.Post, new Uri(server.BaseUri, "redfish/v1/SessionService/Sessions")), ct);
        Assert.Equal(HttpStatusCode.Created, login.StatusCode);

        using var logout = await http.SendAsync(new HttpRequestMessage(HttpMethod.Delete, new Uri(server.BaseUri, "redfish/v1/SessionService/Sessions/42")), ct);
        Assert.Equal(HttpStatusCode.OK, logout.StatusCode);

        // After logoff even one's own session is no longer an allowed target
        var again = new HttpRequestMessage(HttpMethod.Delete, new Uri(server.BaseUri, "redfish/v1/SessionService/Sessions/42"));
        await Assert.ThrowsAsync<ReadOnlyViolationException>(() => http.SendAsync(again, ct));

        // Other POSTs remain forbidden
        var action = new HttpRequestMessage(HttpMethod.Post, new Uri(server.BaseUri, "redfish/v1/Systems/1/Actions/ComputerSystem.Reset"));
        await Assert.ThrowsAsync<ReadOnlyViolationException>(() => http.SendAsync(action, ct));
    }

    private static CredentialProfile Profile() =>
        new() { Name = "ZZZ QA Veeam", Kind = CredentialKind.UserPassword, UserName = "zzzqa", Secret = CredentialProfile.ToSecure("zzzqa-secret") };

    [Fact]
    public async Task Request_body_is_sent_over_https_only()
    {
        var policy = () => new HttpWritePolicy().AllowLoginPost("/api/oauth2/token");
        FormUrlEncodedContent Body() => new([new("grant_type", "password"), new("username", "zzzqa"), new("password", "zzzqa-secret")]);
        var ct = TestContext.Current.CancellationToken;

        await using var plain = new TestHttpServer();
        using (var http = new SafeHttp(Ctx(new MemoryAuditSink()), policy()))
        {
            var req = new HttpRequestMessage(HttpMethod.Post, new Uri(plain.BaseUri, "api/oauth2/token")) { Content = Body() };
            await Assert.ThrowsAsync<ReadOnlyViolationException>(() => http.SendAsync(req, ct));
        }
        Assert.Equal(0, plain.Connections);

        // Counter-check: over HTTPS (self-signed) the same login works, and the body arrives.
        await using var tls = new TestHttpServer(tls: true);
        using (var http = new SafeHttp(Ctx(new MemoryAuditSink()), policy()))
        {
            using var resp = await http.SendAsync(new HttpRequestMessage(HttpMethod.Post, new Uri(tls.BaseUri, "api/oauth2/token")) { Content = Body() }, ct);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        }
        Assert.Contains(tls.Requests, r => r.EndsWith("grant_type=password&username=zzzqa&password=zzzqa-secret", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Logout_post_is_allowed_and_a_rejection_does_not_lock_the_profile()
    {
        await using var server = new TestHttpServer(_ => TestHttpServer.Response(401));
        var profile = Profile();
        using var http = new SafeHttp(Ctx(new MemoryAuditSink()), new HttpWritePolicy().AllowLogoutPost("/api/oauth2/logout"));
        var ct = TestContext.Current.CancellationToken;

        using (var resp = await http.SendAsync(new HttpRequestMessage(HttpMethod.Post, new Uri(server.BaseUri, "api/oauth2/logout")), ct, profile))
            Assert.Equal(HttpStatusCode.Unauthorized, resp.StatusCode);
        Assert.False(profile.IsDisabled);

        // Other POSTs remain forbidden, including similar paths.
        await Assert.ThrowsAsync<ReadOnlyViolationException>(() =>
            http.SendAsync(new HttpRequestMessage(HttpMethod.Post, new Uri(server.BaseUri, "api/oauth2/logout/x")), ct, profile));
        await Assert.ThrowsAsync<ReadOnlyViolationException>(() =>
            http.SendAsync(new HttpRequestMessage(HttpMethod.Post, new Uri(server.BaseUri, "api/v1/jobs/1/start")), ct, profile));

        // Counter-check: 401 on an ordinary query still disables the profile.
        await Assert.ThrowsAsync<AuthenticationFailedException>(() =>
            http.SendAsync(new HttpRequestMessage(HttpMethod.Get, new Uri(server.BaseUri, "api/v1/jobs")), ct, profile));
        Assert.True(profile.IsDisabled);
    }

    [Fact]
    public void Veeam_api_version_header_is_allowed()
    {
        using var http = new SafeHttp(Ctx(new MemoryAuditSink()));
        http.SetSessionHeader("x-api-version", "1.1-rev0");
        // Counter-check: unknown headers remain blocked.
        Assert.Throws<ReadOnlyViolationException>(() => http.SetSessionHeader("x-forwarded-for", "1.2.3.4"));
    }
}
