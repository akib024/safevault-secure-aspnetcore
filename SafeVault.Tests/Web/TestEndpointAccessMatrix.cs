using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using NUnit.Framework;

namespace SafeVault.Tests.Web;

/// <summary>
/// The access-control matrix: every endpoint × every kind of caller, with the expected result
/// written down in one table. Each cell runs as its own test against the real app.
/// <para>
/// The inventory tests at the bottom read the app's live route table and fail if an endpoint
/// exists that this matrix doesn't cover, or if anything allows anonymous access without being
/// on the public list, so new endpoints can't ship without an access decision.
/// </para>
/// </summary>
[TestFixture]
public class TestEndpointAccessMatrix
{
    public enum Caller { Anonymous, NoRole, Guest, User, Admin }

    public enum Outcome
    {
        Allowed,       // the request reached the endpoint
        LoginRedirect, // page: not signed in, sent to /Account/Login
        AccessDenied,  // page: signed in but lacking the role, sent to /Account/AccessDenied
        Unauthorized,  // API: 401, no valid bearer token
        Forbidden,     // API: 403, valid token but not permitted
    }

    public sealed record EndpointRule(
        string Method, string Path, string[] Routes, bool IsApi,
        Outcome Anonymous, Outcome NoRole, Outcome Guest, Outcome User, Outcome Admin)
    {
        public Outcome ExpectedFor(Caller caller) => caller switch
        {
            Caller.Anonymous => Anonymous,
            Caller.NoRole => NoRole,
            Caller.Guest => Guest,
            Caller.User => User,
            _ => Admin,
        };

        public bool IsPublic => Anonymous == Outcome.Allowed;
        public override string ToString() => $"{Method} {Path}";
    }

    private const Outcome A = Outcome.Allowed, L = Outcome.LoginRedirect, D = Outcome.AccessDenied,
        U = Outcome.Unauthorized, F = Outcome.Forbidden;

    // {self} = the caller's own user ID, {target} = another user's ID.
    private static readonly EndpointRule[] Matrix =
    [
        //  method    path                                         route template(s)                                    api    Anon NoRole Guest User Admin
        new("GET",    "/",                                         ["", "Index"],                                       false, A, A, A, A, A),
        new("GET",    "/Account/Login",                            ["Account/Login"],                                   false, A, A, A, A, A),
        new("GET",    "/Account/Register",                         ["Account/Register"],                                false, A, A, A, A, A),
        new("GET",    "/Account/Logout",                           ["Account/Logout"],                                  false, A, A, A, A, A),
        new("GET",    "/Account/AccessDenied",                     ["Account/AccessDenied"],                            false, A, A, A, A, A),
        new("GET",    "/Error",                                    ["Error"],                                           false, A, A, A, A, A),
        new("GET",    "/Account/Profile",                          ["Account/Profile"],                                 false, L, A, A, A, A),
        new("GET",    "/Vault",                                    ["Vault"],                                           false, L, D, D, A, A),
        new("GET",    "/Admin",                                    ["Admin", "Admin/Index"],                            false, L, D, D, D, A),
        new("POST",   "/Admin?handler=Assign",                     ["Admin", "Admin/Index"],                            false, L, D, D, D, A),
        new("POST",   "/Admin?handler=Remove",                     ["Admin", "Admin/Index"],                            false, L, D, D, D, A),
        // Framework catch-all for unknown file paths: covered by the deny-by-default fallback policy,
        // so anonymous visitors are sent to login and signed-in users get a 404.
        new("GET",    "/no-such-file.txt",                         ["{**path:file}"],                                   false, L, A, A, A, A),

        new("GET",    "/api/auth/me",                              ["api/auth/me"],                                     true,  U, A, A, A, A),
        new("GET",    "/api/vault",                                ["api/vault"],                                       true,  U, F, F, A, A),
        new("GET",    "/api/users/{self}",                         ["api/users/{id:guid}"],                             true,  U, A, A, A, A),
        new("GET",    "/api/users/{target}",                       ["api/users/{id:guid}"],                             true,  U, F, F, F, A),
        new("GET",    "/api/admin/users",                          ["api/admin/users"],                                 true,  U, F, F, F, A),
        new("POST",   "/api/admin/users/{target}/roles/Guest",     ["api/admin/users/{userId:guid}/roles/{role}"],      true,  U, F, F, F, A),
        new("DELETE", "/api/admin/users/{target}/roles/Guest",     ["api/admin/users/{userId:guid}/roles/{role}"],      true,  U, F, F, F, A),
    ];

    /// <summary>
    /// Public by design (the password or refresh token in the body is the credential), but not in
    /// the matrix because they need a request body; see TestJwtAuthentication and TestRefreshTokens.
    /// Static files (CSS) are also public.
    /// </summary>
    private static readonly string[] OtherPublicRoutes = ["api/auth/token", "api/auth/refresh", "api/auth/revoke"];

    public static IEnumerable<TestCaseData> MatrixCases() =>
        from rule in Matrix
        from caller in Enum.GetValues<Caller>()
        let expected = rule.ExpectedFor(caller)
        select new TestCaseData(rule, caller, expected).SetName($"{rule.Method} {rule.Path} as {caller} is {expected}");

    public static IEnumerable<TestCaseData> ApiRules() =>
        Matrix.Where(r => r.IsApi).Select(r => new TestCaseData(r).SetName($"{r.Method} {r.Path} ignores the Admin cookie"));

    public static IEnumerable<TestCaseData> ProtectedPageRules() =>
        Matrix.Where(r => !r.IsApi && !r.IsPublic && r.Method == "GET")
            .Select(r => new TestCaseData(r).SetName($"{r.Method} {r.Path} ignores an Admin bearer token"));

    // ---------- Fixture: one account per role, signed in two ways ----------

    private const string Password = "Correct-Horse-42";
    private const string AdminPassword = "Vault-Keeper-Phrase-2026";

    private static readonly Dictionary<Caller, string> Usernames = new()
    {
        [Caller.NoRole] = "matrixnorole",
        [Caller.Guest] = "matrixguest",
        [Caller.User] = "matrixuser",
        [Caller.Admin] = "matrixadmin",
    };

    private SafeVaultWebFactory _factory = null!;
    private readonly Dictionary<Caller, HttpClient> _browsers = []; // signed in with the login cookie
    private readonly Dictionary<Caller, string> _tokens = [];       // JWT bearer tokens
    private readonly Dictionary<Caller, string> _userIds = [];
    private string _targetUserId = null!;

    [OneTimeSetUp]
    public async Task OneTimeSetUp()
    {
        _factory = new SafeVaultWebFactory(settings: new Dictionary<string, string?>
        {
            ["Seed:AdminUsername"] = Usernames[Caller.Admin],
            ["Seed:AdminEmail"] = "matrixadmin@example.com",
            ["Seed:AdminPassword"] = AdminPassword,
        });
        await _factory.CreateUserAsync(Usernames[Caller.NoRole], Password);
        await _factory.CreateUserAsync(Usernames[Caller.Guest], Password, "Guest");
        await _factory.CreateUserAsync(Usernames[Caller.User], Password, "User");
        _targetUserId = (await _factory.CreateUserAsync("matrixtarget", Password, "User")).Id;

        _browsers[Caller.Anonymous] = _factory.CreateBrowser();
        foreach (var (caller, username) in Usernames)
        {
            string password = caller == Caller.Admin ? AdminPassword : Password;
            var browser = _factory.CreateBrowser();
            var login = await SafeVaultWebFactory.LoginAsync(browser, username, password);
            Assert.That(login.StatusCode, Is.EqualTo(HttpStatusCode.Redirect), $"cookie login as {caller}");
            _browsers[caller] = browser;

            var tokenResponse = await browser.PostAsJsonAsync("/api/auth/token", new { username, password });
            _tokens[caller] = JsonDocument.Parse(await tokenResponse.Content.ReadAsStringAsync())
                .RootElement.GetProperty("accessToken").GetString()!;
            _userIds[caller] = (await _factory.FindUserAsync(username))!.Id;
        }
    }

    [OneTimeTearDown]
    public void OneTimeTearDown()
    {
        foreach (var browser in _browsers.Values)
            browser.Dispose();
        _factory.Dispose();
    }

    // ---------- The matrix ----------

    [TestCaseSource(nameof(MatrixCases))]
    public async Task Endpoint_GivesEachCallerExactlyTheExpectedAccess(EndpointRule rule, Caller caller, Outcome expected)
    {
        var response = rule.IsApi ? await CallApiAsync(rule, caller, _tokens.GetValueOrDefault(caller)) : await CallPageAsync(rule, caller);

        Assert.That(Classify(response), Is.EqualTo(expected),
            $"{rule} as {caller}: HTTP {(int)response.StatusCode}, Location {response.Headers.Location}");
    }

    // ---------- Credentials only work on their own channel ----------

    [TestCaseSource(nameof(ApiRules))]
    public async Task ApiEndpoint_IgnoresTheLoginCookie(EndpointRule rule)
    {
        // The admin's browser holds a valid login cookie, but no bearer token is sent.
        var response = await CallApiAsync(rule, Caller.Admin, token: null, client: _browsers[Caller.Admin]);

        Assert.That(Classify(response), Is.EqualTo(Outcome.Unauthorized), "cookies would make the API vulnerable to CSRF");
    }

    [TestCaseSource(nameof(ProtectedPageRules))]
    public async Task ProtectedPage_IgnoresBearerTokens(EndpointRule rule)
    {
        using var client = _factory.CreateBrowser(); // no cookie
        var request = new HttpRequestMessage(HttpMethod.Get, rule.Path);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _tokens[Caller.Admin]);

        var response = await client.SendAsync(request);

        Assert.That(Classify(response), Is.EqualTo(Outcome.LoginRedirect), "pages authenticate with the cookie only");
    }

    // ---------- Inventory: the matrix must match the app ----------

    private List<(string Route, RouteEndpoint Endpoint)> LiveEndpoints() =>
        _factory.Services.GetRequiredService<EndpointDataSource>().Endpoints
            .OfType<RouteEndpoint>()
            .Select(e => (Route: (e.RoutePattern.RawText ?? string.Empty).Trim('/'), Endpoint: e))
            .Where(e => !IsStaticFile(e.Route))
            .ToList();

    private static bool IsStaticFile(string route) => route.Split('/')[^1].Contains('.');

    [Test]
    public void EveryEndpoint_HasAnAccessDecisionInTheMatrix()
    {
        var covered = Matrix.SelectMany(r => r.Routes).Concat(OtherPublicRoutes).ToHashSet(StringComparer.OrdinalIgnoreCase);

        var uncovered = LiveEndpoints().Select(e => e.Route).Where(r => !covered.Contains(r)).Distinct().ToList();

        Assert.That(uncovered, Is.Empty,
            "These endpoints have no row in the access matrix. Decide who may call them and add a row.");
    }

    [Test]
    public void MatrixRoutes_AllExistInTheApp()
    {
        var live = LiveEndpoints().Select(e => e.Route).ToHashSet(StringComparer.OrdinalIgnoreCase);

        var stale = Matrix.SelectMany(r => r.Routes).Where(r => !live.Contains(r)).Distinct().ToList();

        Assert.That(stale, Is.Empty, "The matrix lists routes the app no longer has. Remove or fix them.");
    }

    [Test]
    public void OnlyApprovedEndpoints_AllowAnonymousAccess()
    {
        var approvedPublic = Matrix.Where(r => r.IsPublic).SelectMany(r => r.Routes).Concat(OtherPublicRoutes)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var unexpectedlyPublic = LiveEndpoints()
            .Where(e => e.Endpoint.Metadata.GetMetadata<IAllowAnonymous>() is not null)
            .Select(e => e.Route)
            .Where(r => !approvedPublic.Contains(r))
            .Distinct()
            .ToList();

        Assert.That(unexpectedlyPublic, Is.Empty, "[AllowAnonymous] was added to an endpoint that should be protected.");
    }

    [Test]
    public void ProtectedEndpoints_DoNotAllowAnonymous()
    {
        var protectedRoutes = Matrix.Where(r => !r.IsPublic).SelectMany(r => r.Routes).ToHashSet(StringComparer.OrdinalIgnoreCase);

        var leaks = LiveEndpoints()
            .Where(e => protectedRoutes.Contains(e.Route) && e.Endpoint.Metadata.GetMetadata<IAllowAnonymous>() is not null)
            .Select(e => e.Route)
            .ToList();

        Assert.That(leaks, Is.Empty);
    }

    [Test]
    public async Task FallbackPolicy_DeniesAnonymousAccessByDefault()
    {
        var provider = _factory.Services.GetRequiredService<IAuthorizationPolicyProvider>();

        var fallback = await provider.GetFallbackPolicyAsync();

        Assert.That(fallback, Is.Not.Null, "without a fallback policy, an unannotated endpoint would be public");
        Assert.That(fallback!.Requirements.OfType<Microsoft.AspNetCore.Authorization.Infrastructure.DenyAnonymousAuthorizationRequirement>(),
            Is.Not.Empty);
    }

    [Test]
    public void StaticFiles_ArePublic_SoTheLoginPageCanBeStyled()
    {
        var staticEndpoints = _factory.Services.GetRequiredService<EndpointDataSource>().Endpoints
            .OfType<RouteEndpoint>()
            .Where(e => IsStaticFile((e.RoutePattern.RawText ?? string.Empty).Trim('/')))
            .ToList();

        Assert.That(staticEndpoints, Is.Not.Empty);
        Assert.That(staticEndpoints.All(e => e.Metadata.GetMetadata<IAllowAnonymous>() is not null), Is.True);
    }

    // ---------- Helpers ----------

    private string ResolvePath(string path, Caller caller) => path
        .Replace("{self}", _userIds.GetValueOrDefault(caller, _targetUserId))
        .Replace("{target}", _targetUserId);

    private async Task<HttpResponseMessage> CallPageAsync(EndpointRule rule, Caller caller)
    {
        var browser = _browsers[caller];
        string path = ResolvePath(rule.Path, caller);

        if (rule.Method == "GET")
            return await browser.GetAsync(path);

        // POST like a browser, with a valid antiforgery token from a page this caller can open,
        // so the only thing that can stop the request is authorization.
        return await SafeVaultWebFactory.PostFormAsync(browser, path,
            new Dictionary<string, string> { ["userId"] = _targetUserId, ["role"] = "Guest" },
            tokenFrom: caller == Caller.Anonymous ? "/Account/Login" : "/Account/Profile");
    }

    private async Task<HttpResponseMessage> CallApiAsync(EndpointRule rule, Caller caller, string? token, HttpClient? client = null)
    {
        var request = new HttpRequestMessage(new HttpMethod(rule.Method), ResolvePath(rule.Path, caller));
        if (token is not null)
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);

        if (client is not null)
            return await client.SendAsync(request);

        using var fresh = _factory.CreateBrowser(); // no cookies, only the token
        return await fresh.SendAsync(request);
    }

    private static Outcome Classify(HttpResponseMessage response)
    {
        if (response.StatusCode == HttpStatusCode.Unauthorized) return Outcome.Unauthorized;
        if (response.StatusCode == HttpStatusCode.Forbidden) return Outcome.Forbidden;

        if (response.StatusCode == HttpStatusCode.Redirect && response.Headers.Location is { } location)
        {
            string target = location.IsAbsoluteUri ? location.AbsolutePath : location.OriginalString.Split('?')[0];
            if (target.Equals("/Account/Login", StringComparison.OrdinalIgnoreCase)) return Outcome.LoginRedirect;
            if (target.Equals("/Account/AccessDenied", StringComparison.OrdinalIgnoreCase)) return Outcome.AccessDenied;
        }

        // Anything else (200, 204, 404 for a missing record, 409 for a no-op role change,
        // or a redirect after a successful POST) means authorization let the request through.
        return Outcome.Allowed;
    }
}
