using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using NUnit.Framework;
using static SafeVault.Tests.AttackPayloads;

namespace SafeVault.Tests.Web;

/// <summary>
/// Attack simulation against the running web application: every SQL injection and XSS payload
/// in <see cref="AttackPayloads"/> is fired at every input: form fields, JSON bodies, route
/// values, query strings and stored content. Each attempt must be blocked, leak nothing, and
/// leave the database intact.
/// </summary>
[TestFixture, Category("Attack simulation")]
public class TestAttackSimulation
{
    private const string Password = "Correct-Horse-42";
    private SafeVaultWebFactory _factory = null!;
    private int _baselineUsers;
    private string _adminToken = null!;

    [OneTimeSetUp]
    public async Task OneTimeSetUp()
    {
        _factory = new SafeVaultWebFactory();
        await _factory.CreateUserAsync("alice", Password, "User");
        await _factory.CreateUserAsync("attackadmin", Password, "Admin");
        await _factory.UseDbAsync(async db => _baselineUsers = await db.Users.CountAsync());
        _adminToken = await TokenAsync("attackadmin");
    }

    [OneTimeTearDown]
    public void OneTimeTearDown() => _factory.Dispose();

    // ---------- Helpers ----------

    private async Task<string> NewUserAsync(string role = "User")
    {
        string username = "user" + Guid.NewGuid().ToString("N")[..12];
        await _factory.CreateUserAsync(username, Password, role);
        return username;
    }

    private async Task<string> TokenAsync(string username)
    {
        using var client = _factory.CreateBrowser();
        var response = await client.PostAsJsonAsync("/api/auth/token", new { username, password = Password });
        return JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement.GetProperty("accessToken").GetString()!;
    }

    private static bool HasAuthCookie(HttpResponseMessage r) =>
        r.Headers.TryGetValues("Set-Cookie", out var c) && c.Any(x => x.StartsWith("SafeVault.Auth="));

    /// <summary>Every table still exists, no users were deleted, and a legitimate user can still sign in.</summary>
    private async Task AssertDatabaseIntactAsync()
    {
        await _factory.UseDbAsync(async db =>
        {
            Assert.That(await db.Users.CountAsync(), Is.GreaterThanOrEqualTo(_baselineUsers), "no users deleted");
            Assert.That(async () => await db.VaultItems.CountAsync(), Throws.Nothing, "VaultItems table exists");
            Assert.That(async () => await db.RefreshTokens.CountAsync(), Throws.Nothing, "RefreshTokens table exists");
            Assert.That(async () => await db.Roles.CountAsync(), Throws.Nothing, "roles table exists");
        });
        using var client = _factory.CreateBrowser();
        var login = await client.PostAsJsonAsync("/api/auth/token", new { username = "alice", password = Password });
        Assert.That(login.StatusCode, Is.EqualTo(HttpStatusCode.OK), "legitimate login still works");
    }

    private static async Task<string> BodyAsync(HttpResponseMessage r) => await r.Content.ReadAsStringAsync();

    // =====================================================================
    // SQL injection
    // =====================================================================

    [TestCaseSource(typeof(AttackPayloads), nameof(SqlInjectionCases)), Category("SQL injection")]
    public async Task Sqli_LoginFormUsername_DoesNotBypassLogin(string payload)
    {
        using var browser = _factory.CreateBrowser();
        var timer = Stopwatch.StartNew();

        var response = await SafeVaultWebFactory.LoginAsync(browser, payload, Password);

        Assert.That(HasAuthCookie(response), Is.False, "no session for an injected username");
        Assert.That(timer.Elapsed, Is.LessThan(TimeSpan.FromSeconds(3)), "time-based payloads cause no delay");
        AssertNoErrorLeak((int)response.StatusCode, await BodyAsync(response), "login username");
        await AssertDatabaseIntactAsync();
    }

    [TestCaseSource(typeof(AttackPayloads), nameof(SqlInjectionCases)), Category("SQL injection")]
    public async Task Sqli_LoginFormPassword_DoesNotBypassLogin(string payload)
    {
        string victim = await NewUserAsync();
        using var browser = _factory.CreateBrowser();

        var response = await SafeVaultWebFactory.LoginAsync(browser, victim, payload);

        Assert.That(HasAuthCookie(response), Is.False, "a password is compared as a hash, never as SQL");
        AssertNoErrorLeak((int)response.StatusCode, await BodyAsync(response), "login password");
        await AssertDatabaseIntactAsync();
    }

    [TestCaseSource(typeof(AttackPayloads), nameof(SqlInjectionCases)), Category("SQL injection")]
    public async Task Sqli_TokenApi_NeverIssuesAToken(string payload)
    {
        string victim = await NewUserAsync();
        using var client = _factory.CreateBrowser();

        var inUsername = await client.PostAsJsonAsync("/api/auth/token", new { username = payload, password = Password });
        var inPassword = await client.PostAsJsonAsync("/api/auth/token", new { username = victim, password = payload });

        foreach (var (response, field) in new[] { (inUsername, "username"), (inPassword, "password") })
        {
            string body = await BodyAsync(response);
            Assert.That(response.StatusCode, Is.Not.EqualTo(HttpStatusCode.OK), $"token issued via {field}");
            Assert.That(body, Does.Not.Contain("accessToken"));
            AssertNoErrorLeak((int)response.StatusCode, body, $"token api {field}");
        }
        await AssertDatabaseIntactAsync();
    }

    [TestCaseSource(typeof(AttackPayloads), nameof(SqlInjectionCases)), Category("SQL injection")]
    public async Task Sqli_RefreshAndRevokeApis_AreNotInjectable(string payload)
    {
        using var client = _factory.CreateBrowser();

        var refresh = await client.PostAsJsonAsync("/api/auth/refresh", new { refreshToken = payload });
        var revoke = await client.PostAsJsonAsync("/api/auth/revoke", new { refreshToken = payload });

        Assert.That(refresh.StatusCode, Is.Not.EqualTo(HttpStatusCode.OK));
        AssertNoErrorLeak((int)refresh.StatusCode, await BodyAsync(refresh), "refresh");
        AssertNoErrorLeak((int)revoke.StatusCode, await BodyAsync(revoke), "revoke");
        await AssertDatabaseIntactAsync();
    }

    [TestCaseSource(typeof(AttackPayloads), nameof(SqlInjectionCases)), Category("SQL injection")]
    public async Task Sqli_RegistrationUsernameAndEmail_CreateNoAccount(string payload)
    {
        using var browser = _factory.CreateBrowser();

        var asUsername = await SafeVaultWebFactory.PostFormAsync(browser, "/Account/Register", new Dictionary<string, string>
        {
            ["Input.Username"] = payload, ["Input.Email"] = $"{Guid.NewGuid():N}@example.com",
            ["Input.Password"] = Password, ["Input.ConfirmPassword"] = Password,
        });
        string username = "user" + Guid.NewGuid().ToString("N")[..12];
        var asEmail = await SafeVaultWebFactory.PostFormAsync(browser, "/Account/Register", new Dictionary<string, string>
        {
            ["Input.Username"] = username, ["Input.Email"] = payload,
            ["Input.Password"] = Password, ["Input.ConfirmPassword"] = Password,
        });

        Assert.That(await _factory.FindUserAsync(payload), Is.Null, "no account with an injected username");
        Assert.That(await _factory.FindUserAsync(username), Is.Null, "no account with an injected email");
        AssertNoErrorLeak((int)asUsername.StatusCode, await BodyAsync(asUsername), "register username");
        AssertNoErrorLeak((int)asEmail.StatusCode, await BodyAsync(asEmail), "register email");
        await AssertDatabaseIntactAsync();
    }

    [TestCaseSource(typeof(AttackPayloads), nameof(SqlInjectionCases)), Category("SQL injection")]
    public async Task Sqli_InPassword_IsJustData_AndWorksAsAPassword(string payload)
    {
        // Passwords accept any character (they are only hashed). A long-enough SQL payload is a
        // valid, if odd, password: registering with it must work, and so must logging in with it.
        string padded = payload.Length >= 12 ? payload : payload + " padding-to-12";
        if (padded.Contains('\0')) padded = padded.Replace("\0", ""); // NUL can't be posted in a form
        string username = "user" + Guid.NewGuid().ToString("N")[..12];
        using var browser = _factory.CreateBrowser();

        await SafeVaultWebFactory.PostFormAsync(browser, "/Account/Register", new Dictionary<string, string>
        {
            ["Input.Username"] = username, ["Input.Email"] = $"{username}@example.com",
            ["Input.Password"] = padded, ["Input.ConfirmPassword"] = padded,
        });
        using var api = _factory.CreateBrowser();
        var login = await api.PostAsJsonAsync("/api/auth/token", new { username, password = padded });

        Assert.That(await _factory.FindUserAsync(username), Is.Not.Null);
        Assert.That(login.StatusCode, Is.EqualTo(HttpStatusCode.OK), "the exact payload, as data, is the password");
        await AssertDatabaseIntactAsync();
    }

    [TestCaseSource(typeof(AttackPayloads), nameof(SqlInjectionCases)), Category("SQL injection")]
    public async Task Sqli_StoredInVaultContent_IsSavedLiterally_AndHarmsNothing(string payload)
    {
        // Includes second-order injection: the stored payload is read back and rendered.
        string bystander = await NewUserAsync();
        using (var other = _factory.CreateBrowser())
        {
            await SafeVaultWebFactory.LoginAsync(other, bystander, Password);
            await AddVaultItemAsync(other, "bystander item");
        }
        string attacker = await NewUserAsync();
        using var browser = _factory.CreateBrowser();
        await SafeVaultWebFactory.LoginAsync(browser, attacker, Password);

        var add = await AddVaultItemAsync(browser, payload.Replace("\0", ""), notes: payload.Replace("\0", ""));
        var page = await browser.GetAsync("/Vault");

        AssertNoErrorLeak((int)add.StatusCode, await BodyAsync(add), "vault add");
        AssertNoErrorLeak((int)page.StatusCode, await BodyAsync(page), "vault render");
        var attackerItems = await ItemsOfAsync(attacker);
        Assert.That(attackerItems.Select(i => i.Title), Is.EqualTo(new[] { payload.Replace("\0", "").Trim() }), "stored as literal text");
        Assert.That((await ItemsOfAsync(bystander)).Select(i => i.Title), Is.EqualTo(new[] { "bystander item" }), "other users' data untouched");
        await AssertDatabaseIntactAsync();
    }

    [TestCaseSource(typeof(AttackPayloads), nameof(SqlInjectionCases)), Category("SQL injection")]
    public async Task Sqli_InRouteValues_MatchesNothing(string payload)
    {
        string alice = (await _factory.FindUserAsync("alice"))!.Id;
        string encoded = Uri.EscapeDataString(payload);
        using var client = _factory.CreateBrowser();

        var paths = new[]
        {
            (HttpMethod.Get, $"/api/users/{encoded}"),
            (HttpMethod.Post, $"/api/admin/users/{encoded}/roles/User"),
            (HttpMethod.Post, $"/api/admin/users/{alice}/roles/{encoded}"),
            (HttpMethod.Delete, $"/api/admin/users/{alice}/roles/{encoded}"),
        };
        foreach (var (method, path) in paths)
        {
            var request = new HttpRequestMessage(method, path);
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _adminToken);
            HttpResponseMessage response;
            try
            {
                response = await client.SendAsync(request);
            }
            catch (InvalidOperationException ex) when (ex.Message.Contains("null characters"))
            {
                // %00 in a path is refused by the server host before any app code runs
                // (Kestrel answers 400; the in-memory test host throws). Either way: blocked.
                continue;
            }

            Assert.That((int)response.StatusCode, Is.AnyOf(400, 404), $"{method} {path}");
            AssertNoErrorLeak((int)response.StatusCode, await BodyAsync(response), path);
        }
        Assert.That(await _factory.GetRolesAsync("alice"), Is.EqualTo(new[] { "User" }), "no role change");
        await AssertDatabaseIntactAsync();
    }

    [TestCaseSource(typeof(AttackPayloads), nameof(SqlInjectionCases)), Category("SQL injection")]
    public async Task Sqli_InAdminDashboardFormFields_IsRejected(string payload)
    {
        string alice = (await _factory.FindUserAsync("alice"))!.Id;
        using var admin = _factory.CreateBrowser();
        await SafeVaultWebFactory.LoginAsync(admin, "attackadmin", Password);

        foreach (var (userId, role) in new[] { (payload, "Admin"), (alice, payload) })
        {
            var response = await SafeVaultWebFactory.PostFormAsync(admin, "/Admin?handler=Assign",
                new Dictionary<string, string> { ["userId"] = userId.Replace("\0", ""), ["role"] = role.Replace("\0", "") },
                tokenFrom: "/Admin");
            AssertNoErrorLeak((int)response.StatusCode, await BodyAsync(response), "admin form");
            Assert.That(await admin.GetStringAsync("/Admin"), Does.Contain("Invalid request."));
        }
        Assert.That(await _factory.GetRolesAsync("alice"), Is.EqualTo(new[] { "User" }), "no privilege change");
        await AssertDatabaseIntactAsync();
    }

    // =====================================================================
    // XSS through form fields
    // =====================================================================

    [TestCaseSource(typeof(AttackPayloads), nameof(XssCases)), Category("XSS")]
    public async Task Xss_ReflectedInLoginForm_IsNeutralised(string payload)
    {
        using var browser = _factory.CreateBrowser();

        var response = await SafeVaultWebFactory.LoginAsync(browser, payload, payload);
        string html = await BodyAsync(response);

        AssertNoActiveContent(html, "login form re-display");
        AssertNoErrorLeak((int)response.StatusCode, html, "login form");
    }

    [TestCaseSource(typeof(AttackPayloads), nameof(XssCases)), Category("XSS")]
    public async Task Xss_ReflectedInRegistrationForm_IsNeutralised(string payload)
    {
        using var browser = _factory.CreateBrowser();

        var response = await SafeVaultWebFactory.PostFormAsync(browser, "/Account/Register", new Dictionary<string, string>
        {
            ["Input.Username"] = payload, ["Input.Email"] = payload,
            ["Input.Password"] = "short", ["Input.ConfirmPassword"] = "different",
        });
        string html = await BodyAsync(response);

        AssertNoActiveContent(html, "registration form re-display");
        Assert.That(await _factory.FindUserAsync(payload), Is.Null);
    }

    [TestCaseSource(typeof(AttackPayloads), nameof(XssCases)), Category("XSS")]
    public async Task Xss_StoredInVaultItem_IsNeverExecuted(string payload)
    {
        string username = await NewUserAsync();
        using var browser = _factory.CreateBrowser();
        await SafeVaultWebFactory.LoginAsync(browser, username, Password);
        string title = payload.Length <= 100 ? payload : "long payload";

        await AddVaultItemAsync(browser, title, notes: payload);
        string html = await browser.GetStringAsync("/Vault");

        AssertNoActiveContent(html, "vault page with stored payload");
        Assert.That((await ItemsOfAsync(username)).Single().Notes, Is.EqualTo(payload), "stored as typed: encoding happens on output");
    }

    [TestCaseSource(typeof(AttackPayloads), nameof(XssCases)), Category("XSS")]
    public async Task Xss_StoredInVaultItem_IsEscapedInApiJson(string payload)
    {
        string username = await NewUserAsync();
        using var browser = _factory.CreateBrowser();
        await SafeVaultWebFactory.LoginAsync(browser, username, Password);
        await AddVaultItemAsync(browser, "api check", notes: payload);
        var request = new HttpRequestMessage(HttpMethod.Get, "/api/vault");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", await TokenAsync(username));

        var response = await browser.SendAsync(request);
        string raw = await BodyAsync(response);

        Assert.That(raw, Does.Not.Contain("<").And.Not.Contain(">"), "HTML-significant characters are \\u-escaped");
        Assert.That(JsonDocument.Parse(raw).RootElement.GetProperty("items")[0].GetProperty("notes").GetString(), Is.EqualTo(payload),
            "API clients still get the exact value");
    }

    [TestCaseSource(typeof(AttackPayloads), nameof(DangerousUrlCases)), Category("XSS")]
    public async Task Xss_ViaVaultLinkField_NeverProducesAnExecutableLink(string url)
    {
        string username = await NewUserAsync();
        using var browser = _factory.CreateBrowser();
        await SafeVaultWebFactory.LoginAsync(browser, username, Password);

        var add = await AddVaultItemAsync(browser, "link attack", url: url);
        string page = await browser.GetStringAsync("/Vault");

        AssertNoActiveContent(await BodyAsync(add), "vault form re-display");
        AssertNoActiveContent(page, "vault page");
        foreach (var item in await ItemsOfAsync(username))
            Assert.That(item.Url, Does.StartWith("https://").Or.StartWith("http://"), "only http(s) links are ever stored");
    }

    [TestCaseSource(typeof(AttackPayloads), nameof(XssCases)), Category("XSS")]
    public async Task Xss_ReflectedViaReturnUrlQueryString_IsNeutralised(string payload)
    {
        using var browser = _factory.CreateBrowser();
        string url = "/Account/Login?returnUrl=" + Uri.EscapeDataString(payload);

        string html = await browser.GetStringAsync(url);
        var login = await SafeVaultWebFactory.LoginAsync(browser, "alice", Password, path: url);

        AssertNoActiveContent(html, "returnUrl reflected into the login form");
        Assert.That(login.Headers.Location?.OriginalString, Does.StartWith("/"), "never redirected off-site or to script");
        Assert.That(login.Headers.Location?.OriginalString, Does.Not.Contain("javascript:").IgnoreCase);
    }

    [TestCaseSource(typeof(AttackPayloads), nameof(XssCases)), Category("XSS")]
    public async Task Xss_ApiErrorResponses_DoNotEchoThePayload(string payload)
    {
        using var client = _factory.CreateBrowser();

        var response = await client.PostAsJsonAsync("/api/auth/token", new { username = payload, password = payload });
        string raw = await BodyAsync(response);

        Assert.That(raw, Does.Not.Contain("<").And.Not.Contain(payload), "rejected input isn't reflected");
        AssertNoErrorLeak((int)response.StatusCode, raw, "token api error");
    }

    [Test, Category("XSS")]
    public async Task EveryHtmlPage_SendsAContentSecurityPolicy_AsASafetyNet()
    {
        string username = await NewUserAsync("Admin");
        using var browser = _factory.CreateBrowser();
        await SafeVaultWebFactory.LoginAsync(browser, username, Password);

        foreach (var path in new[] { "/", "/Account/Login", "/Account/Register", "/Account/Profile", "/Vault", "/Admin" })
        {
            var response = await browser.GetAsync(path);
            string csp = response.Headers.GetValues("Content-Security-Policy").Single();
            Assert.That(csp, Does.Contain("script-src 'self'").And.Contain("object-src 'none'"), path);
            Assert.That(csp, Does.Not.Contain("unsafe-inline"), $"{path}: inline script would defeat the policy");
        }
    }

    // ---------- Vault helpers ----------

    private static Task<HttpResponseMessage> AddVaultItemAsync(HttpClient browser, string title, string? notes = null, string? url = null) =>
        SafeVaultWebFactory.PostFormAsync(browser, "/Vault?handler=Add", new Dictionary<string, string>
        {
            ["NewItem.Title"] = title, ["NewItem.Notes"] = notes ?? "", ["NewItem.Url"] = url ?? "",
        }, tokenFrom: "/Vault");

    private async Task<List<SafeVault.Web.Data.VaultItem>> ItemsOfAsync(string username)
    {
        string userId = (await _factory.FindUserAsync(username))!.Id;
        var items = new List<SafeVault.Web.Data.VaultItem>();
        await _factory.UseDbAsync(async db => items = await db.VaultItems.AsNoTracking().Where(i => i.OwnerId == userId).ToListAsync());
        return items;
    }
}
