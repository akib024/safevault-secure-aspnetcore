using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Reflection;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.Tokens;
using NUnit.Framework;
using SafeVault.Web.Security;
using static SafeVault.Tests.Web.SafeVaultWebFactory;

namespace SafeVault.Tests.Web;

/// <summary>
/// Login, token and access events are logged as structured security events: fixed event IDs,
/// who / where / how / trace fields, the right severity, and never any secret.
/// </summary>
[TestFixture]
public class TestSecurityLogging
{
    private const string Password = "Correct-Horse-42";
    private SafeVaultWebFactory _factory = null!;

    [OneTimeSetUp]
    public void OneTimeSetUp() => _factory = new SafeVaultWebFactory();

    [OneTimeTearDown]
    public void OneTimeTearDown() => _factory.Dispose();

    private async Task<string> NewUserAsync(params string[] roles)
    {
        string username = "user" + Guid.NewGuid().ToString("N")[..12];
        await _factory.CreateUserAsync(username, Password, roles.Length == 0 ? ["User"] : roles);
        return username;
    }

    /// <summary>Security events with the given ID that mention the user (by name or ID).</summary>
    private List<CapturedLog> Events(int eventId, string? about = null) =>
        _factory.LogEntries
            .Where(e => e.Category == SecurityEventLogger.Category && e.EventId.Id == eventId)
            .Where(e => about is null || e.Message.Contains(about))
            .ToList();

    private CapturedLog SingleEvent(int eventId, string about)
    {
        var matches = Events(eventId, about);
        Assert.That(matches, Has.Count.EqualTo(1), $"expected exactly one event {eventId} about {about}");
        return matches[0];
    }

    private async Task<JsonElement> GetTokensAsync(string username)
    {
        using var client = _factory.CreateBrowser();
        var response = await client.PostAsJsonAsync("/api/auth/token", new { username, password = Password });
        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK));
        return JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement;
    }

    private async Task<HttpResponseMessage> GetWithTokenAsync(string path, string accessToken)
    {
        using var client = _factory.CreateBrowser();
        var request = new HttpRequestMessage(HttpMethod.Get, path);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
        return await client.SendAsync(request);
    }

    // ---------- Event catalogue ----------

    [Test]
    public void EverySecurityEvent_HasAUniqueIdAndAName()
    {
        var definitions = typeof(SecurityEventLogger).GetMethods(BindingFlags.NonPublic | BindingFlags.Instance)
            .Select(m => m.GetCustomAttribute<LoggerMessageAttribute>())
            .OfType<LoggerMessageAttribute>()
            .ToList();

        Assert.That(definitions, Has.Count.GreaterThanOrEqualTo(18));
        Assert.That(definitions.Select(d => d.EventId), Is.Unique, "event IDs are what alerts are built on");
        Assert.That(definitions.All(d => !string.IsNullOrEmpty(d.EventName)), Is.True);
    }

    // ---------- Login events ----------

    [Test]
    public async Task FormLogin_Success_IsLoggedWithWhoWhereHowAndTrace()
    {
        string username = await NewUserAsync();
        using var browser = _factory.CreateBrowser();

        await SafeVaultWebFactory.LoginAsync(browser, username, Password);

        var e = SingleEvent(1000, username);
        var user = await _factory.FindUserAsync(username);
        Assert.Multiple(() =>
        {
            Assert.That(e.EventId.Name, Is.EqualTo("auth.login.success"));
            Assert.That(e.Level, Is.EqualTo(LogLevel.Information));
            Assert.That(e["Username"], Is.EqualTo(username));
            Assert.That(e["UserId"], Is.EqualTo(user!.Id));
            Assert.That(e["Channel"], Is.EqualTo("form"));
            Assert.That(e["ClientIp"], Is.Not.Null.And.Not.Empty);
            Assert.That(e["TraceId"], Is.Not.Null.And.Not.Empty.And.Not.EqualTo("n/a"), "links to all other log lines of the request");
        });
    }

    [Test]
    public async Task ApiLogin_IsLoggedAsApiChannel_WithTheIssuedTokenId()
    {
        string username = await NewUserAsync();

        var tokens = await GetTokensAsync(username);

        Assert.That(SingleEvent(1000, username)["Channel"], Is.EqualTo("api"));
        string jti = JsonDocument.Parse(Base64UrlEncoder.Decode(tokens.GetProperty("accessToken").GetString()!.Split('.')[1]))
            .RootElement.GetProperty("jti").GetString()!;
        Assert.That(SingleEvent(1010, username)["TokenId"], Is.EqualTo(jti), "the log names the token, so it can be traced");
    }

    [Test]
    public async Task WrongPassword_IsLoggedAsWarning_WithReason()
    {
        string username = await NewUserAsync();
        using var browser = _factory.CreateBrowser();

        await SafeVaultWebFactory.LoginAsync(browser, username, "Wrong-Horse-42");

        var e = SingleEvent(1001, username);
        Assert.That(e.Level, Is.EqualTo(LogLevel.Warning));
        Assert.That(e["Reason"], Is.EqualTo("wrong password"));
    }

    [Test]
    public async Task UnknownUsername_IsLogged_WithoutWhatWasTyped()
    {
        const string typed = "ProbablyMyPassword99";
        int before = Events(1002).Count;
        using var browser = _factory.CreateBrowser();

        await SafeVaultWebFactory.LoginAsync(browser, typed, "whatever-pass");

        Assert.That(Events(1002), Has.Count.EqualTo(before + 1));
        Assert.That(_factory.LogEntries.Where(e => e.Message.Contains(typed)), Is.Empty);
    }

    [Test]
    public async Task Lockout_IsLoggedOnce_WhenTriggered_ThenLockedAttemptsAreLoggedAsSuch()
    {
        string username = await NewUserAsync();
        using var browser = _factory.CreateBrowser();

        for (int i = 0; i < 5; i++)
            await SafeVaultWebFactory.LoginAsync(browser, username, "Wrong-Horse-42");
        await SafeVaultWebFactory.LoginAsync(browser, username, Password); // correct password while locked

        Assert.That(SingleEvent(1004, username).Level, Is.EqualTo(LogLevel.Warning), "lockout fires exactly once");
        Assert.That(Events(1001, username).Select(e => e["Reason"]),
            Is.EqualTo(Enumerable.Repeat("wrong password", 5).Append("account is locked out")));
    }

    [Test]
    public async Task Logout_AndRegistration_AreLogged()
    {
        string username = "user" + Guid.NewGuid().ToString("N")[..12];
        using var browser = _factory.CreateBrowser();

        await SafeVaultWebFactory.PostFormAsync(browser, "/Account/Register", new Dictionary<string, string>
        {
            ["Input.Username"] = username, ["Input.Email"] = $"{username}@example.com",
            ["Input.Password"] = Password, ["Input.ConfirmPassword"] = Password,
        });
        await SafeVaultWebFactory.PostFormAsync(browser, "/Account/Logout", new Dictionary<string, string>(), tokenFrom: "/Account/Profile");

        Assert.That(SingleEvent(1006, username)["Role"], Is.EqualTo("User"));
        SingleEvent(1005, username);
    }

    // ---------- Token events ----------

    [Test]
    public async Task Refresh_Success_Rejection_Reuse_AndRevoke_AreLogged()
    {
        string username = await NewUserAsync();
        string userId = (await _factory.FindUserAsync(username))!.Id;
        var first = await GetTokensAsync(username);
        string rt1 = first.GetProperty("refreshToken").GetString()!;
        using var client = _factory.CreateBrowser();

        var refreshed = JsonDocument.Parse(await (await client.PostAsJsonAsync("/api/auth/refresh", new { refreshToken = rt1 }))
            .Content.ReadAsStringAsync()).RootElement;
        await client.PostAsJsonAsync("/api/auth/refresh", new { refreshToken = rt1 }); // replay → reuse
        await client.PostAsJsonAsync("/api/auth/refresh",
            new { refreshToken = refreshed.GetProperty("refreshToken").GetString() }); // family already revoked

        Assert.That(SingleEvent(1011, username)["FamilyId"], Is.Not.Empty);
        var reuse = SingleEvent(1013, userId);
        Assert.That(reuse.Level, Is.EqualTo(LogLevel.Critical), "token theft should page someone");
        Assert.That(Events(1012, userId).Select(e => e["Reason"]), Does.Contain("token revoked"));

        var other = await GetTokensAsync(username);
        await client.PostAsJsonAsync("/api/auth/revoke", new { refreshToken = other.GetProperty("refreshToken").GetString() });
        SingleEvent(1014, userId);
    }

    // ---------- Access events ----------

    [Test]
    public async Task SensitiveAccess_IsLogged_RoutinePagesAreNot()
    {
        string username = await NewUserAsync("Admin");
        using var browser = _factory.CreateBrowser();
        await SafeVaultWebFactory.LoginAsync(browser, username, Password);

        await browser.GetAsync("/Admin");
        await browser.GetAsync("/Vault");
        await browser.GetAsync("/Account/Profile");
        await browser.GetAsync("/");

        var granted = Events(1020, username).Select(e => e["Resource"]).ToList();
        Assert.That(granted, Has.Some.Contain("/Admin"));
        Assert.That(granted, Has.Some.Contain("/Vault"));
        Assert.That(granted, Has.None.Contain("Profile"), "routine pages aren't logged, to keep the signal useful");
        Assert.That(granted, Has.Count.EqualTo(2));
    }

    [Test]
    public async Task ApiAccessToSensitiveEndpoint_IsLogged()
    {
        string username = await NewUserAsync("Admin");
        string token = (await GetTokensAsync(username)).GetProperty("accessToken").GetString()!;

        await GetWithTokenAsync("/api/admin/users", token);

        Assert.That(SingleEvent(1020, username)["Resource"], Is.EqualTo("GET /api/admin/users"));
    }

    [Test]
    public async Task AnonymousAccessToProtectedPage_IsLoggedAsUnauthenticated()
    {
        int before = Events(1021).Count(e => e["Resource"] == "GET /Admin");
        using var browser = _factory.CreateBrowser();

        await browser.GetAsync("/Admin");

        Assert.That(Events(1021).Count(e => e["Resource"] == "GET /Admin"), Is.EqualTo(before + 1));
    }

    [Test]
    public async Task ForbiddenAccess_IsLoggedAsWarning_WithTheReason()
    {
        string username = await NewUserAsync("Guest");
        using var browser = _factory.CreateBrowser();
        await SafeVaultWebFactory.LoginAsync(browser, username, Password);

        await browser.GetAsync("/Vault");

        var e = SingleEvent(1022, username);
        Assert.That(e.Level, Is.EqualTo(LogLevel.Warning));
        Assert.That(e["Resource"], Is.EqualTo("GET /Vault"));
        Assert.That(e["Reason"], Is.EqualTo("lacks role Admin or User"));
    }

    [Test]
    public async Task RevokedTokenUse_IsLoggedWithTheReason()
    {
        string username = await NewUserAsync();
        string token = (await GetTokensAsync(username)).GetProperty("accessToken").GetString()!;
        await _factory.UseUserManagerAsync(async users =>
            await users.UpdateSecurityStampAsync((await users.FindByNameAsync(username))!));

        await GetWithTokenAsync("/api/vault", token);

        Assert.That(SingleEvent(1022, username)["Reason"], Is.EqualTo("session or token revoked"));
    }

    [Test]
    public async Task IdorAttempt_IsLogged()
    {
        string attacker = await NewUserAsync();
        string victim = await NewUserAsync();
        string victimId = (await _factory.FindUserAsync(victim))!.Id;
        string token = (await GetTokensAsync(attacker)).GetProperty("accessToken").GetString()!;

        await GetWithTokenAsync($"/api/users/{victimId}", token);

        var e = SingleEvent(1022, attacker);
        Assert.That(e["Resource"], Does.Contain(victimId));
        Assert.That(e["Reason"], Is.EqualTo("not the record's owner or an admin"));
    }

    [Test]
    public async Task RoleChange_IsAudited_WithActorAndTarget()
    {
        string admin = await NewUserAsync("Admin");
        string target = await NewUserAsync("Guest");
        using var browser = _factory.CreateBrowser();
        await SafeVaultWebFactory.LoginAsync(browser, admin, Password);

        await SafeVaultWebFactory.PostFormAsync(browser, "/Admin?handler=Assign",
            new Dictionary<string, string> { ["userId"] = (await _factory.FindUserAsync(target))!.Id, ["role"] = "User" },
            tokenFrom: "/Admin");

        var e = SingleEvent(1030, target);
        Assert.Multiple(() =>
        {
            Assert.That(e["Actor"], Is.EqualTo(admin));
            Assert.That(e["Action"], Is.EqualTo("granted"));
            Assert.That(e["Role"], Is.EqualTo("User"));
            Assert.That(e["Target"], Is.EqualTo(target));
        });
    }

    [Test]
    public async Task RateLimiting_IsLogged()
    {
        using var factory = new SafeVaultWebFactory(settings: new Dictionary<string, string?> { ["RateLimiting:Auth:PermitLimit"] = "1" });
        using var client = factory.CreateBrowser();

        await client.PostAsJsonAsync("/api/auth/token", new { username = "amy", password = "x" });
        await client.PostAsJsonAsync("/api/auth/token", new { username = "amy", password = "x" });

        Assert.That(factory.LogEntries.Where(e => e.EventId.Id == 1040).Select(e => e["Path"]), Has.Some.EqualTo("/api/auth/token"));
    }

    // ---------- Secrets never logged ----------

    [Test]
    public async Task NoPasswordTokenHashOrPepper_EverAppearsInTheLogs()
    {
        string username = await NewUserAsync();
        using var browser = _factory.CreateBrowser();
        await SafeVaultWebFactory.LoginAsync(browser, username, "Unique-Wrong-Secret-81");
        await SafeVaultWebFactory.LoginAsync(browser, username, Password);
        var tokens = await GetTokensAsync(username);
        string accessToken = tokens.GetProperty("accessToken").GetString()!;
        string refreshToken = tokens.GetProperty("refreshToken").GetString()!;
        await browser.PostAsJsonAsync("/api/auth/refresh", new { refreshToken });
        string hash = (await _factory.FindUserAsync(username))!.PasswordHash!;

        var allText = string.Join("\n", _factory.LogEntries.Select(e => e.Message + " " + string.Join(" ", e.Fields.Values)));

        Assert.Multiple(() =>
        {
            Assert.That(allText, Does.Not.Contain(Password));
            Assert.That(allText, Does.Not.Contain("Unique-Wrong-Secret-81"));
            Assert.That(allText, Does.Not.Contain(accessToken.Split('.')[2]), "no access token signature");
            Assert.That(allText, Does.Not.Contain(refreshToken));
            Assert.That(allText, Does.Not.Contain(hash));
            Assert.That(allText, Does.Not.Contain("$argon2id$"));
        });
    }
}
