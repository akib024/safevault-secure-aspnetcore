using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using NUnit.Framework;

namespace SafeVault.Tests.Web;

/// <summary>
/// Regression tests for the vulnerabilities found in the authentication/authorization review.
/// Each test reproduces the attack and would fail on the code before the fix.
/// </summary>
[TestFixture]
public class TestSecurityFixes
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
        await _factory.CreateUserAsync(username, Password, roles);
        return username;
    }

    private static async Task<string> GetTokenAsync(HttpClient client, string username, string password = Password)
    {
        var response = await client.PostAsJsonAsync("/api/auth/token", new { username, password });
        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK));
        return JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement.GetProperty("accessToken").GetString()!;
    }

    private async Task<HttpStatusCode> CallMeAsync(string token)
    {
        using var client = _factory.CreateBrowser();
        var request = new HttpRequestMessage(HttpMethod.Get, "/api/auth/me");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return (await client.SendAsync(request)).StatusCode;
    }

    private static async Task LogoutAsync(HttpClient browser) =>
        await SafeVaultWebFactory.PostFormAsync(browser, "/Account/Logout", new Dictionary<string, string>(), tokenFrom: "/Account/Profile");

    // ---------- #1 No rate limiting → password spraying / credential stuffing ----------

    private static SafeVaultWebFactory FactoryWithLimit(int permitLimit) => new(settings: new Dictionary<string, string?>
    {
        ["RateLimiting:Auth:PermitLimit"] = permitLimit.ToString(),
        ["RateLimiting:Auth:WindowSeconds"] = "60",
    });

    [Test]
    public async Task TokenEndpoint_IsRateLimitedPerClient()
    {
        using var factory = FactoryWithLimit(3);
        using var client = factory.CreateBrowser();

        // Spraying one common password across different accounts: no single account locks out.
        var statuses = new List<HttpStatusCode>();
        foreach (var victim in new[] { "amy", "ben", "cat", "dan" })
            statuses.Add((await client.PostAsJsonAsync("/api/auth/token", new { username = victim, password = "Summer2026!!" })).StatusCode);

        Assert.That(statuses.Take(3), Is.All.EqualTo(HttpStatusCode.Unauthorized));
        Assert.That(statuses[3], Is.EqualTo(HttpStatusCode.TooManyRequests));
    }

    [Test]
    public async Task RateLimitedResponse_TellsClientWhenToRetry()
    {
        using var factory = FactoryWithLimit(1);
        using var client = factory.CreateBrowser();
        await client.PostAsJsonAsync("/api/auth/token", new { username = "amy", password = "x" });

        var limited = await client.PostAsJsonAsync("/api/auth/token", new { username = "amy", password = "x" });

        Assert.That(limited.StatusCode, Is.EqualTo(HttpStatusCode.TooManyRequests));
        Assert.That(limited.Headers.RetryAfter?.Delta, Is.Not.Null.And.GreaterThan(TimeSpan.Zero));
    }

    [Test]
    public async Task LoginForm_IsRateLimited_ButViewingItIsNot()
    {
        using var factory = FactoryWithLimit(3);
        using var client = factory.CreateBrowser();

        for (int i = 0; i < 10; i++)
            Assert.That((await client.GetAsync("/Account/Login")).StatusCode, Is.EqualTo(HttpStatusCode.OK), "GETs are free");

        var statuses = new List<HttpStatusCode>();
        for (int i = 0; i < 4; i++)
            statuses.Add((await SafeVaultWebFactory.LoginAsync(client, $"victim{i}", "Summer2026!!")).StatusCode);

        Assert.That(statuses[3], Is.EqualTo(HttpStatusCode.TooManyRequests));
    }

    [Test]
    public async Task LoginRegisterAndToken_ShareOneBudget_SoAttackersCantRotateEndpoints()
    {
        using var factory = FactoryWithLimit(3);
        using var client = factory.CreateBrowser();

        await client.PostAsJsonAsync("/api/auth/token", new { username = "amy", password = "x" });
        await SafeVaultWebFactory.LoginAsync(client, "ben", "x");
        await SafeVaultWebFactory.PostFormAsync(client, "/Account/Register", new Dictionary<string, string>
        {
            ["Input.Username"] = "cat", ["Input.Email"] = "cat@example.com",
            ["Input.Password"] = Password, ["Input.ConfirmPassword"] = Password,
        });

        var fourth = await client.PostAsJsonAsync("/api/auth/token", new { username = "dan", password = "x" });

        Assert.That(fourth.StatusCode, Is.EqualTo(HttpStatusCode.TooManyRequests));
    }

    // ---------- #2 Password change didn't revoke tokens ----------

    [Test]
    public async Task PasswordChange_RevokesExistingTokens()
    {
        string username = await NewUserAsync("User");
        using var client = _factory.CreateBrowser();
        string stolenToken = await GetTokenAsync(client, username);
        Assert.That(await CallMeAsync(stolenToken), Is.EqualTo(HttpStatusCode.OK));

        // The victim notices and changes their password.
        const string newPassword = "Brand-New-Passphrase-77";
        await _factory.UseUserManagerAsync(async users =>
        {
            var user = (await users.FindByNameAsync(username))!;
            Assert.That((await users.ChangePasswordAsync(user, Password, newPassword)).Succeeded, Is.True);
        });

        Assert.That(await CallMeAsync(stolenToken), Is.EqualTo(HttpStatusCode.Forbidden), "the attacker's token is dead");
        Assert.That(await CallMeAsync(await GetTokenAsync(client, username, newPassword)), Is.EqualTo(HttpStatusCode.OK),
            "a fresh token works");
    }

    [Test]
    public async Task TokenWithoutSecurityStamp_IsRejected()
    {
        // A correctly signed token that can't be checked for revocation must not be accepted.
        string username = await NewUserAsync("User");
        var user = (await _factory.FindUserAsync(username))!;
        var jwt = _factory.JwtOptions;
        string token = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = jwt.Issuer,
            Audience = jwt.Audience,
            Expires = DateTime.UtcNow.AddMinutes(10),
            Subject = new ClaimsIdentity([new Claim("sub", user.Id), new Claim("name", username)]),
            SigningCredentials = new SigningCredentials(new SymmetricSecurityKey(jwt.GetSigningKey()), SecurityAlgorithms.HmacSha256),
        });

        Assert.That(await CallMeAsync(token), Is.EqualTo(HttpStatusCode.Forbidden));
    }

    // ---------- #3 Logout only deleted the browser's cookie ----------

    [Test]
    public async Task Logout_RevokesAStolenCopyOfTheCookie()
    {
        string username = await NewUserAsync("User");
        using var victim = _factory.CreateBrowser();
        var login = await SafeVaultWebFactory.LoginAsync(victim, username, Password);
        string stolenCookie = login.Headers.GetValues("Set-Cookie").Single(c => c.StartsWith("SafeVault.Auth=")).Split(';')[0];

        using var attacker = _factory.CreateBrowser(handleCookies: false);
        HttpRequestMessage AttackerRequest()
        {
            var request = new HttpRequestMessage(HttpMethod.Get, "/Vault");
            request.Headers.Add("Cookie", stolenCookie);
            return request;
        }
        Assert.That((await attacker.SendAsync(AttackerRequest())).StatusCode, Is.EqualTo(HttpStatusCode.OK), "stolen cookie works before logout");

        await LogoutAsync(victim);

        Assert.That((await attacker.SendAsync(AttackerRequest())).StatusCode, Is.Not.EqualTo(HttpStatusCode.OK),
            "after the victim logs out, the stolen cookie must stop working");
    }

    [Test]
    public async Task Logout_RevokesTokensToo()
    {
        string username = await NewUserAsync("User");
        using var browser = _factory.CreateBrowser();
        await SafeVaultWebFactory.LoginAsync(browser, username, Password);
        string token = await GetTokenAsync(browser, username);

        await LogoutAsync(browser);

        Assert.That(await CallMeAsync(token), Is.EqualTo(HttpStatusCode.Forbidden));
    }

    [Test]
    public async Task Logout_TellsTheBrowserToClearCachedData()
    {
        string username = await NewUserAsync("User");
        using var browser = _factory.CreateBrowser();
        await SafeVaultWebFactory.LoginAsync(browser, username, Password);

        var response = await SafeVaultWebFactory.PostFormAsync(browser, "/Account/Logout", new Dictionary<string, string>(),
            tokenFrom: "/Account/Profile");

        Assert.That(response.Headers.GetValues("Clear-Site-Data").Single(), Does.Contain("\"cache\""));
    }

    // ---------- #4 Page access wasn't re-checked against the database ----------

    [Test]
    public async Task RoleRemoval_BlocksVaultPageImmediately_NotAfterFiveMinutes()
    {
        string username = await NewUserAsync("User");
        using var browser = _factory.CreateBrowser();
        await SafeVaultWebFactory.LoginAsync(browser, username, Password);
        Assert.That((await browser.GetAsync("/Vault")).StatusCode, Is.EqualTo(HttpStatusCode.OK));

        await _factory.UseUserManagerAsync(async users =>
            await users.RemoveFromRoleAsync((await users.FindByNameAsync(username))!, "User"));

        Assert.That((await browser.GetAsync("/Vault")).StatusCode, Is.Not.EqualTo(HttpStatusCode.OK), "same cookie, role gone");
    }

    [Test]
    public async Task RevokedAdmin_LosesTheDashboardImmediately()
    {
        string username = await NewUserAsync("Admin");
        using var browser = _factory.CreateBrowser();
        await SafeVaultWebFactory.LoginAsync(browser, username, Password);
        Assert.That((await browser.GetAsync("/Admin")).StatusCode, Is.EqualTo(HttpStatusCode.OK));

        await _factory.UseUserManagerAsync(async users =>
            await users.RemoveFromRoleAsync((await users.FindByNameAsync(username))!, "Admin"));

        Assert.That((await browser.GetAsync("/Admin")).StatusCode, Is.Not.EqualTo(HttpStatusCode.OK));
    }

    [Test]
    public async Task LockedOutUser_LosesPageAccessImmediately()
    {
        string username = await NewUserAsync("User");
        using var browser = _factory.CreateBrowser();
        await SafeVaultWebFactory.LoginAsync(browser, username, Password);

        await _factory.UseUserManagerAsync(async users =>
            await users.SetLockoutEndDateAsync((await users.FindByNameAsync(username))!, DateTimeOffset.UtcNow.AddHours(1)));

        Assert.That((await browser.GetAsync("/Account/Profile")).StatusCode, Is.Not.EqualTo(HttpStatusCode.OK));
        Assert.That((await browser.GetAsync("/Vault")).StatusCode, Is.Not.EqualTo(HttpStatusCode.OK));
    }

    // ---------- #5 Sensitive pages could be cached ----------

    [TestCase("/Vault")]
    [TestCase("/Account/Profile")]
    public async Task SignedInPages_AreNotCached(string path)
    {
        string username = await NewUserAsync("User");
        using var browser = _factory.CreateBrowser();
        await SafeVaultWebFactory.LoginAsync(browser, username, Password);

        var response = await browser.GetAsync(path);

        Assert.That(response.Headers.CacheControl?.NoStore, Is.True);
    }

    [Test]
    public async Task ApiResponses_AreNotCached()
    {
        string username = await NewUserAsync("User");
        using var client = _factory.CreateBrowser();
        var request = new HttpRequestMessage(HttpMethod.Get, "/api/vault");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", await GetTokenAsync(client, username));

        var response = await client.SendAsync(request);

        Assert.That(response.Headers.CacheControl?.NoStore, Is.True);
    }

    // ---------- #6 Unknown usernames were logged ----------

    [Test]
    public async Task FailedLogin_WithUnknownUsername_DoesNotLogWhatWasTyped()
    {
        // The classic slip: password typed into the username box.
        const string typedIntoUsername = "MyRealPassword2026";
        using var browser = _factory.CreateBrowser();

        await SafeVaultWebFactory.LoginAsync(browser, typedIntoUsername, "whatever-pass");
        await browser.PostAsJsonAsync("/api/auth/token", new { username = typedIntoUsername, password = "x" });

        Assert.That(_factory.Logs, Has.Some.Contain("Failed login for an unknown username"));
        Assert.That(_factory.Logs, Has.None.Contain(typedIntoUsername));
    }
}
