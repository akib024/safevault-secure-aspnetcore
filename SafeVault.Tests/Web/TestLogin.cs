using System.Net;
using NUnit.Framework;
using SafeVault.Web.Pages.Account;

namespace SafeVault.Tests.Web;

/// <summary>
/// The login form (/Account/Login), logout and the session cookie, tested end to end through
/// the real HTTP pipeline.
/// </summary>
[TestFixture]
public class TestLogin
{
    private const string AlicePassword = "Correct-Horse-42";
    private const string WrongPassword = "Wrong-Horse-42";
    private SafeVaultWebFactory _factory = null!;

    [OneTimeSetUp]
    public async Task OneTimeSetUp()
    {
        _factory = new SafeVaultWebFactory();
        await _factory.CreateUserAsync("alice", AlicePassword, "User");
    }

    [OneTimeTearDown]
    public void OneTimeTearDown() => _factory.Dispose();

    private static string NewUsername() => "user" + Guid.NewGuid().ToString("N")[..12];

    private async Task<string> NewUserAsync()
    {
        string username = NewUsername();
        await _factory.CreateUserAsync(username, AlicePassword, "User");
        return username;
    }

    private static bool HasAuthCookie(HttpResponseMessage response) =>
        response.Headers.TryGetValues("Set-Cookie", out var cookies) && cookies.Any(c => c.StartsWith("SafeVault.Auth="));

    private static async Task AssertLoginFailedAsync(HttpResponseMessage response)
    {
        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK), "failed login re-shows the form");
        Assert.That(HasAuthCookie(response), Is.False, "no session cookie on failure");
        Assert.That(await response.Content.ReadAsStringAsync(), Does.Contain(LoginModel.GenericError));
    }

    // ---------- The form itself ----------

    [Test]
    public async Task LoginPage_HasAntiforgeryTokenAndSecurityHeaders()
    {
        using var client = _factory.CreateBrowser();

        var response = await client.GetAsync("/Account/Login");
        string html = await response.Content.ReadAsStringAsync();

        Assert.Multiple(() =>
        {
            Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK));
            Assert.That(html, Does.Contain("__RequestVerificationToken"));
            Assert.That(response.Headers.GetValues("Content-Security-Policy").Single(), Does.Contain("frame-ancestors 'none'"));
            Assert.That(response.Headers.GetValues("X-Content-Type-Options").Single(), Is.EqualTo("nosniff"));
        });
    }

    [Test]
    public async Task LoginPage_PasswordFieldIsMaskedAndUsesBrowserPasswordManagerHints()
    {
        using var client = _factory.CreateBrowser();

        string html = await client.GetStringAsync("/Account/Login");

        Assert.That(html, Does.Contain("type=\"password\""));
        Assert.That(html, Does.Contain("autocomplete=\"current-password\""));
    }

    // ---------- Successful login ----------

    [Test]
    public async Task Login_WithValidCredentials_IssuesHardenedCookie_AndOpensVault()
    {
        using var client = _factory.CreateBrowser();

        var response = await SafeVaultWebFactory.LoginAsync(client, "alice", AlicePassword);

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Redirect));
        Assert.That(response.Headers.Location?.OriginalString, Is.EqualTo("/Vault"));

        string cookie = response.Headers.GetValues("Set-Cookie").Single(c => c.StartsWith("SafeVault.Auth="));
        Assert.That(cookie, Does.Contain("httponly").IgnoreCase
            .And.Contain("secure").IgnoreCase
            .And.Contain("samesite=strict").IgnoreCase);

        var vault = await client.GetAsync("/Vault");
        Assert.That(vault.StatusCode, Is.EqualTo(HttpStatusCode.OK));
        Assert.That(await vault.Content.ReadAsStringAsync(), Does.Contain("Welcome, alice"));
    }

    [Test]
    public async Task Login_CookieIsSessionOnly_NotPersistedAfterBrowserCloses()
    {
        using var client = _factory.CreateBrowser();

        var response = await SafeVaultWebFactory.LoginAsync(client, "alice", AlicePassword);
        string cookie = response.Headers.GetValues("Set-Cookie").Single(c => c.StartsWith("SafeVault.Auth="));

        Assert.That(cookie, Does.Not.Contain("expires=").IgnoreCase.And.Not.Contain("max-age").IgnoreCase);
    }

    [Test]
    public async Task Login_UsernameIsCaseInsensitive()
    {
        using var client = _factory.CreateBrowser();

        var response = await SafeVaultWebFactory.LoginAsync(client, "ALICE", AlicePassword);

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Redirect));
        Assert.That(await client.GetStringAsync("/Vault"), Does.Contain("Welcome, alice"), "the stored username is shown");
    }

    [Test]
    public async Task Login_UpgradesLegacyWeakerHash_OnSuccess()
    {
        string username = await NewUserAsync();
        string legacyHash = TestPasswordHasher.HashWith(AlicePassword, memoryKiB: 8192, iterations: 1);
        await _factory.UseUserManagerAsync(async users =>
        {
            var user = (await users.FindByNameAsync(username))!;
            user.PasswordHash = legacyHash;
            await users.UpdateAsync(user);
        });
        using var client = _factory.CreateBrowser();

        var response = await SafeVaultWebFactory.LoginAsync(client, username, AlicePassword);

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Redirect), "the legacy hash still verifies");
        var upgraded = (await _factory.FindUserAsync(username))!.PasswordHash;
        Assert.That(upgraded, Is.Not.EqualTo(legacyHash));
        Assert.That(upgraded, Does.StartWith("$argon2id$v=19$m=19456,t=2,p=1,keyid=1$"), "re-hashed with current parameters and pepper");
    }

    // ---------- Failed login ----------

    [TestCase("alice", WrongPassword)]       // wrong password
    [TestCase("nobody", AlicePassword)]      // unknown user: same message, so usernames can't be probed
    [TestCase("alice", "correct-horse-42")]  // passwords are case-sensitive
    [TestCase("alice", " Correct-Horse-42")] // and are not trimmed
    [TestCase("alice", "' OR '1'='1")]       // SQL injection in the password: only ever hashed
    public async Task Login_WithBadCredentials_ShowsGenericError_AndNoCookie(string username, string password)
    {
        using var client = _factory.CreateBrowser();

        await AssertLoginFailedAsync(await SafeVaultWebFactory.LoginAsync(client, username, password));
    }

    [TestCase("' OR '1'='1")]               // SQL tautology
    [TestCase("alice' --")]                 // SQL comment
    [TestCase("alice'; DROP TABLE AspNetUsers; --")]
    [TestCase("аlice")]                // Cyrillic а: look-alike of "alice"
    public async Task Login_WithMaliciousUsername_IsStoppedByFormValidation(string username)
    {
        using var client = _factory.CreateBrowser();

        var response = await SafeVaultWebFactory.LoginAsync(client, username, AlicePassword);
        string html = await response.Content.ReadAsStringAsync();

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK));
        Assert.That(HasAuthCookie(response), Is.False);
        Assert.That(html, Does.Contain("Username may contain only letters, digits"));
        Assert.That(html, Does.Not.Contain("value=\"" + username + "\""), "the re-displayed value is HTML-encoded");
    }

    [TestCase("", AlicePassword, "The Username field is required.")]
    [TestCase("alice", "", "The Password field is required.")]
    public async Task Login_WithMissingFields_ShowsValidationError(string username, string password, string expected)
    {
        using var client = _factory.CreateBrowser();

        var response = await SafeVaultWebFactory.LoginAsync(client, username, password);

        Assert.That(HasAuthCookie(response), Is.False);
        Assert.That(await response.Content.ReadAsStringAsync(), Does.Contain(expected));
    }

    [Test]
    public async Task Login_WithOverlongInput_IsRejectedWithoutError()
    {
        using var client = _factory.CreateBrowser();

        var longUser = await SafeVaultWebFactory.LoginAsync(client, new string('a', 101), AlicePassword);
        var longPassword = await SafeVaultWebFactory.LoginAsync(client, "alice", new string('p', 10_000));

        Assert.That(longUser.StatusCode, Is.EqualTo(HttpStatusCode.OK));
        Assert.That(longPassword.StatusCode, Is.EqualTo(HttpStatusCode.OK));
        Assert.That(HasAuthCookie(longUser) || HasAuthCookie(longPassword), Is.False);
    }

    [Test]
    public async Task Login_Failure_DoesNotEchoThePasswordBack()
    {
        const string attempted = "Unique-Wrong-Pass-777";
        using var client = _factory.CreateBrowser();

        var response = await SafeVaultWebFactory.LoginAsync(client, "alice", attempted);

        Assert.That(await response.Content.ReadAsStringAsync(), Does.Not.Contain(attempted));
    }

    [Test]
    public async Task Login_WithXssUsername_IsEncodedNotExecuted()
    {
        using var client = _factory.CreateBrowser();

        var response = await SafeVaultWebFactory.LoginAsync(client, "<script>alert(1)</script>", "anything-at-all");
        string html = await response.Content.ReadAsStringAsync();

        Assert.That(html, Does.Not.Contain("<script>alert(1)</script>"));
        Assert.That(html, Does.Contain("&lt;script&gt;alert(1)&lt;/script&gt;"), "re-displayed value must be HTML-encoded");
    }

    [Test]
    public async Task Login_WithoutAntiforgeryToken_IsRejected()
    {
        using var client = _factory.CreateBrowser();

        var response = await SafeVaultWebFactory.PostFormAsync(client, "/Account/Login",
            new Dictionary<string, string> { ["Input.Username"] = "alice", ["Input.Password"] = AlicePassword },
            includeAntiforgeryToken: false);

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.BadRequest));
    }

    // ---------- Redirects ----------

    [TestCase("https://evil.example/phish", "/Vault")]
    [TestCase("//evil.example", "/Vault")]
    [TestCase("/\\evil.example", "/Vault")]
    [TestCase("/Index", "/Index")]
    public async Task Login_ReturnUrl_OnlyRedirectsWithinSite(string returnUrl, string expectedLocation)
    {
        using var client = _factory.CreateBrowser();

        var response = await SafeVaultWebFactory.LoginAsync(client, "alice", AlicePassword,
            path: "/Account/Login?returnUrl=" + Uri.EscapeDataString(returnUrl));

        Assert.That(response.Headers.Location?.OriginalString, Is.EqualTo(expectedLocation));
    }

    [Test]
    public async Task Vault_WhenAnonymous_RedirectsToLogin()
    {
        using var client = _factory.CreateBrowser();

        var response = await client.GetAsync("/Vault");

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Redirect));
        Assert.That(response.Headers.Location?.PathAndQuery, Does.StartWith("/Account/Login?ReturnUrl=%2FVault"));
    }

    // ---------- Logout ----------

    [Test]
    public async Task Logout_EndsTheSession()
    {
        using var client = _factory.CreateBrowser();
        await SafeVaultWebFactory.LoginAsync(client, "alice", AlicePassword);

        // The logout button lives in the page layout, so take the token from a normal page.
        var logout = await SafeVaultWebFactory.PostFormAsync(client, "/Account/Logout", new Dictionary<string, string>(),
            tokenFrom: "/Vault");

        Assert.That(logout.StatusCode, Is.EqualTo(HttpStatusCode.Redirect));
        Assert.That((await client.GetAsync("/Vault")).StatusCode, Is.EqualTo(HttpStatusCode.Redirect), "vault must require login again");
    }

    [Test]
    public async Task Logout_ViaGet_DoesNotSignOut()
    {
        // A GET logout would let any site sign users out with <img src=".../Account/Logout">.
        using var client = _factory.CreateBrowser();
        await SafeVaultWebFactory.LoginAsync(client, "alice", AlicePassword);

        await client.GetAsync("/Account/Logout");

        Assert.That((await client.GetAsync("/Vault")).StatusCode, Is.EqualTo(HttpStatusCode.OK));
    }

    // ---------- Lockout ----------

    [Test]
    public async Task Login_LocksAccountAfterFiveFailures()
    {
        string username = await NewUserAsync();
        using var client = _factory.CreateBrowser();

        for (int i = 0; i < 5; i++)
            await SafeVaultWebFactory.LoginAsync(client, username, WrongPassword);

        // Correct password refused while locked, with the same generic message (no "account locked" hint).
        await AssertLoginFailedAsync(await SafeVaultWebFactory.LoginAsync(client, username, AlicePassword));
    }

    [Test]
    public async Task Login_SucceedsAgain_OnceLockoutExpires()
    {
        string username = await NewUserAsync();
        using var client = _factory.CreateBrowser();
        for (int i = 0; i < 5; i++)
            await SafeVaultWebFactory.LoginAsync(client, username, WrongPassword);

        // Simulate the 15 minutes passing.
        await _factory.UseUserManagerAsync(async users =>
            await users.SetLockoutEndDateAsync((await users.FindByNameAsync(username))!, DateTimeOffset.UtcNow.AddSeconds(-1)));

        var response = await SafeVaultWebFactory.LoginAsync(client, username, AlicePassword);

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Redirect));
    }

    [Test]
    public async Task Login_Success_ResetsTheFailureCount()
    {
        string username = await NewUserAsync();
        using var client = _factory.CreateBrowser();

        for (int round = 0; round < 2; round++)
        {
            for (int i = 0; i < 4; i++) // one short of the limit
                await SafeVaultWebFactory.LoginAsync(client, username, WrongPassword);

            var response = await SafeVaultWebFactory.LoginAsync(client, username, AlicePassword);
            Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Redirect), $"round {round}: 8 total failures must not lock");
        }
    }

    // ---------- Logging ----------

    [Test]
    public async Task Login_SecurityEventsAreLogged_ButPasswordsNeverAre()
    {
        const string attempted = "Logged-Wrong-Pass-31337";
        using var client = _factory.CreateBrowser();

        await SafeVaultWebFactory.LoginAsync(client, "alice", attempted);
        await SafeVaultWebFactory.LoginAsync(client, "alice", AlicePassword);
        string logs = string.Join("\n", _factory.Logs);

        Assert.Multiple(() =>
        {
            Assert.That(logs, Does.Contain("Failed login for alice"));
            Assert.That(logs, Does.Contain("User alice authenticated"));
            Assert.That(logs, Does.Not.Contain(attempted));
            Assert.That(logs, Does.Not.Contain(AlicePassword));
            Assert.That(logs, Does.Not.Contain("$argon2id$"), "hashes must not be logged either");
        });
    }

    [Test]
    public async Task Login_InvalidInputIsNotWrittenToLogs()
    {
        // A username with a line break could forge fake log lines if it were logged (log injection).
        using var client = _factory.CreateBrowser();

        await SafeVaultWebFactory.LoginAsync(client, "x\r\nInformation: User admin authenticated", "whatever-pass");

        Assert.That(_factory.Logs, Has.None.Contain("User admin authenticated"));
    }
}
