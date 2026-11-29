using System.Net;
using NUnit.Framework;
using SafeVault.Helpers;

namespace SafeVault.Tests.Web;

/// <summary>
/// The registration form (/Account/Register): validation, password policy, hashing,
/// role assignment and protection against tampered form posts.
/// </summary>
[TestFixture]
public class TestRegistration
{
    private const string GoodPassword = "Correct-Horse-42";
    private SafeVaultWebFactory _factory = null!;

    [OneTimeSetUp]
    public async Task OneTimeSetUp()
    {
        _factory = new SafeVaultWebFactory();
        await _factory.CreateUserAsync("alice", GoodPassword, "User"); // email alice@example.com
    }

    [OneTimeTearDown]
    public void OneTimeTearDown() => _factory.Dispose();

    private static string NewUsername() => "user" + Guid.NewGuid().ToString("N")[..12];

    private static Dictionary<string, string> Form(string username, string email, string password, string? confirm = null) => new()
    {
        ["Input.Username"] = username,
        ["Input.Email"] = email,
        ["Input.Password"] = password,
        ["Input.ConfirmPassword"] = confirm ?? password,
    };

    private async Task<HttpResponseMessage> RegisterAsync(HttpClient client, Dictionary<string, string> form) =>
        await SafeVaultWebFactory.PostFormAsync(client, "/Account/Register", form);

    private async Task<(HttpResponseMessage Response, string Html)> RegisterAsync(string username, string email, string password, string? confirm = null)
    {
        using var client = _factory.CreateBrowser();
        var response = await RegisterAsync(client, Form(username, email, password, confirm));
        return (response, await response.Content.ReadAsStringAsync());
    }

    private async Task AssertRejectedAsync(string username, HttpResponseMessage response)
    {
        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK), "form is shown again with errors");
        Assert.That(response.Headers.TryGetValues("Set-Cookie", out var c) && c.Any(x => x.StartsWith("SafeVault.Auth=")),
            Is.False, "a failed registration must not sign anyone in");
        Assert.That(await _factory.FindUserAsync(username), Is.Null, "no account is created");
    }

    // ---------- Successful registration ----------

    [Test]
    public async Task Register_CreatesUser_WithArgon2idHash_AndSignsIn()
    {
        string username = NewUsername();
        const string password = "a long passphrase with spaces";

        var (response, _) = await RegisterAsync(username, $"  {username.ToUpperInvariant()}@Example.com ", password);

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Redirect));
        Assert.That(response.Headers.Location?.OriginalString, Is.EqualTo("/Vault"));

        var user = await _factory.FindUserAsync(username);
        Assert.That(user, Is.Not.Null);
        Assert.Multiple(() =>
        {
            Assert.That(user!.PasswordHash, Does.StartWith("$argon2id$v=19$m=19456,t=2,p=1,keyid=1$"), "salted and peppered");
            Assert.That(user.PasswordHash, Does.Not.Contain(password));
            Assert.That(PasswordHasher.Verify(password, user.PasswordHash!), Is.False,
                "a leaked database row is useless without the pepper");
            Assert.That(user.Email, Is.EqualTo($"{username}@example.com"), "email is trimmed and lower-cased");
        });
    }

    [Test]
    public async Task Register_ThenLogOut_ThenLogInAgain_WithSamePassword()
    {
        string username = NewUsername();
        const string password = "pässwörd ünïcode 🔐 phrase"; // any Unicode is allowed and survives hashing
        using (var registering = _factory.CreateBrowser())
            await RegisterAsync(registering, Form(username, $"{username}@example.com", password));

        using var client = _factory.CreateBrowser(); // fresh browser, no cookies
        var login = await SafeVaultWebFactory.LoginAsync(client, username, password);

        Assert.That(login.StatusCode, Is.EqualTo(HttpStatusCode.Redirect));
        Assert.That(await client.GetStringAsync("/Vault"), Does.Contain($"Welcome, {username}"));
    }

    [Test]
    public async Task Register_SameStrongPasswordForTwoUsers_ProducesDifferentHashes()
    {
        string first = NewUsername(), second = NewUsername();
        await RegisterAsync(first, $"{first}@example.com", GoodPassword);
        await RegisterAsync(second, $"{second}@example.com", GoodPassword);

        string? firstHash = (await _factory.FindUserAsync(first))!.PasswordHash;
        string? secondHash = (await _factory.FindUserAsync(second))!.PasswordHash;

        Assert.That(firstHash, Is.Not.EqualTo(secondHash), "unique salts hide shared passwords");
    }

    [Test]
    public async Task Register_GrantsOnlyTheUserRole_EvenIfTheFormIsTampered()
    {
        // Mass assignment: an attacker adds fields the form doesn't have, hoping they bind to the account.
        string username = NewUsername();
        using var client = _factory.CreateBrowser();
        var form = Form(username, $"{username}@example.com", GoodPassword);
        form["Role"] = "Admin";
        form["Input.Role"] = "Admin";
        form["Input.Roles"] = "Admin";
        form["Input.EmailConfirmed"] = "true";
        form["EmailConfirmed"] = "true";
        form["Input.LockoutEnabled"] = "false";

        await RegisterAsync(client, form);

        var user = await _factory.FindUserAsync(username);
        Assert.That(await _factory.GetRolesAsync(username), Is.EqualTo(new[] { "User" }));
        Assert.That(user!.EmailConfirmed, Is.False);
        Assert.That(user.LockoutEnabled, Is.True);
    }

    [TestCase("bob#1")]
    [TestCase("pay$day")]
    [TestCase("me@home")]
    public async Task Register_AllowsTheSpecialCharactersAtHashDollar(string prefix)
    {
        string username = prefix + Guid.NewGuid().ToString("N")[..6];

        var (response, _) = await RegisterAsync(username, $"{Guid.NewGuid():N}@example.com", GoodPassword);

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Redirect));
        Assert.That(await _factory.FindUserAsync(username), Is.Not.Null);
    }

    // ---------- Password policy ----------

    [TestCase("Short-pw-1", "at least 12 characters")]
    [TestCase("password1234", "too common")]
    [TestCase("            ", "required")] // whitespace only
    public async Task Register_WithWeakPassword_IsRejected(string password, string expectedMessage)
    {
        string username = NewUsername();

        var (response, html) = await RegisterAsync(username, $"{username}@example.com", password);

        Assert.That(html, Does.Contain(expectedMessage));
        await AssertRejectedAsync(username, response);
    }

    [Test]
    public async Task Register_PasswordContainingUsername_IsRejected()
    {
        string username = NewUsername();

        var (response, html) = await RegisterAsync(username, $"{username}@example.com", $"my-{username}-pass");

        Assert.That(html, Does.Contain("must not contain the username"));
        await AssertRejectedAsync(username, response);
    }

    [TestCase(11, false)]
    [TestCase(12, true)]
    [TestCase(128, true)]
    [TestCase(129, false)]
    public async Task Register_PasswordLengthBoundaries(int length, bool accepted)
    {
        string username = NewUsername();
        string password = string.Concat(Enumerable.Repeat("Zx9-", 40))[..length];

        var (response, _) = await RegisterAsync(username, $"{username}@example.com", password);

        if (accepted)
            Assert.That(await _factory.FindUserAsync(username), Is.Not.Null, $"{length} characters should be allowed");
        else
            await AssertRejectedAsync(username, response);
    }

    [Test]
    public async Task Register_NoCompositionRulesRequired()
    {
        // NIST/OWASP: a long all-lowercase passphrase is fine; no forced digits, capitals or symbols.
        string username = NewUsername();

        await RegisterAsync(username, $"{username}@example.com", "correct horse battery staple");

        Assert.That(await _factory.FindUserAsync(username), Is.Not.Null);
    }

    [Test]
    public async Task Register_MismatchedConfirmation_IsRejected()
    {
        string username = NewUsername();

        var (response, html) = await RegisterAsync(username, $"{username}@example.com", GoodPassword, confirm: "Different-Horse-42");

        Assert.That(html, Does.Contain("The passwords do not match."));
        await AssertRejectedAsync(username, response);
    }

    [Test]
    public async Task Register_Failure_DoesNotEchoPasswordsBack()
    {
        string username = NewUsername();
        const string weak = "Zq9-short";

        var (_, html) = await RegisterAsync(username, $"{username}@example.com", weak);

        Assert.That(html, Does.Not.Contain(weak));
    }

    // ---------- Username and email validation ----------

    [TestCase("<script>alert(1)</script>")]
    [TestCase("bob' OR '1'='1")]
    [TestCase("bob; DROP TABLE AspNetUsers")]
    [TestCase("bob smith")]
    [TestCase("bob.smith")]
    [TestCase("аdmin")]                     // look-alikes of "admin" (homoglyph spoofing)
    [TestCase("ａｄｍｉｎ")]
    [TestCase("admın")]
    [TestCase("admin٣")]
    public async Task Register_WithInvalidUsername_IsRejected(string username)
    {
        var (response, html) = await RegisterAsync(username, $"{Guid.NewGuid():N}@example.com", GoodPassword);

        Assert.That(html, Does.Contain("Username may contain only letters, digits"));
        Assert.That(html, Does.Not.Contain("<script>alert(1)</script>"), "rejected input is re-shown encoded");
        await AssertRejectedAsync(username, response);
    }

    [Test]
    public async Task Register_UsernameLengthBoundaries()
    {
        string ok = (NewUsername() + new string('a', 100))[..100];
        string tooLong = (NewUsername() + new string('b', 101))[..101];

        await RegisterAsync(ok, $"{Guid.NewGuid():N}@example.com", GoodPassword);
        var (response, _) = await RegisterAsync(tooLong, $"{Guid.NewGuid():N}@example.com", GoodPassword);

        Assert.That(await _factory.FindUserAsync(ok), Is.Not.Null, "100 characters is allowed");
        await AssertRejectedAsync(tooLong, response);
    }

    [TestCase("not-an-email")]
    [TestCase("missing-domain@")]
    [TestCase("a@b")]
    [TestCase("<script>@x.com")]
    [TestCase("a@b.com'; DROP TABLE AspNetUsers; --")]
    public async Task Register_WithInvalidEmail_IsRejected(string email)
    {
        string username = NewUsername();

        var (response, _) = await RegisterAsync(username, email, GoodPassword);

        await AssertRejectedAsync(username, response);
    }

    [TestCase("alice")]
    [TestCase("ALICE")] // usernames are unique regardless of case
    public async Task Register_DuplicateUsername_IsRejected(string username)
    {
        var (response, html) = await RegisterAsync(username, $"{Guid.NewGuid():N}@example.com", GoodPassword);

        Assert.That(html, Does.Contain("is already taken"));
        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK));
    }

    [TestCase("alice@example.com")]
    [TestCase("ALICE@example.com")]
    public async Task Register_DuplicateEmail_IsRejected(string email)
    {
        string username = NewUsername();

        var (response, html) = await RegisterAsync(username, email, GoodPassword);

        Assert.That(html, Does.Contain("is already taken"));
        await AssertRejectedAsync(username, response);
    }

    [Test]
    public async Task Register_WithMissingFields_ShowsRequiredErrors()
    {
        var (response, html) = await RegisterAsync("", "", "", "");

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK));
        Assert.That(html, Does.Contain("The Username field is required.")
            .And.Contain("The Email field is required.")
            .And.Contain("The Password field is required."));
    }

    [TestCase(null)]
    [TestCase("dG9vLXNob3J0")] // base64 of "too-short"
    public void App_RefusesToStart_WithoutAValidPepper(string? pepper)
    {
        using var factory = new SafeVaultWebFactory(settings: new Dictionary<string, string?>
        {
            ["PasswordHashing:CurrentPepperId"] = "1",
            ["PasswordHashing:Peppers:1"] = pepper,
        });

        var ex = Assert.Catch(() => factory.CreateClient());

        Assert.That(ex!.ToString(), Does.Contain("PasswordHashing"));
    }

    // ---------- Request integrity and logging ----------

    [Test]
    public async Task Register_WithoutAntiforgeryToken_IsRejected()
    {
        string username = NewUsername();
        using var client = _factory.CreateBrowser();

        var response = await SafeVaultWebFactory.PostFormAsync(client, "/Account/Register",
            Form(username, $"{username}@example.com", GoodPassword), includeAntiforgeryToken: false);

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.BadRequest));
        Assert.That(await _factory.FindUserAsync(username), Is.Null);
    }

    [Test]
    public async Task Register_IsLogged_WithoutThePassword()
    {
        string username = NewUsername();
        const string password = "Registration-Secret-4242";

        await RegisterAsync(username, $"{username}@example.com", password);
        string logs = string.Join("\n", _factory.Logs);

        Assert.That(logs, Does.Contain($"User {username} registered with role User"));
        Assert.That(logs, Does.Not.Contain(password));
    }
}
