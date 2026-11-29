using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using NUnit.Framework;

namespace SafeVault.Tests.Web;

/// <summary>
/// Role-based access control: Admin, User and Guest each get exactly the access they should,
/// and role changes are themselves restricted to admins.
/// </summary>
[TestFixture]
public class TestRoleAuthorization
{
    private const string Password = "Correct-Horse-42";
    private const string AdminPassword = "Vault-Keeper-Phrase-2026";
    private SafeVaultWebFactory _factory = null!;

    [OneTimeSetUp]
    public async Task OneTimeSetUp()
    {
        // The first admin comes from configuration, as it would from user-secrets in development.
        _factory = new SafeVaultWebFactory(settings: new Dictionary<string, string?>
        {
            ["Seed:AdminUsername"] = "root",
            ["Seed:AdminEmail"] = "root@example.com",
            ["Seed:AdminPassword"] = AdminPassword,
        });
        await _factory.CreateUserAsync("ursula", Password, "User");
        await _factory.CreateUserAsync("gary", Password, "Guest");
        await _factory.CreateUserAsync("nora", Password); // no role at all
    }

    [OneTimeTearDown]
    public void OneTimeTearDown() => _factory.Dispose();

    private async Task<HttpClient> SignInAsync(string username)
    {
        var client = _factory.CreateBrowser();
        var response = await SafeVaultWebFactory.LoginAsync(client, username, username == "root" ? AdminPassword : Password);
        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Redirect), $"login as {username} failed");
        return client;
    }

    private static void AssertAccessDenied(HttpResponseMessage response)
    {
        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Redirect));
        Assert.That(response.Headers.Location?.PathAndQuery, Does.StartWith("/Account/AccessDenied"));
    }

    private static string NewUsername() => "user" + Guid.NewGuid().ToString("N")[..12];

    private async Task<HttpResponseMessage> ChangeRoleAsync(HttpClient client, string handler, string username, string role,
        string tokenFrom = "/Admin")
    {
        var target = await _factory.FindUserAsync(username);
        return await SafeVaultWebFactory.PostFormAsync(client, $"/Admin?handler={handler}",
            new Dictionary<string, string> { ["userId"] = target!.Id, ["role"] = role }, tokenFrom: tokenFrom);
    }

    // ---------- Role definitions ----------

    [Test]
    public async Task Startup_CreatesAdminUserAndGuestRoles_AndSeedAdmin()
    {
        Assert.Multiple(async () =>
        {
            Assert.That(await _factory.RoleExistsAsync("Admin"), Is.True);
            Assert.That(await _factory.RoleExistsAsync("User"), Is.True);
            Assert.That(await _factory.RoleExistsAsync("Guest"), Is.True);
            Assert.That(await _factory.GetRolesAsync("root"), Is.EqualTo(new[] { "Admin" }));
        });
    }

    [Test]
    public async Task Registration_GrantsOnlyTheUserRole()
    {
        string username = NewUsername();
        using var client = _factory.CreateBrowser();

        await SafeVaultWebFactory.PostFormAsync(client, "/Account/Register", new Dictionary<string, string>
        {
            ["Input.Username"] = username,
            ["Input.Email"] = $"{username}@example.com",
            ["Input.Password"] = Password,
            ["Input.ConfirmPassword"] = Password,
        });

        Assert.That(await _factory.GetRolesAsync(username), Is.EqualTo(new[] { "User" }));
    }

    [Test]
    public void Seed_WithIncompleteAdminSettings_StopsStartup()
    {
        using var factory = new SafeVaultWebFactory(settings: new Dictionary<string, string?> { ["Seed:AdminUsername"] = "root" });

        var ex = Assert.Catch(() => factory.CreateClient());

        Assert.That(ex!.ToString(), Does.Contain("Seed:AdminPassword"));
    }

    // ---------- Admin Dashboard ----------

    [Test]
    public async Task AdminDashboard_IsAvailableToAdmin()
    {
        using var client = await SignInAsync("root");

        var response = await client.GetAsync("/Admin");
        string html = await response.Content.ReadAsStringAsync();

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK));
        Assert.That(html, Does.Contain("Admin Dashboard").And.Contain("ursula").And.Contain("gary"));
    }

    [TestCase("ursula")]
    [TestCase("gary")]
    [TestCase("nora")]
    public async Task AdminDashboard_IsDeniedToNonAdmins(string username)
    {
        using var client = await SignInAsync(username);

        AssertAccessDenied(await client.GetAsync("/Admin"));
    }

    [Test]
    public async Task AdminDashboard_WhenAnonymous_RedirectsToLogin()
    {
        using var client = _factory.CreateBrowser();

        var response = await client.GetAsync("/Admin");

        Assert.That(response.Headers.Location?.PathAndQuery, Does.StartWith("/Account/Login"));
    }

    [Test]
    public async Task AdminNavLink_IsShownOnlyToAdmins()
    {
        using var admin = await SignInAsync("root");
        using var user = await SignInAsync("ursula");

        Assert.That(await admin.GetStringAsync("/Account/Profile"), Does.Contain("href=\"/Admin\""));
        Assert.That(await user.GetStringAsync("/Account/Profile"), Does.Not.Contain("href=\"/Admin\""));
    }

    // ---------- Vault (Admin + User) ----------

    [TestCase("root")]
    [TestCase("ursula")]
    public async Task Vault_IsAvailableToAdminAndUser(string username)
    {
        using var client = await SignInAsync(username);

        Assert.That((await client.GetAsync("/Vault")).StatusCode, Is.EqualTo(HttpStatusCode.OK));
    }

    [TestCase("gary")]
    [TestCase("nora")]
    public async Task Vault_IsDeniedToGuestsAndUsersWithoutRole(string username)
    {
        using var client = await SignInAsync(username);

        AssertAccessDenied(await client.GetAsync("/Vault"));
    }

    [Test]
    public async Task Profile_IsAvailableToGuests_AndShowsTheirRole()
    {
        using var client = await SignInAsync("gary");

        var response = await client.GetAsync("/Account/Profile");

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK));
        Assert.That(await response.Content.ReadAsStringAsync(), Does.Contain("Guest").And.Contain("restricted access"));
    }

    // ---------- Deny by default ----------

    [TestCase("/")]
    [TestCase("/Account/Login")]
    [TestCase("/Account/Register")]
    [TestCase("/Account/AccessDenied")]
    [TestCase("/css/site.css")]
    public async Task PublicPages_AreReachableAnonymously(string path)
    {
        using var client = _factory.CreateBrowser();

        Assert.That((await client.GetAsync(path)).StatusCode, Is.EqualTo(HttpStatusCode.OK));
    }

    [TestCase("/Account/Profile")]
    [TestCase("/Vault")]
    [TestCase("/Admin")]
    public async Task ProtectedPages_RequireLogin(string path)
    {
        using var client = _factory.CreateBrowser();

        var response = await client.GetAsync(path);

        Assert.That(response.Headers.Location?.PathAndQuery, Does.StartWith("/Account/Login"));
    }

    // ---------- Assigning roles ----------

    [Test]
    public async Task Admin_CanPromoteGuestToUser_GrantingVaultAccess()
    {
        string username = NewUsername();
        await _factory.CreateUserAsync(username, Password, "Guest");
        using var admin = await SignInAsync("root");

        var response = await ChangeRoleAsync(admin, "Assign", username, "User");

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Redirect));
        Assert.That(await admin.GetStringAsync("/Admin"), Does.Contain("Granted User."));
        Assert.That(await _factory.GetRolesAsync(username), Is.EquivalentTo(new[] { "Guest", "User" }));

        using var promoted = await SignInAsync(username);
        Assert.That((await promoted.GetAsync("/Vault")).StatusCode, Is.EqualTo(HttpStatusCode.OK));
    }

    [Test]
    public async Task Admin_CanRevokeRole_RemovingVaultAccess()
    {
        string username = NewUsername();
        await _factory.CreateUserAsync(username, Password, "User");
        using var admin = await SignInAsync("root");

        await ChangeRoleAsync(admin, "Remove", username, "User");

        Assert.That(await _factory.GetRolesAsync(username), Is.Empty);
        using var demoted = await SignInAsync(username);
        AssertAccessDenied(await demoted.GetAsync("/Vault"));
    }

    [Test]
    public async Task Admin_CannotAssignAnUnknownRole()
    {
        using var admin = await SignInAsync("root");

        await ChangeRoleAsync(admin, "Assign", "ursula", "SuperAdmin");

        Assert.That(await admin.GetStringAsync("/Admin"), Does.Contain("Invalid request."), "rejected by input validation");
        Assert.That(await _factory.RoleExistsAsync("SuperAdmin"), Is.False);
        Assert.That(await _factory.GetRolesAsync("ursula"), Is.EqualTo(new[] { "User" }));
    }

    [Test]
    public async Task Admin_CannotRemoveTheirOwnAdminRole()
    {
        using var admin = await SignInAsync("root");

        await ChangeRoleAsync(admin, "Remove", "root", "Admin");

        Assert.That(await admin.GetStringAsync("/Admin"), Does.Contain("You can&#x27;t remove your own Admin role."));
        Assert.That(await _factory.GetRolesAsync("root"), Does.Contain("Admin"));
    }

    [TestCase("ursula")]
    [TestCase("gary")]
    public async Task NonAdmin_CannotGrantThemselvesAdmin_EvenByPostingDirectly(string username)
    {
        // The attacker skips the UI and posts straight to the handler, with a valid antiforgery
        // token taken from a page they are allowed to see.
        using var client = await SignInAsync(username);

        var response = await ChangeRoleAsync(client, "Assign", username, "Admin", tokenFrom: "/Account/Profile");

        AssertAccessDenied(response);
        Assert.That(await _factory.GetRolesAsync(username), Does.Not.Contain("Admin"));
    }

    [Test]
    public async Task RoleChange_WithoutAntiforgeryToken_IsRejected()
    {
        using var admin = await SignInAsync("root");
        var target = await _factory.FindUserAsync("nora");

        var response = await SafeVaultWebFactory.PostFormAsync(admin, "/Admin?handler=Assign",
            new Dictionary<string, string> { ["userId"] = target!.Id, ["role"] = "Admin" },
            includeAntiforgeryToken: false);

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.BadRequest));
        Assert.That(await _factory.GetRolesAsync("nora"), Is.Empty);
    }

    // ---------- Admin API (JWT) ----------

    private async Task<HttpResponseMessage> GetAdminUsersAsync(string? username)
    {
        using var client = _factory.CreateBrowser();
        var request = new HttpRequestMessage(HttpMethod.Get, "/api/admin/users");
        if (username is not null)
        {
            var tokenResponse = await client.PostAsJsonAsync("/api/auth/token",
                new { username, password = username == "root" ? AdminPassword : Password });
            var token = (await tokenResponse.Content.ReadFromJsonAsync<Dictionary<string, object>>())!["accessToken"].ToString();
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        }
        return await client.SendAsync(request);
    }

    [Test]
    public async Task AdminApi_WithAdminToken_ListsUsers()
    {
        var response = await GetAdminUsersAsync("root");

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK));
        Assert.That(await response.Content.ReadAsStringAsync(), Does.Contain("\"userName\":\"ursula\""));
    }

    [TestCase("ursula")]
    [TestCase("gary")]
    public async Task AdminApi_WithNonAdminToken_Returns403(string username)
    {
        Assert.That((await GetAdminUsersAsync(username)).StatusCode, Is.EqualTo(HttpStatusCode.Forbidden));
    }

    [Test]
    public async Task AdminApi_WithoutToken_Returns401()
    {
        Assert.That((await GetAdminUsersAsync(null)).StatusCode, Is.EqualTo(HttpStatusCode.Unauthorized));
    }

    [Test]
    public async Task AdminApi_IgnoresAdminLoginCookie()
    {
        using var admin = await SignInAsync("root");

        var response = await admin.GetAsync("/api/admin/users");

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Unauthorized), "API needs a bearer token, not the cookie");
    }
}
