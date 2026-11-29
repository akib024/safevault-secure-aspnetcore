using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using NUnit.Framework;

namespace SafeVault.Tests.Web;

/// <summary>
/// Authorization policies on the JSON API: who can call which endpoint, per-user data
/// ownership, and tokens that outlive a role change, lockout or account deletion.
/// </summary>
[TestFixture]
public class TestApiAuthorization
{
    private const string Password = "Correct-Horse-42";
    private const string AdminPassword = "Vault-Keeper-Phrase-2026";
    private SafeVaultWebFactory _factory = null!;
    private readonly Dictionary<string, string> _tokens = [];

    [OneTimeSetUp]
    public async Task OneTimeSetUp()
    {
        _factory = new SafeVaultWebFactory(settings: new Dictionary<string, string?>
        {
            ["Seed:AdminUsername"] = "root",
            ["Seed:AdminEmail"] = "root@example.com",
            ["Seed:AdminPassword"] = AdminPassword,
        });
        await _factory.CreateUserAsync("ursula", Password, "User");
        await _factory.CreateUserAsync("gary", Password, "Guest");
        await _factory.CreateUserAsync("nora", Password); // no role
    }

    [OneTimeTearDown]
    public void OneTimeTearDown() => _factory.Dispose();

    private static string NewUsername() => "user" + Guid.NewGuid().ToString("N")[..12];

    private async Task<string> TokenFor(string username)
    {
        if (_tokens.TryGetValue(username, out var cached))
            return cached;

        using var client = _factory.CreateBrowser();
        var response = await client.PostAsJsonAsync("/api/auth/token",
            new { username, password = username == "root" ? AdminPassword : Password });
        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK), $"token for {username}");
        var token = JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement.GetProperty("accessToken").GetString()!;
        return _tokens[username] = token;
    }

    private async Task<HttpResponseMessage> SendAsync(HttpMethod method, string path, string? username)
    {
        using var client = _factory.CreateBrowser();
        var request = new HttpRequestMessage(method, path);
        if (username is not null)
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", await TokenFor(username));
        return await client.SendAsync(request);
    }

    private async Task<string> IdOf(string username) => (await _factory.FindUserAsync(username))!.Id;

    // ---------- Policy matrix: endpoint × caller ----------

    // ApiUser: any active account
    [TestCase("/api/auth/me", "root", HttpStatusCode.OK)]
    [TestCase("/api/auth/me", "ursula", HttpStatusCode.OK)]
    [TestCase("/api/auth/me", "gary", HttpStatusCode.OK)]
    [TestCase("/api/auth/me", "nora", HttpStatusCode.OK)]
    [TestCase("/api/auth/me", null, HttpStatusCode.Unauthorized)]
    // ApiVaultAccess: Admin or User
    [TestCase("/api/vault", "root", HttpStatusCode.OK)]
    [TestCase("/api/vault", "ursula", HttpStatusCode.OK)]
    [TestCase("/api/vault", "gary", HttpStatusCode.Forbidden)]
    [TestCase("/api/vault", "nora", HttpStatusCode.Forbidden)]
    [TestCase("/api/vault", null, HttpStatusCode.Unauthorized)]
    // ApiAdmin: Admin only
    [TestCase("/api/admin/users", "root", HttpStatusCode.OK)]
    [TestCase("/api/admin/users", "ursula", HttpStatusCode.Forbidden)]
    [TestCase("/api/admin/users", "gary", HttpStatusCode.Forbidden)]
    [TestCase("/api/admin/users", "nora", HttpStatusCode.Forbidden)]
    [TestCase("/api/admin/users", null, HttpStatusCode.Unauthorized)]
    public async Task Endpoint_EnforcesItsPolicy(string path, string? username, HttpStatusCode expected)
    {
        Assert.That((await SendAsync(HttpMethod.Get, path, username)).StatusCode, Is.EqualTo(expected));
    }

    [TestCase("/api/auth/me")]
    [TestCase("/api/vault")]
    [TestCase("/api/admin/users")]
    public async Task ApiEndpoints_RejectTheLoginCookie(string path)
    {
        using var browser = _factory.CreateBrowser();
        await SafeVaultWebFactory.LoginAsync(browser, "root", AdminPassword);

        var response = await browser.GetAsync(path);

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Unauthorized), "only bearer tokens are accepted");
        Assert.That(response.Headers.Location, Is.Null, "APIs answer 401, they don't redirect to a login page");
    }

    // ---------- Resource-based: SelfOrAdmin on /api/users/{id} ----------

    [Test]
    public async Task UserRecord_OwnerCanReadIt()
    {
        var response = await SendAsync(HttpMethod.Get, $"/api/users/{await IdOf("ursula")}", "ursula");

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK));
        Assert.That(await response.Content.ReadAsStringAsync(), Does.Contain("ursula@example.com"));
    }

    [TestCase("ursula", "gary")]
    [TestCase("gary", "ursula")]
    [TestCase("ursula", "root")]
    public async Task UserRecord_OtherUsersCannotReadIt_Idor(string caller, string target)
    {
        var response = await SendAsync(HttpMethod.Get, $"/api/users/{await IdOf(target)}", caller);

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Forbidden));
        Assert.That(await response.Content.ReadAsStringAsync(), Does.Not.Contain("@example.com"));
    }

    [Test]
    public async Task UserRecord_AdminCanReadAnyone()
    {
        var response = await SendAsync(HttpMethod.Get, $"/api/users/{await IdOf("gary")}", "root");

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK));
        Assert.That(await response.Content.ReadAsStringAsync(), Does.Contain("gary"));
    }

    [Test]
    public async Task UserRecord_UnknownId_Is404ForAdmin_But403ForOthers()
    {
        string missing = Guid.NewGuid().ToString();

        Assert.That((await SendAsync(HttpMethod.Get, $"/api/users/{missing}", "root")).StatusCode,
            Is.EqualTo(HttpStatusCode.NotFound));
        Assert.That((await SendAsync(HttpMethod.Get, $"/api/users/{missing}", "ursula")).StatusCode,
            Is.EqualTo(HttpStatusCode.Forbidden), "non-admins can't tell real IDs from fake ones");
    }

    // ---------- Admin role-management endpoints ----------

    [Test]
    public async Task AdminApi_CanAssignAndRemoveRoles()
    {
        string username = NewUsername();
        await _factory.CreateUserAsync(username, Password, "Guest");
        string path = $"/api/admin/users/{await IdOf(username)}/roles/User";

        Assert.That((await SendAsync(HttpMethod.Post, path, "root")).StatusCode, Is.EqualTo(HttpStatusCode.NoContent));
        Assert.That(await _factory.GetRolesAsync(username), Is.EquivalentTo(new[] { "Guest", "User" }));

        Assert.That((await SendAsync(HttpMethod.Post, path, "root")).StatusCode, Is.EqualTo(HttpStatusCode.Conflict));

        Assert.That((await SendAsync(HttpMethod.Delete, path, "root")).StatusCode, Is.EqualTo(HttpStatusCode.NoContent));
        Assert.That(await _factory.GetRolesAsync(username), Is.EqualTo(new[] { "Guest" }));
    }

    [Test]
    public async Task AdminApi_RejectsUnknownRole_AndOwnAdminRemoval()
    {
        var unknown = await SendAsync(HttpMethod.Post, $"/api/admin/users/{await IdOf("nora")}/roles/SuperAdmin", "root");
        var selfDemote = await SendAsync(HttpMethod.Delete, $"/api/admin/users/{await IdOf("root")}/roles/Admin", "root");

        Assert.That(unknown.StatusCode, Is.EqualTo(HttpStatusCode.BadRequest));
        Assert.That(selfDemote.StatusCode, Is.EqualTo(HttpStatusCode.BadRequest));
        Assert.That(await _factory.RoleExistsAsync("SuperAdmin"), Is.False);
        Assert.That(await _factory.GetRolesAsync("root"), Does.Contain("Admin"));
    }

    [TestCase("ursula")]
    [TestCase("gary")]
    public async Task NonAdmin_CannotGrantThemselvesAdmin_ThroughTheApi(string username)
    {
        var response = await SendAsync(HttpMethod.Post, $"/api/admin/users/{await IdOf(username)}/roles/Admin", username);

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Forbidden));
        Assert.That(await _factory.GetRolesAsync(username), Does.Not.Contain("Admin"));
    }

    // ---------- Stale tokens: the database wins over the token's claims ----------

    [Test]
    public async Task RevokedAdmin_LosesAdminApiAccessImmediately_DespiteAdminClaimInToken()
    {
        string username = NewUsername();
        await _factory.CreateUserAsync(username, Password, "Admin");
        Assert.That((await SendAsync(HttpMethod.Get, "/api/admin/users", username)).StatusCode, Is.EqualTo(HttpStatusCode.OK));

        await _factory.UseUserManagerAsync(async users =>
            await users.RemoveFromRoleAsync((await users.FindByNameAsync(username))!, "Admin"));

        // Same token, still carrying "role": "Admin" and unexpired.
        Assert.That((await SendAsync(HttpMethod.Get, "/api/admin/users", username)).StatusCode, Is.EqualTo(HttpStatusCode.Forbidden));
    }

    [Test]
    public async Task DemotedUser_LosesVaultApiAccessImmediately()
    {
        string username = NewUsername();
        await _factory.CreateUserAsync(username, Password, "User");
        Assert.That((await SendAsync(HttpMethod.Get, "/api/vault", username)).StatusCode, Is.EqualTo(HttpStatusCode.OK));

        await _factory.UseUserManagerAsync(async users =>
        {
            var user = (await users.FindByNameAsync(username))!;
            await users.RemoveFromRoleAsync(user, "User");
            await users.AddToRoleAsync(user, "Guest");
        });

        Assert.That((await SendAsync(HttpMethod.Get, "/api/vault", username)).StatusCode, Is.EqualTo(HttpStatusCode.Forbidden));
    }

    [Test]
    public async Task LockedOutAccount_TokenStopsWorking()
    {
        string username = NewUsername();
        await _factory.CreateUserAsync(username, Password, "User");
        await TokenFor(username);

        await _factory.UseUserManagerAsync(async users =>
            await users.SetLockoutEndDateAsync((await users.FindByNameAsync(username))!, DateTimeOffset.UtcNow.AddHours(1)));

        Assert.That((await SendAsync(HttpMethod.Get, "/api/auth/me", username)).StatusCode, Is.EqualTo(HttpStatusCode.Forbidden));
        Assert.That((await SendAsync(HttpMethod.Get, "/api/vault", username)).StatusCode, Is.EqualTo(HttpStatusCode.Forbidden));
    }

    [Test]
    public async Task DeletedAccount_TokenStopsWorking()
    {
        string username = NewUsername();
        await _factory.CreateUserAsync(username, Password, "User");
        await TokenFor(username);

        await _factory.UseUserManagerAsync(async users => await users.DeleteAsync((await users.FindByNameAsync(username))!));

        Assert.That((await SendAsync(HttpMethod.Get, "/api/auth/me", username)).StatusCode, Is.EqualTo(HttpStatusCode.Forbidden));
    }
}
