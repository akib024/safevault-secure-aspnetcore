using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using NUnit.Framework;
using SafeVault.Web.Data;
using SafeVault.Web.Endpoints;

namespace SafeVault.Tests.Web;

/// <summary>
/// Short-lived access tokens with rotating, revocable refresh tokens.
/// </summary>
[TestFixture]
public class TestRefreshTokens
{
    private const string Password = "Correct-Horse-42";
    private SafeVaultWebFactory _factory = null!;

    [OneTimeSetUp]
    public void OneTimeSetUp() => _factory = new SafeVaultWebFactory();

    [OneTimeTearDown]
    public void OneTimeTearDown() => _factory.Dispose();

    private sealed record Tokens(string AccessToken, string TokenType, int ExpiresIn, string RefreshToken, int RefreshTokenExpiresIn);

    private async Task<string> NewUserAsync(params string[] roles)
    {
        string username = "user" + Guid.NewGuid().ToString("N")[..12];
        await _factory.CreateUserAsync(username, Password, roles.Length == 0 ? ["User"] : roles);
        return username;
    }

    private async Task<Tokens> LoginAsync(string username)
    {
        using var client = _factory.CreateBrowser();
        var response = await client.PostAsJsonAsync("/api/auth/token", new { username, password = Password });
        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK));
        return (await response.Content.ReadFromJsonAsync<Tokens>())!;
    }

    private async Task<HttpResponseMessage> RefreshAsync(string? refreshToken)
    {
        using var client = _factory.CreateBrowser();
        return await client.PostAsJsonAsync("/api/auth/refresh", new { refreshToken });
    }

    private async Task<Tokens> RefreshOkAsync(string refreshToken)
    {
        var response = await RefreshAsync(refreshToken);
        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK), await response.Content.ReadAsStringAsync());
        return (await response.Content.ReadFromJsonAsync<Tokens>())!;
    }

    private static async Task AssertRefreshRejectedAsync(HttpResponseMessage response)
    {
        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Unauthorized));
        string body = await response.Content.ReadAsStringAsync();
        Assert.That(body, Does.Contain(AuthEndpoints.InvalidRefreshToken), "one generic message for every failure");
        Assert.That(body, Does.Not.Contain("accessToken"));
    }

    private async Task<HttpStatusCode> CallMeAsync(string accessToken)
    {
        using var client = _factory.CreateBrowser();
        var request = new HttpRequestMessage(HttpMethod.Get, "/api/auth/me");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
        return (await client.SendAsync(request)).StatusCode;
    }

    private async Task<List<RefreshToken>> StoredTokensAsync(string username)
    {
        var userId = (await _factory.FindUserAsync(username))!.Id;
        var rows = new List<RefreshToken>();
        await _factory.UseDbAsync(async db => rows = await db.RefreshTokens.AsNoTracking().Where(t => t.UserId == userId).ToListAsync());
        return rows;
    }

    // ---------- Issuing ----------

    [Test]
    public async Task Login_ReturnsShortLivedAccessToken_AndRefreshToken()
    {
        var tokens = await LoginAsync(await NewUserAsync());

        Assert.Multiple(() =>
        {
            Assert.That(tokens.ExpiresIn, Is.EqualTo(5 * 60), "access token: 5 minutes");
            Assert.That(tokens.RefreshTokenExpiresIn, Is.EqualTo(7 * 24 * 3600).Within(5), "refresh token: 7 days");
            Assert.That(Base64UrlEncoder.DecodeBytes(tokens.RefreshToken), Has.Length.EqualTo(32), "256 random bits");
            Assert.That(tokens.RefreshToken.Split('.'), Has.Length.EqualTo(1), "opaque, not a JWT");
        });
    }

    [Test]
    public async Task AccessToken_ExpiryClaim_IsFiveMinutesAfterIssue()
    {
        var tokens = await LoginAsync(await NewUserAsync());
        var payload = JsonDocument.Parse(Base64UrlEncoder.Decode(tokens.AccessToken.Split('.')[1])).RootElement;

        long lifetime = payload.GetProperty("exp").GetInt64() - payload.GetProperty("iat").GetInt64();

        Assert.That(lifetime, Is.EqualTo(300));
    }

    [Test]
    public async Task RefreshToken_IsStoredOnlyAsAHash()
    {
        string username = await NewUserAsync();
        var tokens = await LoginAsync(username);

        var row = (await StoredTokensAsync(username)).Single();

        Assert.That(row.TokenHash, Is.Not.EqualTo(tokens.RefreshToken));
        Assert.That(row.TokenHash, Does.Not.Contain(tokens.RefreshToken));
    }

    // ---------- Refreshing and rotation ----------

    [Test]
    public async Task Refresh_ReturnsNewWorkingAccessToken_AndNewRefreshToken()
    {
        var first = await LoginAsync(await NewUserAsync());

        var second = await RefreshOkAsync(first.RefreshToken);

        Assert.Multiple(async () =>
        {
            Assert.That(second.RefreshToken, Is.Not.EqualTo(first.RefreshToken), "rotated");
            Assert.That(second.AccessToken, Is.Not.EqualTo(first.AccessToken));
            Assert.That(await CallMeAsync(second.AccessToken), Is.EqualTo(HttpStatusCode.OK));
        });
    }

    [Test]
    public async Task Refresh_ResponseIsNotCached()
    {
        var tokens = await LoginAsync(await NewUserAsync());

        var response = await RefreshAsync(tokens.RefreshToken);

        Assert.That(response.Headers.CacheControl?.NoStore, Is.True);
    }

    [Test]
    public async Task RefreshToken_CanOnlyBeUsedOnce()
    {
        var first = await LoginAsync(await NewUserAsync());
        await RefreshOkAsync(first.RefreshToken);

        await AssertRefreshRejectedAsync(await RefreshAsync(first.RefreshToken));
    }

    [Test]
    public async Task ReplayingAUsedToken_RevokesTheWholeFamily_IncludingTheThiefsAndVictimsLatest()
    {
        // Attacker copies refresh token #1. The legitimate client uses it first and gets #2.
        // The attacker then replays #1: that's reuse, so every token in the family dies,
        // and both sides must log in again. Only the real user knows the password.
        string username = await NewUserAsync();
        var stolen = await LoginAsync(username);
        var victimsNext = await RefreshOkAsync(stolen.RefreshToken);

        await AssertRefreshRejectedAsync(await RefreshAsync(stolen.RefreshToken));
        await AssertRefreshRejectedAsync(await RefreshAsync(victimsNext.RefreshToken));

        var rows = await StoredTokensAsync(username);
        Assert.That(rows.All(t => t.RevokedAtUtc is not null), Is.True);
        Assert.That(rows.Any(t => t.RevokedReason == "reuse detected"), Is.True);
        Assert.That(_factory.Logs, Has.Some.Contain("Refresh token reuse detected"));
    }

    [Test]
    public async Task ReuseRevokesOnlyThatFamily_NotTheUsersOtherDevices()
    {
        string username = await NewUserAsync();
        var phone = await LoginAsync(username);
        var laptop = await LoginAsync(username);
        await RefreshOkAsync(phone.RefreshToken);

        await RefreshAsync(phone.RefreshToken); // reuse on the phone's family

        await RefreshOkAsync(laptop.RefreshToken); // the laptop's separate session keeps working
    }

    [Test]
    public async Task ChainOfRefreshes_KeepsWorking()
    {
        var tokens = await LoginAsync(await NewUserAsync());

        for (int i = 0; i < 5; i++)
            tokens = await RefreshOkAsync(tokens.RefreshToken);

        Assert.That(await CallMeAsync(tokens.AccessToken), Is.EqualTo(HttpStatusCode.OK));
    }

    // ---------- Expiry ----------

    [Test]
    public async Task ExpiredRefreshToken_IsRejected()
    {
        string username = await NewUserAsync();
        var tokens = await LoginAsync(username);
        string userId = (await _factory.FindUserAsync(username))!.Id;
        await _factory.UseDbAsync(db => db.RefreshTokens.Where(t => t.UserId == userId)
            .ExecuteUpdateAsync(s => s.SetProperty(t => t.ExpiresAtUtc, DateTime.UtcNow.AddSeconds(-1))));

        await AssertRefreshRejectedAsync(await RefreshAsync(tokens.RefreshToken));
    }

    [Test]
    public async Task Rotation_NeverExtendsTheSessionBeyondItsAbsoluteLimit()
    {
        string username = await NewUserAsync();
        var tokens = await LoginAsync(username);
        string userId = (await _factory.FindUserAsync(username))!.Id;
        var familyEnd = DateTime.UtcNow.AddHours(1); // pretend the 30-day session ends in an hour
        await _factory.UseDbAsync(db => db.RefreshTokens.Where(t => t.UserId == userId)
            .ExecuteUpdateAsync(s => s.SetProperty(t => t.FamilyExpiresAtUtc, familyEnd)));

        var rotated = await RefreshOkAsync(tokens.RefreshToken);

        Assert.That(rotated.RefreshTokenExpiresIn, Is.LessThanOrEqualTo(3600), "capped at the family limit, not a fresh 7 days");
        var newest = (await StoredTokensAsync(username)).Single(t => t.UsedAtUtc is null);
        Assert.That(newest.FamilyExpiresAtUtc, Is.EqualTo(familyEnd).Within(TimeSpan.FromSeconds(1)));
    }

    [Test]
    public async Task SessionPastItsAbsoluteLimit_IsRejected()
    {
        string username = await NewUserAsync();
        var tokens = await LoginAsync(username);
        string userId = (await _factory.FindUserAsync(username))!.Id;
        await _factory.UseDbAsync(db => db.RefreshTokens.Where(t => t.UserId == userId)
            .ExecuteUpdateAsync(s => s.SetProperty(t => t.FamilyExpiresAtUtc, DateTime.UtcNow.AddSeconds(-1))));

        await AssertRefreshRejectedAsync(await RefreshAsync(tokens.RefreshToken));
    }

    // ---------- Revocation ----------

    [Test]
    public async Task RevokeEndpoint_KillsTheRefreshToken()
    {
        var tokens = await LoginAsync(await NewUserAsync());
        using var client = _factory.CreateBrowser();

        var revoke = await client.PostAsJsonAsync("/api/auth/revoke", new { refreshToken = tokens.RefreshToken });

        Assert.That(revoke.StatusCode, Is.EqualTo(HttpStatusCode.NoContent));
        await AssertRefreshRejectedAsync(await RefreshAsync(tokens.RefreshToken));
    }

    [Test]
    public async Task RevokeEndpoint_GivesTheSameAnswerForUnknownTokens()
    {
        // Correctly formatted, but never issued.
        string unknown = Base64UrlEncoder.Encode(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
        using var client = _factory.CreateBrowser();

        var response = await client.PostAsJsonAsync("/api/auth/revoke", new { refreshToken = unknown });

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.NoContent), "no way to probe which tokens exist");
    }

    [Test]
    public async Task PasswordChange_InvalidatesRefreshTokens()
    {
        string username = await NewUserAsync();
        var tokens = await LoginAsync(username);

        await _factory.UseUserManagerAsync(async users =>
            await users.ChangePasswordAsync((await users.FindByNameAsync(username))!, Password, "Brand-New-Passphrase-77"));

        await AssertRefreshRejectedAsync(await RefreshAsync(tokens.RefreshToken));
    }

    [Test]
    public async Task Lockout_BlocksRefresh()
    {
        string username = await NewUserAsync();
        var tokens = await LoginAsync(username);

        await _factory.UseUserManagerAsync(async users =>
            await users.SetLockoutEndDateAsync((await users.FindByNameAsync(username))!, DateTimeOffset.UtcNow.AddHours(1)));

        await AssertRefreshRejectedAsync(await RefreshAsync(tokens.RefreshToken));
    }

    [Test]
    public async Task WebLogout_RevokesAllRefreshTokens()
    {
        string username = await NewUserAsync();
        var apiTokens = await LoginAsync(username);
        using var browser = _factory.CreateBrowser();
        await SafeVaultWebFactory.LoginAsync(browser, username, Password);

        await SafeVaultWebFactory.PostFormAsync(browser, "/Account/Logout", new Dictionary<string, string>(), tokenFrom: "/Account/Profile");

        await AssertRefreshRejectedAsync(await RefreshAsync(apiTokens.RefreshToken));
        Assert.That((await StoredTokensAsync(username)).All(t => t.RevokedReason == "logout"), Is.True);
    }

    [Test]
    public async Task DeletingTheUser_DeletesTheirRefreshTokens()
    {
        string username = await NewUserAsync();
        var tokens = await LoginAsync(username);
        string userId = (await _factory.FindUserAsync(username))!.Id;

        await _factory.UseUserManagerAsync(async users => await users.DeleteAsync((await users.FindByNameAsync(username))!));

        int remaining = -1;
        await _factory.UseDbAsync(async db => remaining = await db.RefreshTokens.CountAsync(t => t.UserId == userId));
        Assert.That(remaining, Is.Zero);
        await AssertRefreshRejectedAsync(await RefreshAsync(tokens.RefreshToken));
    }

    // ---------- Bad input ----------

    [Test]
    public async Task Refresh_WithWellFormedButUnknownToken_IsRejected()
    {
        string unknown = Base64UrlEncoder.Encode(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));

        await AssertRefreshRejectedAsync(await RefreshAsync(unknown));
    }

    [TestCase(null)]
    [TestCase("")]
    [TestCase("garbage")]
    [TestCase("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.sig")] // an access token is not a refresh token
    public async Task Refresh_WithMalformedToken_IsRejectedByValidation(string? token)
    {
        var response = await RefreshAsync(token);

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.BadRequest));
        Assert.That(await response.Content.ReadAsStringAsync(), Does.Not.Contain("accessToken"));
    }

    [Test]
    public async Task Refresh_WithOverlongToken_IsRejectedBeforeParsing()
    {
        using var client = _factory.CreateBrowser();
        string json = $$"""{"refreshToken":"{{new string('A', 100_000)}}"}""";

        var response = await client.PostAsync("/api/auth/refresh", new StringContent(json, System.Text.Encoding.UTF8, "application/json"));

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.RequestEntityTooLarge));
    }

    [Test]
    public async Task AccessToken_CannotBeUsedAsRefreshToken()
    {
        var tokens = await LoginAsync(await NewUserAsync());

        var response = await RefreshAsync(tokens.AccessToken);

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.BadRequest), "a JWT doesn't even have the refresh-token format");
    }

    // ---------- Configuration ----------

    [TestCase("Jwt:LifetimeMinutes", "60")]                 // access tokens must stay short-lived
    [TestCase("Jwt:RefreshTokenLifetimeDays", "0")]
    [TestCase("Jwt:RefreshTokenAbsoluteLifetimeDays", "3")] // shorter than the 7-day refresh lifetime
    public void App_RefusesToStart_WithUnsafeTokenLifetimes(string key, string value)
    {
        using var factory = new SafeVaultWebFactory(settings: new Dictionary<string, string?> { [key] = value });

        var ex = Assert.Catch(() => factory.CreateClient());

        Assert.That(ex!.ToString(), Does.Contain(key.Split(':')[1]));
    }
}
