using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Microsoft.IdentityModel.Tokens;
using NUnit.Framework;
using SafeVault.Web.Security;

namespace SafeVault.Tests.Web;

[TestFixture]
public class TestJwtAuthentication
{
    private const string Password = "Correct-Horse-42";
    private SafeVaultWebFactory _factory = null!;

    [OneTimeSetUp]
    public async Task OneTimeSetUp()
    {
        _factory = new SafeVaultWebFactory();
        await _factory.CreateUserAsync("alice", Password);
        await _factory.CreateUserAsync("carol", Password, "Admin");
    }

    [OneTimeTearDown]
    public void OneTimeTearDown() => _factory.Dispose();

    private record TokenResponse(string AccessToken, string TokenType, int ExpiresIn);

    private async Task<HttpResponseMessage> RequestTokenAsync(HttpClient client, string username, string password) =>
        await client.PostAsJsonAsync("/api/auth/token", new { username, password });

    private async Task<string> GetTokenAsync(string username)
    {
        using var client = _factory.CreateBrowser();
        var response = await RequestTokenAsync(client, username, Password);
        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK));
        return (await response.Content.ReadFromJsonAsync<TokenResponse>())!.AccessToken;
    }

    private async Task<HttpResponseMessage> CallMeAsync(string? token)
    {
        using var client = _factory.CreateBrowser();
        var request = new HttpRequestMessage(HttpMethod.Get, "/api/auth/me");
        if (token is not null)
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return await client.SendAsync(request);
    }

    private TokenService TokenServiceWith(Action<JwtOptions> change, TimeProvider? time = null)
    {
        var current = _factory.JwtOptions;
        var options = new JwtOptions
        {
            Issuer = current.Issuer, Audience = current.Audience,
            LifetimeMinutes = current.LifetimeMinutes, SigningKey = current.SigningKey,
        };
        change(options);
        return new TokenService(Options.Create(options), time ?? TimeProvider.System);
    }

    // ---------- Issuing ----------

    [Test]
    public async Task Token_WithValidCredentials_IsIssued_AndNotCached()
    {
        using var client = _factory.CreateBrowser();

        var response = await RequestTokenAsync(client, "alice", Password);
        var body = await response.Content.ReadFromJsonAsync<TokenResponse>();

        Assert.Multiple(() =>
        {
            Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK));
            Assert.That(body!.TokenType, Is.EqualTo("Bearer"));
            Assert.That(body.ExpiresIn, Is.EqualTo(5 * 60), "access tokens are short-lived");
            Assert.That(body.AccessToken.Split('.'), Has.Length.EqualTo(3));
            Assert.That(response.Headers.CacheControl?.NoStore, Is.True);
        });
    }

    [Test]
    public async Task Token_Payload_ContainsNoSensitiveData()
    {
        string token = await GetTokenAsync("alice");
        string payload = Base64UrlEncoder.Decode(token.Split('.')[1]);

        Assert.That(payload, Does.Contain("\"name\":\"alice\""));
        Assert.That(payload, Does.Not.Contain("example.com").And.Not.Contain("argon2").And.Not.Contain(Password));
    }

    // Well-formed but wrong credentials get 401. Malformed input (e.g. "alice' --") is rejected
    // earlier with 400; see TestApiInputValidation.
    [TestCase("alice", "Wrong-Horse-42")]
    [TestCase("nobody", Password)]
    public async Task Token_WithBadCredentials_Returns401(string username, string password)
    {
        using var client = _factory.CreateBrowser();

        var response = await RequestTokenAsync(client, username, password);

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Unauthorized));
        Assert.That(await response.Content.ReadAsStringAsync(), Does.Not.Contain("eyJ"), "no token in the body");
    }

    [Test]
    public async Task Token_LockoutIsSharedWithLoginForm()
    {
        await _factory.CreateUserAsync("dave", Password);
        using var client = _factory.CreateBrowser();

        for (int i = 0; i < 5; i++)
            await SafeVaultWebFactory.LoginAsync(client, "dave", "Wrong-Horse-42");

        var response = await RequestTokenAsync(client, "dave", Password);

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Unauthorized),
            "an attacker can't switch to the API to bypass the form's lockout");
    }

    // ---------- Validating ----------

    [Test]
    public async Task ProtectedEndpoint_WithValidToken_ReturnsUser()
    {
        var response = await CallMeAsync(await GetTokenAsync("alice"));
        var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement;

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK));
        Assert.That(json.GetProperty("username").GetString(), Is.EqualTo("alice"));
    }

    [Test]
    public async Task Token_CarriesRoles_ForAuthorization()
    {
        var response = await CallMeAsync(await GetTokenAsync("carol"));
        var roles = JsonDocument.Parse(await response.Content.ReadAsStringAsync())
            .RootElement.GetProperty("roles").EnumerateArray().Select(r => r.GetString());

        Assert.That(roles, Is.EqualTo(new[] { "Admin" }));
    }

    [Test]
    public async Task ProtectedEndpoint_WithoutToken_Returns401()
    {
        Assert.That((await CallMeAsync(null)).StatusCode, Is.EqualTo(HttpStatusCode.Unauthorized));
    }

    [Test]
    public async Task ProtectedEndpoint_RejectsLoginCookie_SoItCantBeCsrfed()
    {
        using var client = _factory.CreateBrowser();
        await SafeVaultWebFactory.LoginAsync(client, "alice", Password); // client now holds the auth cookie

        var response = await client.GetAsync("/api/auth/me");

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Unauthorized));
    }

    [Test]
    public async Task TamperedToken_IsRejected()
    {
        // Attacker edits the payload to impersonate another user and keeps the old signature.
        string[] parts = (await GetTokenAsync("alice")).Split('.');
        string forgedPayload = Base64UrlEncoder.Encode(Base64UrlEncoder.Decode(parts[1]).Replace("\"alice\"", "\"carol\""));

        var response = await CallMeAsync($"{parts[0]}.{forgedPayload}.{parts[2]}");

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Unauthorized));
    }

    [Test]
    public async Task UnsignedAlgNoneToken_IsRejected()
    {
        var o = _factory.JwtOptions;
        long exp = DateTimeOffset.UtcNow.AddMinutes(10).ToUnixTimeSeconds();
        string header = Base64UrlEncoder.Encode("""{"alg":"none","typ":"JWT"}""");
        string payload = Base64UrlEncoder.Encode(
            $$"""{"sub":"x","name":"carol","role":"Admin","iss":"{{o.Issuer}}","aud":"{{o.Audience}}","exp":{{exp}}}""");

        var response = await CallMeAsync($"{header}.{payload}.");

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Unauthorized));
    }

    [Test]
    public async Task TokenSignedWithAnotherKey_IsRejected()
    {
        var attacker = TokenServiceWith(o => o.SigningKey = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)));
        var user = await _factory.FindUserAsync("alice");

        var response = await CallMeAsync(attacker.CreateToken(user!, ["Admin"]).Token);

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Unauthorized));
    }

    [Test]
    public async Task ExpiredToken_IsRejected()
    {
        var twoHoursAgo = new FakeTimeProvider(DateTimeOffset.UtcNow.AddHours(-2));
        var issuer = TokenServiceWith(_ => { }, twoHoursAgo);
        var user = await _factory.FindUserAsync("alice");

        var response = await CallMeAsync(issuer.CreateToken(user!, []).Token);

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Unauthorized));
    }

    [TestCase("audience")]
    [TestCase("issuer")]
    public async Task TokenForAnotherAudienceOrIssuer_IsRejected(string field)
    {
        var issuer = TokenServiceWith(o =>
        {
            if (field == "audience") o.Audience = "SomeOtherApi";
            else o.Issuer = "https://evil.example";
        });
        var user = await _factory.FindUserAsync("alice");

        var response = await CallMeAsync(issuer.CreateToken(user!, []).Token);

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Unauthorized));
    }

    // ---------- Configuration ----------

    [TestCase("")]
    [TestCase("dG9vLXNob3J0")] // base64 of "too-short"
    [TestCase("not base64!")]
    public void App_RefusesToStart_WithWeakSigningKey(string signingKey)
    {
        using var factory = new SafeVaultWebFactory(signingKey);

        var ex = Assert.Catch(() => factory.CreateClient());

        Assert.That(ex!.ToString(), Does.Contain("Jwt:SigningKey"));
    }
}
