using System.Net;
using System.Net.Http.Json;
using NUnit.Framework;

namespace SafeVault.Tests.Web;

/// <summary>
/// HTTPS is enforced for every kind of traffic: pages are redirected, the API refuses plain
/// HTTP outright, browsers are told to stick to HTTPS (HSTS), and no cookie can travel over HTTP.
/// </summary>
[TestFixture]
public class TestHttps
{
    private const string Password = "Correct-Horse-42";
    private SafeVaultWebFactory _factory = null!;

    [OneTimeSetUp]
    public async Task OneTimeSetUp()
    {
        _factory = new SafeVaultWebFactory();
        await _factory.CreateUserAsync("alice", Password, "User");
    }

    [OneTimeTearDown]
    public void OneTimeTearDown() => _factory.Dispose();

    private HttpClient Http() => _factory.CreateBrowser(baseAddress: "http://localhost");

    // ---------- Pages: HTTP → HTTPS redirect ----------

    [TestCase("/")]
    [TestCase("/Account/Login")]
    [TestCase("/Vault")]
    [TestCase("/css/site.css")]
    public async Task PlainHttpPageRequest_IsPermanentlyRedirectedToHttps(string path)
    {
        using var client = Http();

        var response = await client.GetAsync(path);

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.PermanentRedirect)); // 308
        Assert.That(response.Headers.Location?.ToString(), Is.EqualTo($"https://localhost{path}"));
    }

    [Test]
    public async Task PlainHttpLoginPost_IsRedirected_NotProcessed()
    {
        using var client = Http();

        var response = await client.PostAsync("/Account/Login", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["Input.Username"] = "alice",
            ["Input.Password"] = Password,
        }));

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.PermanentRedirect), "308 keeps it a POST, but over HTTPS");
        Assert.That(response.Headers.Contains("Set-Cookie"), Is.False, "no session is created over HTTP");
    }

    // ---------- API: plain HTTP is refused, never redirected ----------

    [TestCase("GET", "/api/auth/me")]
    [TestCase("GET", "/api/vault")]
    [TestCase("GET", "/api/admin/users")]
    [TestCase("DELETE", "/api/admin/users/x/roles/User")]
    public async Task PlainHttpApiRequest_IsRejected_WithoutRedirect(string method, string path)
    {
        using var client = Http();

        var response = await client.SendAsync(new HttpRequestMessage(new HttpMethod(method), path));

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.BadRequest));
        Assert.That(response.Headers.Location, Is.Null, "a redirect would make clients resend credentials");
        Assert.That(await response.Content.ReadAsStringAsync(), Does.Contain("HTTPS is required."));
    }

    [Test]
    public async Task TokenEndpoint_NeverIssuesATokenOverHttp()
    {
        using var client = Http();

        var response = await client.PostAsJsonAsync("/api/auth/token", new { username = "alice", password = Password });

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.BadRequest));
        Assert.That(await response.Content.ReadAsStringAsync(), Does.Not.Contain("accessToken"));
    }

    [Test]
    public async Task SameTokenRequest_OverHttps_Works()
    {
        using var client = _factory.CreateBrowser();

        var response = await client.PostAsJsonAsync("/api/auth/token", new { username = "alice", password = Password });

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK));
    }

    // ---------- HSTS ----------

    [Test]
    public async Task HttpsResponses_SendHsts_ForOneYear_IncludingSubdomains()
    {
        using var client = _factory.CreateBrowser(baseAddress: $"https://{SafeVaultWebFactory.PublicHost}");

        var response = await client.GetAsync("/");

        Assert.That(response.Headers.GetValues("Strict-Transport-Security").Single(),
            Is.EqualTo("max-age=31536000; includeSubDomains"));
    }

    [Test]
    public async Task HttpResponses_DoNotSendHsts()
    {
        // Browsers ignore HSTS received over HTTP (an attacker could inject it), so it is only sent over HTTPS.
        using var client = _factory.CreateBrowser(baseAddress: $"http://{SafeVaultWebFactory.PublicHost}");

        var response = await client.GetAsync("/");

        Assert.That(response.Headers.Contains("Strict-Transport-Security"), Is.False);
    }

    [Test]
    public async Task Csp_UpgradesAnyInsecureSubresourceRequests()
    {
        using var client = _factory.CreateBrowser();

        var response = await client.GetAsync("/");

        Assert.That(response.Headers.GetValues("Content-Security-Policy").Single(), Does.Contain("upgrade-insecure-requests"));
    }

    // ---------- Cookies ----------

    [Test]
    public async Task EveryCookieTheAppSets_IsSecureAndHttpOnly()
    {
        using var client = _factory.CreateBrowser();
        var cookies = new List<string>();

        // Antiforgery cookie (login page), auth cookie (login), TempData cookie (admin status message).
        var loginPage = await client.GetAsync("/Account/Login");
        cookies.AddRange(loginPage.Headers.TryGetValues("Set-Cookie", out var c1) ? c1 : []);
        var login = await SafeVaultWebFactory.LoginAsync(client, "alice", Password);
        cookies.AddRange(login.Headers.TryGetValues("Set-Cookie", out var c2) ? c2 : []);

        await _factory.CreateUserAsync("httpsadmin", Password, "Admin");
        using var admin = _factory.CreateBrowser();
        await SafeVaultWebFactory.LoginAsync(admin, "httpsadmin", Password);
        var alice = await _factory.FindUserAsync("alice");
        var roleChange = await SafeVaultWebFactory.PostFormAsync(admin, "/Admin?handler=Assign",
            new Dictionary<string, string> { ["userId"] = alice!.Id, ["role"] = "Guest" }, tokenFrom: "/Admin");
        cookies.AddRange(roleChange.Headers.TryGetValues("Set-Cookie", out var c3) ? c3 : []);

        Assert.That(cookies, Has.Some.StartWith(".AspNetCore.Antiforgery"));
        Assert.That(cookies, Has.Some.StartWith("SafeVault.Auth="));
        Assert.That(cookies, Has.Some.StartWith(".AspNetCore.Mvc.CookieTempDataProvider"));
        Assert.Multiple(() =>
        {
            foreach (var cookie in cookies)
            {
                Assert.That(cookie, Does.Contain("secure").IgnoreCase, cookie.Split('=')[0]);
                Assert.That(cookie, Does.Contain("httponly").IgnoreCase, cookie.Split('=')[0]);
            }
        });
    }
}
