using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using NUnit.Framework;

namespace SafeVault.Tests.Web;

/// <summary>
/// User-generated content in the vault: XSS payloads are stored as typed but always displayed
/// as text, dangerous links are refused, SQL in content is just data, and users only ever see
/// and delete their own items.
/// </summary>
[TestFixture]
public class TestVaultItems
{
    private const string Password = "Correct-Horse-42";
    private SafeVaultWebFactory _factory = null!;

    [OneTimeSetUp]
    public void OneTimeSetUp() => _factory = new SafeVaultWebFactory();

    [OneTimeTearDown]
    public void OneTimeTearDown() => _factory.Dispose();

    private async Task<(HttpClient Browser, string Username)> SignedInUserAsync(string role = "User")
    {
        string username = "user" + Guid.NewGuid().ToString("N")[..12];
        await _factory.CreateUserAsync(username, Password, role);
        var browser = _factory.CreateBrowser();
        await SafeVaultWebFactory.LoginAsync(browser, username, Password);
        return (browser, username);
    }

    private static Task<HttpResponseMessage> AddItemAsync(HttpClient browser, string title, string? notes = null, string? url = null) =>
        SafeVaultWebFactory.PostFormAsync(browser, "/Vault?handler=Add", new Dictionary<string, string>
        {
            ["NewItem.Title"] = title,
            ["NewItem.Notes"] = notes ?? "",
            ["NewItem.Url"] = url ?? "",
        }, tokenFrom: "/Vault");

    private async Task<List<SafeVault.Web.Data.VaultItem>> StoredItemsAsync(string username)
    {
        string userId = (await _factory.FindUserAsync(username))!.Id;
        var items = new List<SafeVault.Web.Data.VaultItem>();
        await _factory.UseDbAsync(async db => items = await db.VaultItems.AsNoTracking().Where(i => i.OwnerId == userId).ToListAsync());
        return items;
    }

    // ---------- Normal use ----------

    [Test]
    public async Task AddedItem_IsSavedAndShown()
    {
        var (browser, username) = await SignedInUserAsync();

        var response = await AddItemAsync(browser, "Bank login", "PIN hint: birthday\nSecond line", "https://bank.example/login");
        string html = await browser.GetStringAsync("/Vault");

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Redirect), "Post/Redirect/Get");
        // Razor encodes even the newline (&#xA;); CSS white-space: pre-wrap still shows it as a line break.
        Assert.That(html, Does.Contain("Bank login").And.Contain("PIN hint: birthday&#xA;Second line"));
        Assert.That(html, Does.Contain("href=\"https://bank.example/login\" rel=\"noopener noreferrer nofollow\""));
        Assert.That(await StoredItemsAsync(username), Has.Count.EqualTo(1));
        browser.Dispose();
    }

    // ---------- XSS in user content ----------

    [TestCase("<script>alert(document.cookie)</script>")]
    [TestCase("<img src=x onerror=alert(1)>")]
    [TestCase("\"><svg onload=alert(1)>")]
    [TestCase("<iframe src=javascript:alert(1)>")]
    [TestCase("' onmouseover='alert(1)")]
    public async Task XssPayloadInTitleOrNotes_IsStoredAsTyped_ButDisplayedAsText(string payload)
    {
        var (browser, username) = await SignedInUserAsync();

        await AddItemAsync(browser, payload, notes: "notes: " + payload);
        string html = await browser.GetStringAsync("/Vault");

        Assert.Multiple(async () =>
        {
            Assert.That(html, Does.Not.Contain(payload), "never emitted as live markup");
            Assert.That(html, Does.Contain(System.Text.Encodings.Web.HtmlEncoder.Default.Encode(payload)), "shown as encoded text");
            var stored = (await StoredItemsAsync(username)).Single();
            Assert.That(stored.Title, Is.EqualTo(payload.Trim()), "stored exactly as typed, not pre-encoded or mangled");
        });
        browser.Dispose();
    }

    [Test]
    public async Task NotesLineBreaks_AreKeptWithoutConvertingToHtml()
    {
        var (browser, _) = await SignedInUserAsync();

        await AddItemAsync(browser, "Multi-line", "line one\n<b>line two</b>");
        string html = await browser.GetStringAsync("/Vault");

        Assert.That(html, Does.Contain("line one&#xA;&lt;b&gt;line two&lt;/b&gt;"));
        Assert.That(html, Does.Not.Contain("<br"), "no newline-to-<br> conversion (which would need raw HTML)");
        browser.Dispose();
    }

    [TestCase("javascript:alert(1)")]
    [TestCase("JaVaScRiPt:alert(1)")]
    [TestCase(" javascript:alert(1)")]
    [TestCase("java\tscript:alert(1)")]
    [TestCase("data:text/html,<script>alert(1)</script>")]
    [TestCase("vbscript:msgbox(1)")]
    [TestCase("file:///etc/passwd")]
    [TestCase("//evil.example/phish")]                 // protocol-relative
    [TestCase("/relative/path")]
    [TestCase("https://bank.example@evil.example/")]   // credentials trick: actually goes to evil.example
    [TestCase("not a url")]
    public async Task DangerousOrInvalidLink_IsRejected(string url)
    {
        var (browser, username) = await SignedInUserAsync();

        var response = await AddItemAsync(browser, "Link test", url: url);
        string html = await response.Content.ReadAsStringAsync();

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK), "form re-shown with an error");
        Assert.That(html, Does.Contain("must be a full http:// or https:// address"));
        Assert.That(await StoredItemsAsync(username), Is.Empty);
        browser.Dispose();
    }

    [Test]
    public async Task DangerousLinkAlreadyInTheDatabase_IsNeverRenderedAsALink()
    {
        // Defence in depth: bad data that bypassed validation (old rows, manual edits) still can't run.
        var (browser, username) = await SignedInUserAsync();
        await AddItemAsync(browser, "Legacy row", url: "https://ok.example/");
        string userId = (await _factory.FindUserAsync(username))!.Id;
        await _factory.UseDbAsync(db => db.VaultItems.Where(i => i.OwnerId == userId)
            .ExecuteUpdateAsync(s => s.SetProperty(i => i.Url, "javascript:alert(1)")));

        string html = await browser.GetStringAsync("/Vault");

        Assert.That(html, Does.Contain("Legacy row"));
        Assert.That(html, Does.Not.Contain("javascript:"));
        browser.Dispose();
    }

    [TestCase("Invoice‮fdp.exe")] // right-to-left override: displays as "Invoiceexe.pdf"
    [TestCase("Hidden⁦text")]     // left-to-right isolate
    [TestCase("Null\u0000byte")]
    [TestCase("Escape\u001b[31mred")]  // terminal escape sequence
    [TestCase("Line\nbreak")]          // titles are single-line
    public async Task TitleWithControlOrTextDirectionCharacters_IsRejected(string title)
    {
        var (browser, username) = await SignedInUserAsync();

        await AddItemAsync(browser, title);

        Assert.That(await StoredItemsAsync(username), Is.Empty);
        browser.Dispose();
    }

    [Test]
    public async Task OverlongContent_IsRejected()
    {
        var (browser, username) = await SignedInUserAsync();

        await AddItemAsync(browser, new string('t', 101));
        await AddItemAsync(browser, "ok", notes: new string('n', 2001));

        Assert.That(await StoredItemsAsync(username), Is.Empty);
        browser.Dispose();
    }

    // ---------- SQL injection in user content ----------

    [TestCase("'; DROP TABLE VaultItems; --")]
    [TestCase("x' OR '1'='1")]
    [TestCase("Robert'); DELETE FROM AspNetUsers; --")]
    public async Task SqlInContent_IsStoredAsPlainData(string title)
    {
        var (browser, username) = await SignedInUserAsync();

        await AddItemAsync(browser, title, notes: title);
        await AddItemAsync(browser, "second item");

        var stored = await StoredItemsAsync(username);
        Assert.That(stored.Select(i => i.Title), Is.EquivalentTo(new[] { title, "second item" }), "table intact, text literal");
        Assert.That(await _factory.FindUserAsync(username), Is.Not.Null, "users table intact");
        browser.Dispose();
    }

    // ---------- Isolation between users ----------

    [Test]
    public async Task UsersOnlySeeTheirOwnItems()
    {
        var (alice, _) = await SignedInUserAsync();
        var (bob, _) = await SignedInUserAsync();

        await AddItemAsync(alice, "Alice secret");

        Assert.That(await bob.GetStringAsync("/Vault"), Does.Not.Contain("Alice secret"));
        alice.Dispose();
        bob.Dispose();
    }

    [Test]
    public async Task UserCannotDeleteSomeoneElsesItem_ByPostingItsId()
    {
        var (alice, aliceName) = await SignedInUserAsync();
        var (bob, _) = await SignedInUserAsync();
        await AddItemAsync(alice, "Alice secret");
        Guid aliceItemId = (await StoredItemsAsync(aliceName)).Single().Id;

        await SafeVaultWebFactory.PostFormAsync(bob, "/Vault?handler=Delete",
            new Dictionary<string, string> { ["id"] = aliceItemId.ToString() }, tokenFrom: "/Vault");

        Assert.That(await StoredItemsAsync(aliceName), Has.Count.EqualTo(1), "IDOR blocked: owner filter in the query");
        alice.Dispose();
        bob.Dispose();
    }

    [Test]
    public async Task OwnerCanDeleteTheirItem()
    {
        var (browser, username) = await SignedInUserAsync();
        await AddItemAsync(browser, "Temporary");
        Guid id = (await StoredItemsAsync(username)).Single().Id;

        await SafeVaultWebFactory.PostFormAsync(browser, "/Vault?handler=Delete",
            new Dictionary<string, string> { ["id"] = id.ToString() }, tokenFrom: "/Vault");

        Assert.That(await StoredItemsAsync(username), Is.Empty);
        browser.Dispose();
    }

    [Test]
    public async Task GuestCannotAddItems()
    {
        var (guest, guestName) = await SignedInUserAsync("Guest");

        var response = await SafeVaultWebFactory.PostFormAsync(guest, "/Vault?handler=Add",
            new Dictionary<string, string> { ["NewItem.Title"] = "nope" }, tokenFrom: "/Account/Profile");

        Assert.That(response.Headers.Location?.PathAndQuery, Does.StartWith("/Account/AccessDenied"));
        Assert.That(await StoredItemsAsync(guestName), Is.Empty);
        guest.Dispose();
    }

    [Test]
    public async Task AddingWithoutAntiforgeryToken_IsRejected()
    {
        var (browser, username) = await SignedInUserAsync();

        var response = await SafeVaultWebFactory.PostFormAsync(browser, "/Vault?handler=Add",
            new Dictionary<string, string> { ["NewItem.Title"] = "csrf" }, includeAntiforgeryToken: false);

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.BadRequest));
        Assert.That(await StoredItemsAsync(username), Is.Empty);
        browser.Dispose();
    }

    // ---------- API output ----------

    [Test]
    public async Task VaultApi_ReturnsOwnItems_WithHtmlCharactersEscapedInJson()
    {
        var (browser, username) = await SignedInUserAsync();
        await AddItemAsync(browser, "<script>alert(1)</script>");
        var tokenResponse = await browser.PostAsJsonAsync("/api/auth/token", new { username, password = Password });
        string token = JsonDocument.Parse(await tokenResponse.Content.ReadAsStringAsync()).RootElement.GetProperty("accessToken").GetString()!;
        var request = new HttpRequestMessage(HttpMethod.Get, "/api/vault");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);

        var response = await browser.SendAsync(request);
        string raw = await response.Content.ReadAsStringAsync();

        Assert.That(response.Content.Headers.ContentType?.MediaType, Is.EqualTo("application/json"));
        Assert.That(raw, Does.Not.Contain("<script>"), "escaped as \\u003C even inside JSON");
        Assert.That(JsonDocument.Parse(raw).RootElement.GetProperty("items")[0].GetProperty("title").GetString(),
            Is.EqualTo("<script>alert(1)</script>"), "the value itself is intact for API clients");
        browser.Dispose();
    }
}
