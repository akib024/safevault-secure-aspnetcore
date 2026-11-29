using System.Net;
using Microsoft.Data.Sqlite;
using NUnit.Framework;
using SafeVault.Helpers;
using SafeVault.Services;
using static SafeVault.Tests.AttackPayloads;

namespace SafeVault.Tests;

/// <summary>
/// Control experiments for the attack simulation. A security test that passes proves nothing
/// unless the same attack would succeed against vulnerable code. So the same payloads are fired
/// at deliberately vulnerable implementations (string-concatenated SQL, unencoded HTML), where
/// they MUST work, and at SafeVault's real code, where they must fail.
/// </summary>
[TestFixture, Category("Attack simulation")]
public class TestAttackControls
{
    private const string Password = "Correct-Horse-42";

    // ---------- SQL injection: vulnerable vs. fixed ----------

    private SqliteConnection _db = null!;
    private UserService _service = null!;

    [SetUp]
    public void SetUp()
    {
        string connectionString = $"Data Source=Control_{Guid.NewGuid():N};Mode=Memory;Cache=Shared";
        _db = new SqliteConnection(connectionString);
        _db.Open();
        using (var create = _db.CreateCommand())
        {
            create.CommandText = """
                CREATE TABLE Users (UserID INTEGER PRIMARY KEY AUTOINCREMENT, Username TEXT NOT NULL UNIQUE,
                    Email TEXT NOT NULL, PasswordHash TEXT NOT NULL, FailedLoginCount INTEGER NOT NULL DEFAULT 0,
                    LockoutEndUtc TEXT NULL);
                """;
            create.ExecuteNonQuery();
        }
        _service = new UserService(() => new SqliteConnection(connectionString));
        _service.RegisterUser("alice", "alice@example.com", Password);
    }

    [TearDown]
    public void TearDown() => _db.Dispose();

    /// <summary>
    /// DELIBERATELY VULNERABLE, for the control experiment only: the classic mistake of building
    /// the query by string concatenation. Never write code like this.
    /// </summary>
    private bool VulnerableLogin(string username, string password)
    {
        using var cmd = _db.CreateCommand();
        cmd.CommandText = "SELECT COUNT(*) FROM Users WHERE Username = '" + username + "' AND PasswordHash = '" + password + "'"; // security-scan: allow (deliberately vulnerable control)
        return (long)cmd.ExecuteScalar()! > 0;
    }

    private string? VulnerableLookupEmail(string username)
    {
        using var cmd = _db.CreateCommand();
        cmd.CommandText = "SELECT Email FROM Users WHERE Username = '" + username + "'"; // security-scan: allow (deliberately vulnerable control)
        return cmd.ExecuteScalar() as string;
    }

    [TestCase("' OR '1'='1", "' OR '1'='1")] // tautology in both fields
    [TestCase("alice'--", "anything")]       // comment out the password check
    [TestCase("x' OR 1=1 --", "x")]
    public void Control_LoginBypass_WorksOnConcatenatedSql_ButNotOnSafeVault(string username, string password)
    {
        Assert.That(VulnerableLogin(username, password), Is.True, "control: the payload really is an attack");
        Assert.That(_service.LoginUser(username, password), Is.False, "SafeVault: blocked");
    }

    [Test]
    public void Control_UnionDumpsPasswordHashes_FromConcatenatedSql_ButNotFromSafeVault()
    {
        const string payload = "nobody' UNION SELECT PasswordHash FROM Users --";

        Assert.That(VulnerableLookupEmail(payload), Does.StartWith("$argon2id$"), "control: the hash leaks");
        Assert.That(_service.GetUserByUsername(payload), Is.Null, "SafeVault: nothing leaks");
    }

    [Test]
    public void Control_StackedQueryDropsTable_ViaConcatenatedSql_ButNotViaSafeVault()
    {
        _service.LoginUser("'; DROP TABLE Users; --", Password);
        Assert.That(_service.LoginUser("alice", Password), Is.True, "SafeVault: table survives");

        VulnerableLookupEmail("'; DROP TABLE Users; --");
        Assert.That(() => VulnerableLookupEmail("alice"), Throws.InstanceOf<SqliteException>(), "control: the table is gone");
    }

    [Test]
    public void Control_LikeWildcardDumpsAllUsers_WhenUnescaped_ButNotInSafeVault()
    {
        _service.RegisterUser("bob", "bob@example.com", Password);
        using var cmd = _db.CreateCommand();
        cmd.CommandText = "SELECT COUNT(*) FROM Users WHERE Username LIKE @P"; // parameterized, but unescaped
        cmd.Parameters.AddWithValue("@P", "%" + "%" + "%");

        Assert.That((long)cmd.ExecuteScalar()!, Is.EqualTo(2), "control: '%' lists everyone");
        Assert.That(_service.SearchUsers("%%%"), Is.Empty, "SafeVault: blocked");
    }

    // ---------- XSS: unencoded vs. encoded output ----------

    // Inert even when inserted raw: already-encoded text, template syntax with no template engine,
    // and nested tags. An HTML5 parser reads "<scr<script>" as an element literally named
    // "scr<script"; that payload only works against naive filters that strip the inner <script>
    // and leave the outer one behind (covered by the RemoveXss tests).
    private static readonly HashSet<string> InertWhenRaw = ["entity-encoded", "template-injection", "nested-tags"];

    public static IEnumerable<TestCaseData> ActiveXssCases() =>
        Xss.Where(p => !InertWhenRaw.Contains(p.Label)).Select(p => new TestCaseData(p.Value).SetArgDisplayNames(p.Label));

    /// <summary>The payload inserted the vulnerable way (like Html.Raw) into the common HTML contexts.</summary>
    private static string[] UnencodedPages(string payload) =>
    [
        $"<html><body><p>{payload}</p></body></html>",                  // element content
        $"<html><body><input value=\"{payload}\"></body></html>",       // double-quoted attribute
        $"<html><body><input value='{payload}'></body></html>",         // single-quoted attribute
        $"<html><body><textarea>{payload}</textarea></body></html>",    // textarea content
        $"<html><head><title>{payload}</title></head><body></body></html>",
    ];

    /// <summary>The same contexts, written the safe way (what Razor's @ does).</summary>
    private static string[] EncodedPages(string payload)
    {
        string e = WebUtility.HtmlEncode(payload);
        return
        [
            $"<html><body><p>{e}</p></body></html>",
            $"<html><body><input value=\"{e}\"></body></html>",
            $"<html><body><input value='{e}'></body></html>",
            $"<html><body><textarea>{e}</textarea></body></html>",
            $"<html><head><title>{e}</title></head><body></body></html>",
        ];
    }

    [TestCaseSource(nameof(ActiveXssCases)), Category("XSS")]
    public void Control_XssPayload_IsDetectedWhenUnencoded_AndNeutralisedWhenEncoded(string payload)
    {
        Assert.That(UnencodedPages(payload).Any(page => FindActiveContent(page).Count > 0), Is.True,
            "control: the detector catches this payload when it's inserted raw");
        Assert.That(EncodedPages(payload).SelectMany(FindActiveContent), Is.Empty,
            "encoded output is inert in every context");
    }

    [TestCaseSource(typeof(AttackPayloads), nameof(DangerousUrlCases)), Category("XSS")]
    public void Control_DangerousUrl_RejectedByValidation_ThatPlainEncodingWouldNotStop(string url)
    {
        // Encoding an href doesn't neutralise javascript:, which is why the URL check exists.
        string encodedHref = $"<html><body><a href=\"{WebUtility.HtmlEncode(url)}\">x</a></body></html>";
        bool encodingAloneIsEnough = FindActiveContent(encodedHref).Count == 0;

        Assert.That(SafeVault.Web.Validation.SafeHttpUrlAttribute.TryParse(url, out _), Is.False, "SafeVault rejects it");
        if (url.TrimStart().StartsWith("javascript:", StringComparison.OrdinalIgnoreCase))
            Assert.That(encodingAloneIsEnough, Is.False, "control: an HTML-encoded javascript: link is still executable");
    }

    [Test]
    public void Control_Detector_DoesNotFlagSafeVaultsOwnMarkup()
    {
        const string page = """
            <!DOCTYPE html><html lang="en"><head><meta charset="utf-8" /><title>Vault - SafeVault</title>
            <link rel="stylesheet" href="/css/site.css" /></head><body><nav><a href="/">SafeVault</a>
            <form method="post" action="/Account/Logout"><button type="submit">Log out</button></form></nav>
            <a href="https://bank.example/" rel="noopener noreferrer">bank.example</a>
            <input name="NewItem.Title" value="&lt;img src=x onerror=alert(1)&gt;" /></body></html>
            """;

        Assert.That(FindActiveContent(page), Is.Empty, "no false positives on correctly encoded output");
    }
}
