using System.Diagnostics;
using Microsoft.Data.Sqlite;
using NUnit.Framework;
using SafeVault.Helpers;
using SafeVault.Services;
using static SafeVault.Tests.AttackPayloads;

namespace SafeVault.Tests;

/// <summary>
/// Attack simulation against the Activity 1 data layer (UserService, hand-written ADO.NET SQL):
/// every SQL injection payload is sent to every method that takes user input, against a real
/// SQLite database, and XSS payloads are checked against the output encoder.
/// </summary>
[TestFixture, Category("Attack simulation")]
public class TestAttackSimulationLibrary
{
    private const string Password = "Correct-Horse-42";
    private SqliteConnection _keepAlive = null!;
    private UserService _service = null!;

    [SetUp]
    public void SetUp()
    {
        string connectionString = $"Data Source=Attack_{Guid.NewGuid():N};Mode=Memory;Cache=Shared";
        _keepAlive = new SqliteConnection(connectionString);
        _keepAlive.Open();
        using (var create = _keepAlive.CreateCommand())
        {
            create.CommandText = """
                CREATE TABLE Users (
                    UserID INTEGER PRIMARY KEY AUTOINCREMENT,
                    Username TEXT NOT NULL UNIQUE,
                    Email TEXT NOT NULL,
                    PasswordHash TEXT NOT NULL,
                    FailedLoginCount INTEGER NOT NULL DEFAULT 0,
                    LockoutEndUtc TEXT NULL
                );
                """;
            create.ExecuteNonQuery();
        }
        _service = new UserService(() => new SqliteConnection(connectionString));
        Assert.That(_service.RegisterUser("alice", "alice@example.com", Password), Is.True);
        Assert.That(_service.RegisterUser("alicia", "alicia@example.com", Password), Is.True);
    }

    [TearDown]
    public void TearDown() => _keepAlive.Dispose();

    private long UserCount()
    {
        using var cmd = _keepAlive.CreateCommand();
        cmd.CommandText = "SELECT COUNT(*) FROM Users";
        return (long)cmd.ExecuteScalar()!;
    }

    private void AssertDatabaseIntact()
    {
        Assert.That(UserCount(), Is.EqualTo(2), "table exists, no rows added or deleted");
        Assert.That(_service.LoginUser("alice", Password), Is.True, "legitimate login still works");
    }

    [TestCaseSource(typeof(AttackPayloads), nameof(SqlInjectionCases)), Category("SQL injection")]
    public void Sqli_EveryUserServiceMethod_BlocksThePayload(string payload)
    {
        var timer = Stopwatch.StartNew();

        Assert.Multiple(() =>
        {
            Assert.That(_service.LoginUser(payload, Password), Is.False, "login: username");
            Assert.That(_service.LoginUser("alice", payload), Is.False, "login: password");
            Assert.That(_service.GetUserByUsername(payload), Is.Null, "lookup leaks nothing");
            Assert.That(_service.SearchUsers(payload), Is.Empty, "search can't dump or wildcard-match users");
            Assert.That(_service.RegisterUser(payload, "x@example.com", Password), Is.False, "register: username");
            Assert.That(_service.RegisterUser("mallory", payload, Password), Is.False, "register: email");
        });

        Assert.That(timer.Elapsed, Is.LessThan(TimeSpan.FromSeconds(5)), "time-based payloads cause no delay");
        AssertDatabaseIntact();
    }

    [Test, Category("SQL injection")]
    public void Sqli_LikeWildcards_CantWidenTheSearch()
    {
        // "ali" legitimately matches alice and alicia; wildcard payloads must not match more.
        Assert.That(_service.SearchUsers("ali").Select(u => u.Username), Is.EqualTo(new[] { "alice", "alicia" }));
        Assert.That(_service.SearchUsers("%%%"), Is.Empty);
        Assert.That(_service.SearchUsers("___"), Is.Empty);
        Assert.That(_service.SearchUsers("a%c"), Is.Empty);
    }

    [TestCaseSource(typeof(AttackPayloads), nameof(XssCases)), Category("XSS")]
    public void Xss_OutputEncoder_NeutralisesEveryPayload(string payload)
    {
        string encoded = InputSanitizer.EncodeForHtml(payload);

        AssertNoActiveContent(encoded, "EncodeForHtml output");
        Assert.That(encoded, Does.Not.Contain("<").And.Not.Contain("\"").And.Not.Contain("'"));
        Assert.That(System.Net.WebUtility.HtmlDecode(encoded), Is.EqualTo(payload), "lossless: the text is intact");
    }

    [TestCaseSource(typeof(AttackPayloads), nameof(XssCases)), Category("XSS")]
    public void Xss_UsernameValidation_RejectsEveryPayload(string payload)
    {
        Assert.That(ValidationHelpers.IsValidInput(payload), Is.False);
        Assert.That(_service.RegisterUser(payload, "x@example.com", Password), Is.False);
    }
}
