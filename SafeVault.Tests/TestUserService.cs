using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Time.Testing;
using NUnit.Framework;
using SafeVault.Services;

namespace SafeVault.Tests;

[TestFixture]
public class TestUserService
{
    private const string AlicePassword = "Correct-Horse-42";

    private SqliteConnection _keepAlive = null!; // the in-memory DB lives while this is open
    private FakeTimeProvider _time = null!;
    private ListLogger _logger = null!;
    private UserService _service = null!;

    [SetUp]
    public void SetUp()
    {
        var connectionString = $"Data Source=SafeVault_{Guid.NewGuid():N};Mode=Memory;Cache=Shared";
        _keepAlive = new SqliteConnection(connectionString);
        _keepAlive.Open();
        Execute("""
            CREATE TABLE Users (
                UserID INTEGER PRIMARY KEY AUTOINCREMENT,
                Username TEXT NOT NULL UNIQUE,
                Email TEXT NOT NULL,
                PasswordHash TEXT NOT NULL,
                FailedLoginCount INTEGER NOT NULL DEFAULT 0,
                LockoutEndUtc TEXT NULL
            );
            """);

        _time = new FakeTimeProvider(new DateTimeOffset(2026, 1, 1, 12, 0, 0, TimeSpan.Zero));
        _logger = new ListLogger();
        _service = new UserService(() => new SqliteConnection(connectionString), _logger, _time);
        Assert.That(_service.RegisterUser("alice", "alice@example.com", AlicePassword), Is.True);
    }

    [TearDown]
    public void TearDown() => _keepAlive.Dispose();

    /// <summary>
    /// Runs fixed SQL text. Values are always passed as named parameters, never spliced into the
    /// string, even in tests, so the unsafe pattern can't be copied from here into production code.
    /// </summary>
    private void Execute(string sql, params (string Name, object Value)[] parameters)
    {
        using var command = _keepAlive.CreateCommand();
        command.CommandText = sql;
        foreach (var (name, value) in parameters)
            command.Parameters.AddWithValue(name, value);
        command.ExecuteNonQuery();
    }

    private string StoredHashOf(string username)
    {
        using var query = _keepAlive.CreateCommand();
        query.CommandText = "SELECT PasswordHash FROM Users WHERE Username = @Username";
        query.Parameters.AddWithValue("@Username", username);
        return (string)query.ExecuteScalar()!;
    }

    // ---------- Login ----------

    [Test]
    public void Login_WithCorrectCredentials_Succeeds()
    {
        Assert.That(_service.LoginUser("alice", AlicePassword), Is.True);
    }

    [TestCase("alice", "Wrong-Horse-42")]
    [TestCase("bob", AlicePassword)]
    [TestCase("", AlicePassword)]
    [TestCase("alice", "")]
    public void Login_WithWrongCredentials_Fails(string username, string password)
    {
        Assert.That(_service.LoginUser(username, password), Is.False);
    }

    // ---------- A05 Injection ----------

    [TestCase("alice' --", "anything")]
    [TestCase("' OR '1'='1", "' OR '1'='1")]
    [TestCase("alice", "x' OR '1'='1")] // allowed as a password now, but it is only hashed, never in SQL
    [TestCase("alice'; DROP TABLE Users; --", "x")]
    public void Login_WithSqlInjection_FailsAndLeavesDataIntact(string username, string password)
    {
        Assert.That(_service.LoginUser(username, password), Is.False);
        Assert.That(_service.LoginUser("alice", AlicePassword), Is.True, "Users table must survive");
    }

    [Test]
    public void GetUserByUsername_ReturnsUserData()
    {
        var user = _service.GetUserByUsername("alice");

        Assert.That(user, Is.Not.Null);
        Assert.That(user!.Username, Is.EqualTo("alice"));
        Assert.That(user.Email, Is.EqualTo("alice@example.com"));
    }

    [TestCase("nobody")]
    [TestCase("' OR '1'='1")]
    [TestCase("alice' --")]
    [TestCase("x' UNION SELECT UserID, PasswordHash, Email FROM Users --")]
    public void GetUserByUsername_WithUnknownOrInjectedInput_ReturnsNull(string username)
    {
        Assert.That(_service.GetUserByUsername(username), Is.Null);
    }

    // ---------- A01 Access control / data minimisation ----------

    [Test]
    public void SearchUsers_FindsPartialMatches_WithoutExposingEmail()
    {
        _service.RegisterUser("alicia", "alicia@example.com", AlicePassword);
        _service.RegisterUser("bob", "bob@example.com", AlicePassword);

        var results = _service.SearchUsers("ali");

        Assert.That(results.Select(u => u.Username), Is.EqualTo(new[] { "alice", "alicia" }));
        Assert.That(typeof(Models.UserSummary).GetProperty("Email"), Is.Null);
    }

    [TestCase("al")] // too short: would make listing every account easy
    [TestCase("%")]
    [TestCase("_")]
    [TestCase("' OR 1=1 --")]
    [TestCase("a'; DELETE FROM Users; --")]
    public void SearchUsers_WithShortWildcardOrInjectedTerm_ReturnsNothing(string searchTerm)
    {
        Assert.That(_service.SearchUsers(searchTerm), Is.Empty);
        Assert.That(_service.GetUserByUsername("alice"), Is.Not.Null, "Users table must survive");
    }

    // ---------- A07 Authentication: registration and password policy ----------

    [Test]
    public void Register_WithXssUsernameBadEmailOrDuplicate_IsRejected()
    {
        Assert.Multiple(() =>
        {
            Assert.That(_service.RegisterUser("<script>alert(1)</script>", "x@example.com", AlicePassword), Is.False);
            Assert.That(_service.RegisterUser("mallory", "<script>@x.com", AlicePassword), Is.False);
            Assert.That(_service.RegisterUser("alice", "other@example.com", AlicePassword), Is.False, "duplicate");
        });
    }

    [TestCase("Short-1!")]                 // under 12 characters
    [TestCase("password1234")]             // common password
    [TestCase("i-am-mallory-123")]         // contains the username
    [TestCase("            ")]             // whitespace only
    public void Register_WithWeakPassword_IsRejected(string password)
    {
        Assert.That(_service.RegisterUser("mallory", "mallory@example.com", password), Is.False);
    }

    [Test]
    public void Register_WithOverlongPassword_IsRejected()
    {
        Assert.That(_service.RegisterUser("mallory", "mallory@example.com", new string('x', 129)), Is.False);
    }

    [Test]
    public void Register_AllowsPassphraseWithSpacesAndSymbols()
    {
        const string passphrase = "correct horse <battery> 'staple' \"42\"";

        Assert.That(_service.RegisterUser("carol", "carol@example.com", passphrase), Is.True);
        Assert.That(_service.LoginUser("carol", passphrase), Is.True);
    }

    [Test]
    public void Passwords_AreStoredHashed_NotPlaintext()
    {
        var stored = StoredHashOf("alice");

        Assert.That(stored, Does.Not.Contain(AlicePassword));
    }

    // ---------- A07 Authentication: brute-force lockout ----------

    [Test]
    public void Login_AfterMaxFailedAttempts_LocksAccountEvenWithCorrectPassword()
    {
        for (int i = 0; i < UserService.MaxFailedAttempts; i++)
            _service.LoginUser("alice", "Wrong-Horse-42");

        Assert.That(_service.LoginUser("alice", AlicePassword), Is.False, "account should be locked");

        _time.Advance(UserService.LockoutDuration + TimeSpan.FromSeconds(1));

        Assert.That(_service.LoginUser("alice", AlicePassword), Is.True, "lock should expire");
    }

    [Test]
    public void Login_Success_ResetsFailureCounter()
    {
        for (int round = 0; round < 2; round++)
        {
            for (int i = 0; i < UserService.MaxFailedAttempts - 1; i++)
                _service.LoginUser("alice", "Wrong-Horse-42");

            Assert.That(_service.LoginUser("alice", AlicePassword), Is.True, $"round {round}");
        }
    }

    // ---------- A09 Logging ----------

    [Test]
    public void SecurityEvents_AreLogged_ButSecretsNeverAre()
    {
        for (int i = 0; i < UserService.MaxFailedAttempts; i++)
            _service.LoginUser("alice", "Wrong-Horse-42");

        var hash = StoredHashOf("alice");
        string allLogs = string.Join("\n", _logger.Messages);

        Assert.Multiple(() =>
        {
            Assert.That(allLogs, Does.Contain("locked out"));
            Assert.That(allLogs, Does.Contain("Failed login for alice"));
            Assert.That(allLogs, Does.Not.Contain("Wrong-Horse-42"));
            Assert.That(allLogs, Does.Not.Contain(AlicePassword));
            Assert.That(allLogs, Does.Not.Contain(hash));
        });
    }

    [Test]
    public void FailedLogin_WithUnknownUsername_DoesNotLogWhatWasTyped()
    {
        // People sometimes type their password into the username box.
        _service.LoginUser("MyRealPassword2026", "whatever-pass");

        Assert.That(_logger.Messages, Has.Some.Contain("unknown username"));
        Assert.That(_logger.Messages, Has.None.Contain("MyRealPassword2026"));
    }

    [Test]
    public void InvalidInput_IsNotEchoedIntoLogs()
    {
        // A CR/LF payload could forge fake log lines if it were written to the log (log injection).
        _service.LoginUser("alice\r\nINFO User admin logged in", "x");

        Assert.That(_logger.Messages, Has.None.Contain("admin logged in"));
    }

    // ---------- A10 Exceptional conditions: fail closed ----------

    [Test]
    public void DatabaseFailure_FailsClosedAndIsLogged()
    {
        Execute("DROP TABLE Users");

        Assert.Multiple(() =>
        {
            Assert.That(() => _service.LoginUser("alice", AlicePassword), Throws.Nothing);
            Assert.That(_service.LoginUser("alice", AlicePassword), Is.False);
            Assert.That(_service.RegisterUser("dave", "dave@example.com", AlicePassword), Is.False);
            Assert.That(_service.GetUserByUsername("alice"), Is.Null);
            Assert.That(_service.SearchUsers("alice"), Is.Empty);
            Assert.That(_logger.Entries, Has.Some.Matches<(LogLevel Level, string Message)>(e => e.Level == LogLevel.Error));
        });
    }

    [TestCase("not-a-hash")]
    [TestCase("$argon2id$v=19$m=19456,t=2,p=1$!!!notbase64!!!$AAAAAAAAAAAAAAAAAAAAAA")]
    [TestCase("$argon2id$v=19$m=99999999,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAA")] // ~100 GB of memory
    [TestCase("$argon2id$v=19$m=19456,t=999999,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAA")] // would hang
    public void TamperedPasswordHash_FailsClosed(string tamperedHash)
    {
        Execute("UPDATE Users SET PasswordHash = @Hash WHERE Username = @Username",
            ("@Hash", tamperedHash), ("@Username", "alice"));

        Assert.That(() => _service.LoginUser("alice", AlicePassword), Throws.Nothing);
        Assert.That(_service.LoginUser("alice", AlicePassword), Is.False);
    }

    /// <summary>Captures log output so tests can check what is (and isn't) logged.</summary>
    private sealed class ListLogger : ILogger
    {
        public List<(LogLevel Level, string Message)> Entries { get; } = [];
        public IEnumerable<string> Messages => Entries.Select(e => e.Message);

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter) => Entries.Add((logLevel, formatter(state, exception)));
    }
}
