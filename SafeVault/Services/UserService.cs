using System.Data;
using System.Data.Common;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using SafeVault.Helpers;
using SafeVault.Models;

namespace SafeVault.Services;

/// <summary>
/// Registers, authenticates and looks up users, following the OWASP Top 10 (2025):
/// <list type="bullet">
/// <item>A05 Injection: every query is parameterized with typed parameters.</item>
/// <item>A07 Authentication Failures: account lockout, length-based password policy,
///   generic failures and uniform timing so attackers can't enumerate accounts.</item>
/// <item>A04 Cryptographic Failures: salted PBKDF2 hashes; SQL Server traffic must be encrypted.</item>
/// <item>A09 Logging &amp; Alerting Failures: security events are logged; secrets never are.</item>
/// <item>A10 Mishandling of Exceptional Conditions: database errors fail closed and are
///   logged, never surfaced to the caller.</item>
/// <item>A01 Broken Access Control: search returns only non-sensitive fields.</item>
/// </list>
/// </summary>
public class UserService
{
    public const int MaxFailedAttempts = 5;
    public static readonly TimeSpan LockoutDuration = TimeSpan.FromMinutes(15);
    public const int MinSearchLength = 3;
    public const int MaxSearchResults = 50;

    // Verified against when the account doesn't exist or is locked, so every failure path
    // costs the same time and timing can't reveal which usernames exist.
    private static readonly string DummyHash = PasswordHasher.Hash("dummy-password-for-timing");

    private readonly Func<DbConnection> _connectionFactory;
    private readonly ILogger _logger;
    private readonly TimeProvider _time;

    /// <summary>Production constructor: connects to SQL Server with encryption enforced.</summary>
    public UserService(string connectionString, ILogger<UserService>? logger = null, TimeProvider? timeProvider = null)
        : this(CreateSqlServerFactory(connectionString), logger, timeProvider) { }

    /// <summary>Accepts any ADO.NET provider (used by the tests with SQLite).</summary>
    public UserService(Func<DbConnection> connectionFactory, ILogger? logger = null, TimeProvider? timeProvider = null)
    {
        _connectionFactory = connectionFactory;
        _logger = logger ?? NullLogger.Instance;
        _time = timeProvider ?? TimeProvider.System;
    }

    public bool RegisterUser(string username, string email, string password)
    {
        string? cleanEmail = InputSanitizer.SanitizeEmail(email);
        if (!IsValidUsername(username) || cleanEmail is null || !PasswordPolicy.IsAcceptable(password, username))
        {
            _logger.LogInformation("Registration rejected: input failed validation");
            return false;
        }

        string passwordHash = PasswordHasher.Hash(password);
        try
        {
            using var connection = _connectionFactory();
            connection.Open();

            using (var check = connection.CreateCommand())
            {
                check.CommandText = "SELECT COUNT(1) FROM Users WHERE Username = @Username";
                AddString(check, "@Username", username);
                if (Convert.ToInt64(check.ExecuteScalar()) > 0)
                {
                    _logger.LogInformation("Registration rejected: username {Username} already exists", username);
                    return false;
                }
            }

            using var insert = connection.CreateCommand();
            insert.CommandText = """
                INSERT INTO Users (Username, Email, PasswordHash, FailedLoginCount, LockoutEndUtc)
                VALUES (@Username, @Email, @PasswordHash, 0, NULL)
                """;
            AddString(insert, "@Username", username);
            AddString(insert, "@Email", cleanEmail);
            AddString(insert, "@PasswordHash", passwordHash, size: 256);
            insert.ExecuteNonQuery();

            _logger.LogInformation("User {Username} registered", username);
            return true;
        }
        catch (DbException ex) // includes a UNIQUE violation if two registrations race
        {
            _logger.LogError(ex, "Registration failed due to a database error");
            return false;
        }
    }

    /// <summary>
    /// Returns true only for valid credentials on an unlocked account. Every failure
    /// (unknown user, wrong password, locked out, database error) returns the same false,
    /// so callers show one generic "invalid username or password" message.
    /// </summary>
    public bool LoginUser(string username, string password)
    {
        if (!IsValidUsername(username) || string.IsNullOrEmpty(password) || password.Length > PasswordPolicy.MaxLength)
        {
            _logger.LogWarning("Login rejected: input failed validation");
            return false;
        }

        try
        {
            using var connection = _connectionFactory();
            connection.Open();

            var account = FindAccount(connection, username);
            var now = _time.GetUtcNow().UtcDateTime;

            if (account is null)
            {
                PasswordHasher.Verify(password, DummyHash);
                // Not logged: a password typed into the username box would end up in the log.
                _logger.LogWarning("Failed login for an unknown username");
                return false;
            }

            if (account.LockoutEndUtc > now)
            {
                PasswordHasher.Verify(password, DummyHash);
                _logger.LogWarning("Login attempt for locked-out user {Username}", username);
                return false;
            }

            if (!PasswordHasher.Verify(password, account.PasswordHash))
            {
                RecordFailedLogin(connection, account.UserId, now + LockoutDuration);
                if (account.FailedLoginCount + 1 >= MaxFailedAttempts)
                    _logger.LogWarning("User {Username} locked out after {Attempts} failed logins", username, MaxFailedAttempts);
                else
                    _logger.LogWarning("Failed login for {Username} (wrong password)", username);
                return false;
            }

            ResetFailedLogins(connection, account.UserId);
            _logger.LogInformation("User {Username} logged in", username);
            return true;
        }
        catch (DbException ex)
        {
            _logger.LogError(ex, "Login failed due to a database error");
            return false;
        }
    }

    /// <summary>
    /// Fetches one user by exact username, or null if not found, invalid, or on error.
    /// </summary>
    public User? GetUserByUsername(string username)
    {
        if (!IsValidUsername(username))
            return null;

        try
        {
            using var connection = _connectionFactory();
            using var command = connection.CreateCommand();
            // @Username is a placeholder: the value travels separately from the SQL text,
            // so input like "' OR '1'='1" is compared as a literal string, never executed.
            command.CommandText = "SELECT UserID, Username, Email FROM Users WHERE Username = @Username";
            AddString(command, "@Username", username);

            connection.Open();
            using var reader = command.ExecuteReader();
            return reader.Read()
                ? new User(Convert.ToInt32(reader["UserID"]), (string)reader["Username"], (string)reader["Email"])
                : null;
        }
        catch (DbException ex)
        {
            _logger.LogError(ex, "User lookup failed due to a database error");
            return null;
        }
    }

    /// <summary>
    /// Finds users whose username contains <paramref name="searchTerm"/>. Requires at least
    /// <see cref="MinSearchLength"/> characters and returns at most <see cref="MaxSearchResults"/>,
    /// so the search can't be used to list every account.
    /// </summary>
    public IReadOnlyList<UserSummary> SearchUsers(string searchTerm)
    {
        if (searchTerm is null || searchTerm.Length < MinSearchLength || !IsValidUsername(searchTerm))
            return [];

        try
        {
            using var connection = _connectionFactory();
            using var command = connection.CreateCommand();
            // The search term is a parameter (no SQL injection) AND its LIKE wildcards are escaped
            // (no "LIKE injection"). The query is safe by itself, not only because the username
            // allow-list happens to exclude % and _.
            // Fixed SQL text only (no interpolation, no concatenation); ESCAPE '\' matches SqlLikeHelper.
            command.CommandText =
                @"SELECT UserID, Username FROM Users WHERE Username LIKE @Pattern ESCAPE '\' ORDER BY Username";
            AddString(command, "@Pattern", SqlLikeHelper.Contains(searchTerm), size: InputSanitizer.MaxFieldLength * 2 + 2);

            connection.Open();
            using var reader = command.ExecuteReader();
            var users = new List<UserSummary>();
            while (users.Count < MaxSearchResults && reader.Read())
                users.Add(new UserSummary(Convert.ToInt32(reader["UserID"]), (string)reader["Username"]));
            return users;
        }
        catch (DbException ex)
        {
            _logger.LogError(ex, "User search failed due to a database error");
            return [];
        }
    }

    private sealed record Account(int UserId, string PasswordHash, int FailedLoginCount, DateTime? LockoutEndUtc);

    private static Account? FindAccount(DbConnection connection, string username)
    {
        using var command = connection.CreateCommand();
        command.CommandText =
            "SELECT UserID, PasswordHash, FailedLoginCount, LockoutEndUtc FROM Users WHERE Username = @Username";
        AddString(command, "@Username", username);

        using var reader = command.ExecuteReader();
        if (!reader.Read())
            return null;

        int lockoutOrdinal = reader.GetOrdinal("LockoutEndUtc");
        return new Account(
            Convert.ToInt32(reader["UserID"]),
            (string)reader["PasswordHash"],
            Convert.ToInt32(reader["FailedLoginCount"]),
            reader.IsDBNull(lockoutOrdinal)
                ? null
                : DateTime.SpecifyKind(reader.GetDateTime(lockoutOrdinal), DateTimeKind.Utc));
    }

    /// <summary>
    /// Increments the failure counter in a single atomic UPDATE; on reaching the limit the
    /// account is locked until <paramref name="lockoutEndUtc"/> and the counter starts over.
    /// </summary>
    private static void RecordFailedLogin(DbConnection connection, int userId, DateTime lockoutEndUtc)
    {
        using var command = connection.CreateCommand();
        command.CommandText = """
            UPDATE Users SET
                LockoutEndUtc    = CASE WHEN FailedLoginCount + 1 >= @MaxAttempts THEN @LockoutEnd ELSE LockoutEndUtc END,
                FailedLoginCount = CASE WHEN FailedLoginCount + 1 >= @MaxAttempts THEN 0 ELSE FailedLoginCount + 1 END
            WHERE UserID = @UserId
            """;
        AddParameter(command, "@MaxAttempts", DbType.Int32, MaxFailedAttempts);
        AddParameter(command, "@LockoutEnd", DbType.DateTime, lockoutEndUtc);
        AddParameter(command, "@UserId", DbType.Int32, userId);
        command.ExecuteNonQuery();
    }

    private static void ResetFailedLogins(DbConnection connection, int userId)
    {
        using var command = connection.CreateCommand();
        command.CommandText = "UPDATE Users SET FailedLoginCount = 0, LockoutEndUtc = NULL WHERE UserID = @UserId";
        AddParameter(command, "@UserId", DbType.Int32, userId);
        command.ExecuteNonQuery();
    }

    private static bool IsValidUsername(string? username) =>
        username?.Length <= InputSanitizer.MaxFieldLength && ValidationHelpers.IsValidInput(username);

    /// <summary>
    /// Requires an encrypted connection to SQL Server and stops the password being readable
    /// back from the connection object (OWASP A02 / A04).
    /// </summary>
    private static Func<DbConnection> CreateSqlServerFactory(string connectionString)
    {
        var builder = new SqlConnectionStringBuilder(connectionString) { PersistSecurityInfo = false };
        if (builder.Encrypt.Equals(SqlConnectionEncryptOption.Optional))
            builder.Encrypt = SqlConnectionEncryptOption.Mandatory;

        string secured = builder.ConnectionString;
        return () => new SqlConnection(secured);
    }

    private static void AddString(DbCommand command, string name, string value, int size = InputSanitizer.MaxFieldLength) =>
        AddParameter(command, name, DbType.String, value, size);

    /// <summary>
    /// Adds an explicitly typed parameter. Preferred over AddWithValue, which guesses the
    /// type and can cause implicit conversions and poor query-plan reuse on SQL Server.
    /// </summary>
    private static void AddParameter(DbCommand command, string name, DbType type, object value, int? size = null)
    {
        var parameter = command.CreateParameter();
        parameter.ParameterName = name;
        parameter.DbType = type;
        if (size is int s)
            parameter.Size = s;
        parameter.Value = value;
        command.Parameters.Add(parameter);
    }
}
