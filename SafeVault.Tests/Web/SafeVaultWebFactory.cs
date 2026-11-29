using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using NUnit.Framework;
using SafeVault.Web.Security;

namespace SafeVault.Tests.Web;

/// <summary>
/// Hosts the real SafeVault.Web app in memory, backed by a private in-memory SQLite database
/// and a random JWT signing key, so tests exercise the full HTTP pipeline.
/// </summary>
public sealed partial class SafeVaultWebFactory : WebApplicationFactory<Program>
{
    private readonly string _connectionString = $"Data Source=SafeVaultWeb_{Guid.NewGuid():N};Mode=Memory;Cache=Shared";
    private readonly SqliteConnection _keepAlive; // the in-memory database lives while this is open
    private readonly Dictionary<string, string?> _settings;

    public SafeVaultWebFactory(string? signingKey = null, IDictionary<string, string?>? settings = null)
    {
        _settings = new Dictionary<string, string?>(settings ?? new Dictionary<string, string?>())
        {
            ["ConnectionStrings:Identity"] = _connectionString,
            ["Jwt:SigningKey"] = signingKey ?? Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
        };
        // Every test client shares one (missing) IP, so the default 10/minute would trip the suite.
        // Tests that exercise rate limiting pass their own, low limit.
        _settings.TryAdd("RateLimiting:Auth:PermitLimit", "1000000");
        // The in-memory test server has no real HTTPS port to discover, so state it (as the
        // ASPNETCORE_HTTPS_PORT variable would in production) for the HTTP→HTTPS redirect.
        _settings.TryAdd("https_port", "443");
        // HSTS is never sent for "localhost" (by design), so tests also use a real-looking host name.
        _settings.TryAdd("AllowedHosts", $"localhost;{PublicHost}");
        _settings.TryAdd("PasswordHashing:CurrentPepperId", "1");
        _settings.TryAdd("PasswordHashing:Peppers:1", Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)));
        _keepAlive = new SqliteConnection(_connectionString);
        _keepAlive.Open();
    }

    private readonly ConcurrentQueue<CapturedLog> _logs = new();

    /// <summary>Every log message the app wrote ("Level: message"), so tests can check what is (and isn't) logged.</summary>
    public IReadOnlyCollection<string> Logs => _logs.Select(l => $"{l.Level}: {l.Message}").ToList();

    /// <summary>Structured view of every log entry: category, event ID and named fields.</summary>
    public IReadOnlyCollection<CapturedLog> LogEntries => _logs.ToList();

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Testing");
        builder.ConfigureAppConfiguration((_, config) => config.AddInMemoryCollection(_settings));
        builder.ConfigureLogging(logging => logging.AddProvider(new CapturingLoggerProvider(_logs)));
    }

    public sealed record CapturedLog(LogLevel Level, string Category, EventId EventId, string Message,
        IReadOnlyDictionary<string, string?> Fields)
    {
        public string? this[string field] => Fields.GetValueOrDefault(field);
    }

    private sealed class CapturingLoggerProvider(ConcurrentQueue<CapturedLog> sink) : ILoggerProvider
    {
        public ILogger CreateLogger(string categoryName) => new CapturingLogger(categoryName, sink);
        public void Dispose() { }
    }

    private sealed class CapturingLogger(string category, ConcurrentQueue<CapturedLog> sink) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            var fields = state is IEnumerable<KeyValuePair<string, object?>> pairs
                ? pairs.Where(p => p.Key != "{OriginalFormat}").ToDictionary(p => p.Key, p => p.Value?.ToString())
                : new Dictionary<string, string?>();
            sink.Enqueue(new CapturedLog(logLevel, category, eventId, formatter(state, exception), fields));
        }
    }

    public async Task<IList<string>> GetRolesAsync(string username)
    {
        using var scope = Services.CreateScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<IdentityUser>>();
        return await users.GetRolesAsync((await users.FindByNameAsync(username))!);
    }

    /// <summary>Changes account state directly, the way another admin session would.</summary>
    public async Task UseUserManagerAsync(Func<UserManager<IdentityUser>, Task> action)
    {
        using var scope = Services.CreateScope();
        await action(scope.ServiceProvider.GetRequiredService<UserManager<IdentityUser>>());
    }

    /// <summary>Reads or changes the database directly, e.g. to simulate time passing.</summary>
    public async Task UseDbAsync(Func<SafeVault.Web.Data.ApplicationDbContext, Task> action)
    {
        using var scope = Services.CreateScope();
        await action(scope.ServiceProvider.GetRequiredService<SafeVault.Web.Data.ApplicationDbContext>());
    }

    public async Task<bool> RoleExistsAsync(string role)
    {
        using var scope = Services.CreateScope();
        return await scope.ServiceProvider.GetRequiredService<RoleManager<IdentityRole>>().RoleExistsAsync(role);
    }

    /// <summary>HTTPS client (the auth cookie is Secure-only) that keeps cookies and doesn't follow redirects.</summary>
    public const string PublicHost = "safevault.example";

    public HttpClient CreateBrowser(bool handleCookies = true, string baseAddress = "https://localhost") =>
        CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri(baseAddress),
            AllowAutoRedirect = false,
            HandleCookies = handleCookies,
        });

    public JwtOptions JwtOptions => Services.GetRequiredService<IOptions<JwtOptions>>().Value;

    public async Task<IdentityUser> CreateUserAsync(string username, string password, params string[] roles)
    {
        using var scope = Services.CreateScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<IdentityUser>>();
        var roleManager = scope.ServiceProvider.GetRequiredService<RoleManager<IdentityRole>>();

        var user = new IdentityUser { UserName = username, Email = $"{username.ToLowerInvariant()}@example.com" };
        var result = await users.CreateAsync(user, password);
        Assert.That(result.Succeeded, Is.True, string.Join("; ", result.Errors.Select(e => e.Description)));

        foreach (var role in roles)
        {
            if (!await roleManager.RoleExistsAsync(role))
                await roleManager.CreateAsync(new IdentityRole(role));
            await users.AddToRoleAsync(user, role);
        }
        return user;
    }

    public async Task<IdentityUser?> FindUserAsync(string username)
    {
        using var scope = Services.CreateScope();
        return await scope.ServiceProvider.GetRequiredService<UserManager<IdentityUser>>().FindByNameAsync(username);
    }

    /// <summary>
    /// Submits a Razor Pages form like a browser: GETs the page to obtain the antiforgery
    /// token and cookie, then POSTs the fields with the token.
    /// </summary>
    public static async Task<HttpResponseMessage> PostFormAsync(
        HttpClient client, string path, IDictionary<string, string> fields, bool includeAntiforgeryToken = true,
        string? tokenFrom = null)
    {
        var form = new Dictionary<string, string>(fields);
        if (includeAntiforgeryToken)
        {
            string html = await client.GetStringAsync(tokenFrom ?? path);
            var match = AntiforgeryField().Match(html);
            Assert.That(match.Success, Is.True, $"No antiforgery token on {tokenFrom ?? path}");
            form["__RequestVerificationToken"] = match.Groups[1].Value;
        }
        return await client.PostAsync(path, new FormUrlEncodedContent(form));
    }

    public static Task<HttpResponseMessage> LoginAsync(HttpClient client, string username, string password, string path = "/Account/Login") =>
        PostFormAsync(client, path, new Dictionary<string, string>
        {
            ["Input.Username"] = username,
            ["Input.Password"] = password,
        });

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        if (disposing)
            _keepAlive.Dispose();
    }

    [GeneratedRegex(@"name=""__RequestVerificationToken"" type=""hidden"" value=""([^""]+)""")]
    private static partial Regex AntiforgeryField();
}
