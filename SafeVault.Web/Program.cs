using System.Security.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using SafeVault.Services;
using SafeVault.Web.Data;
using SafeVault.Web.Endpoints;
using SafeVault.Web.Security;
using SafeVault.Web.Validation;

var builder = WebApplication.CreateBuilder(args);

// ---------- Database (ASP.NET Identity tables, via EF Core) ----------
builder.Services.AddDbContext<ApplicationDbContext>((services, options) =>
    options.UseSqlite(services.GetRequiredService<IConfiguration>().GetConnectionString("Identity")
        ?? throw new InvalidOperationException("Connection string 'Identity' is not configured.")));

// ---------- ASP.NET Identity ----------
// Registered before AddIdentity, which only adds its defaults when none exist (TryAdd):
// Argon2id replaces the default PBKDF2 hasher, and the SafeVault length-based policy
// replaces the default composition rules (digit / upper / symbol).
builder.Services.AddOptions<PasswordHashingOptions>()
    .Bind(builder.Configuration.GetSection(PasswordHashingOptions.SectionName))
    .Validate(o => o.IsValid(),
        "PasswordHashing must define CurrentPepperId and a base64 pepper of at least 256 bits for it. " +
        "For development run: dotnet user-secrets set PasswordHashing:CurrentPepperId 1 --project SafeVault.Web " +
        "and dotnet user-secrets set PasswordHashing:Peppers:1 <key> --project SafeVault.Web")
    .ValidateOnStart(); // refuse to start rather than silently store unpeppered hashes
builder.Services.AddSingleton<IPasswordHasher<IdentityUser>, Argon2PasswordHasher<IdentityUser>>();
builder.Services.AddScoped<IPasswordValidator<IdentityUser>, SafeVaultPasswordValidator>();

builder.Services
    .AddIdentity<IdentityUser, IdentityRole>(options =>
    {
        options.Lockout.MaxFailedAccessAttempts = UserService.MaxFailedAttempts; // 5
        options.Lockout.DefaultLockoutTimeSpan = UserService.LockoutDuration;    // 15 minutes
        options.Lockout.AllowedForNewUsers = true;

        options.User.RequireUniqueEmail = true;
        options.User.AllowedUserNameCharacters = string.Empty; // SafeVaultUserValidator applies the allow-list

        // No email sender is configured in this course project. In production, set this to true
        // and send confirmation emails so accounts can't be registered with someone else's address.
        options.SignIn.RequireConfirmedAccount = false;
    })
    .AddEntityFrameworkStores<ApplicationDbContext>()
    .AddDefaultTokenProviders()
    .AddUserValidator<SafeVaultUserValidator>();

builder.Services.ConfigureApplicationCookie(options =>
{
    options.Cookie.Name = "SafeVault.Auth";
    options.Cookie.HttpOnly = true;                          // not readable by JavaScript, so XSS can't steal it
    options.Cookie.SecurePolicy = CookieSecurePolicy.Always; // only sent over HTTPS
    options.Cookie.SameSite = SameSiteMode.Strict;           // not sent on cross-site requests (CSRF)
    options.ExpireTimeSpan = TimeSpan.FromMinutes(30);
    options.SlidingExpiration = true;
    options.LoginPath = "/Account/Login";
    options.LogoutPath = "/Account/Logout";
    options.AccessDeniedPath = "/Account/AccessDenied";
});

// Re-check the user's security stamp every 5 minutes, so a password change or an admin
// lock ends existing sessions quickly instead of after the default 30 minutes.
builder.Services.Configure<SecurityStampValidatorOptions>(o => o.ValidationInterval = TimeSpan.FromMinutes(5));

// ---------- JWT bearer tokens (for the API) ----------
builder.Services.AddOptions<JwtOptions>()
    .Bind(builder.Configuration.GetSection(JwtOptions.SectionName))
    .Validate(o => o.TryGetSigningKey(out _),
        "Jwt:SigningKey must be a base64-encoded key of at least 256 bits. " +
        "For development run: dotnet user-secrets set Jwt:SigningKey <key> --project SafeVault.Web")
    .Validate(o => !string.IsNullOrWhiteSpace(o.Issuer) && !string.IsNullOrWhiteSpace(o.Audience),
        "Jwt:Issuer and Jwt:Audience must be configured.")
    .Validate(o => o.LifetimeMinutes is > 0 and <= JwtOptions.MaxAccessTokenMinutes,
        "Jwt:LifetimeMinutes must be between 1 and 15: access tokens must be short-lived; use refresh tokens for longer sessions.")
    .Validate(o => o.RefreshTokenLifetimeDays is > 0 and <= 30, "Jwt:RefreshTokenLifetimeDays must be between 1 and 30.")
    .Validate(o => o.RefreshTokenAbsoluteLifetimeDays >= o.RefreshTokenLifetimeDays && o.RefreshTokenAbsoluteLifetimeDays <= 90,
        "Jwt:RefreshTokenAbsoluteLifetimeDays must be at least RefreshTokenLifetimeDays and at most 90.")
    .ValidateOnStart(); // fail fast at startup rather than on the first login

builder.Services.AddAuthentication().AddJwtBearer(); // the cookie stays the default scheme for pages
builder.Services.AddOptions<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme)
    .Configure<IOptions<JwtOptions>>((bearer, jwt) =>
    {
        bearer.MapInboundClaims = false; // keep "sub", "name", "role" as-is instead of long XML claim URIs
        bearer.TokenValidationParameters = TokenService.CreateValidationParameters(jwt.Value);
    });

builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddSingleton<TokenService>();
// Structured security event log, plus central logging of every authorization decision.
builder.Services.AddHttpContextAccessor();
builder.Services.AddSingleton<SecurityEventLogger>();
builder.Services.AddSingleton<Microsoft.AspNetCore.Authorization.IAuthorizationMiddlewareResultHandler, AuditingAuthorizationResultHandler>();

builder.Services.AddScoped<CredentialService>();
builder.Services.AddScoped<RefreshTokenService>();
builder.Services.AddScoped<VaultService>();
builder.Services.AddScoped<UserRoleService>();

// ---------- Authorization policies (see Security/AuthorizationSetup.cs) ----------
builder.Services.AddSafeVaultAuthorization();

// ---------- Per-IP rate limit on credential submissions (see Security/AuthRateLimiting.cs) ----------
builder.Services.AddAuthRateLimiting(builder.Configuration);

// ---------- API input validation ----------

// Validates minimal-API request bodies against their [Required] / [StringLength] / custom
// attributes before the handler runs, answering 400 with the failing fields.
builder.Services.AddValidation();

// Strict JSON: the request must have exactly the expected shape.
builder.Services.ConfigureHttpJsonOptions(options =>
{
    // {"username": ..., "password": ..., "role": "Admin"} → 400, instead of silently ignoring "role".
    options.SerializerOptions.UnmappedMemberHandling = System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow;
    // {"username": "alice", "username": "root"} → 400. Different parsers (proxy, WAF, app) can
    // disagree about which duplicate wins, which attackers use to smuggle values past checks.
    options.SerializerOptions.AllowDuplicateProperties = false;
    // Output: escape < > & ' " (as < etc.) in every JSON response. ASP.NET Core's default
    // leaves them raw, which is only safe until a client drops the JSON into HTML or an inline script.
    options.SerializerOptions.Encoder = System.Text.Encodings.Web.JavaScriptEncoder.Default;
});

builder.Services.AddRazorPages(options =>
{
    // Defence in depth: everything under /Pages/Admin needs the Admin role, even if a
    // future page in that folder forgets its [Authorize] attribute.
    options.Conventions.AuthorizeFolder("/Admin", Policies.RequireAdmin);
});

// ---------- HTTPS everywhere (OWASP A04 Cryptographic Failures) ----------

// Only TLS 1.2 and 1.3. TLS 1.0/1.1 have known weaknesses and are deprecated (RFC 8996).
builder.WebHost.ConfigureKestrel(kestrel =>
    kestrel.ConfigureHttpsDefaults(https => https.SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13));

// HSTS tells browsers to use HTTPS for this site for a year, even if the user types http://
// or follows an http:// link, so the very first request can't be intercepted (SSL stripping).
builder.Services.AddHsts(options =>
{
    options.MaxAge = TimeSpan.FromDays(365);
    options.IncludeSubDomains = true; // an http:// subdomain could otherwise be used to plant cookies
    options.Preload = false;          // opt in deliberately: preload lists are hard to leave
});

// Pages: HTTP is redirected to HTTPS. 308 is permanent and keeps the method (a POST stays a POST);
// browsers cache it, so development uses the temporary 307 to keep localhost flexible.
builder.Services.AddHttpsRedirection(options =>
    options.RedirectStatusCode = builder.Environment.IsDevelopment()
        ? StatusCodes.Status307TemporaryRedirect
        : StatusCodes.Status308PermanentRedirect);

// Every cookie the app sets (auth, antiforgery, TempData) is Secure-only and HttpOnly,
// not just the ones that were configured individually.
builder.Services.Configure<CookiePolicyOptions>(options =>
{
    options.Secure = CookieSecurePolicy.Always;
    options.HttpOnly = Microsoft.AspNetCore.CookiePolicy.HttpOnlyPolicy.Always;
    options.MinimumSameSitePolicy = SameSiteMode.Lax;
});

var app = builder.Build();

// Create or upgrade the Identity schema, then make sure the roles (and optional first admin) exist.
using (var scope = app.Services.CreateScope())
    scope.ServiceProvider.GetRequiredService<ApplicationDbContext>().Database.Migrate();
await RoleSeeder.SeedAsync(app.Services);

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error"); // generic error page, no stack traces
    app.UseHsts();                     // not in development, so browsers don't pin HTTPS for localhost
}

// The API refuses plain HTTP instead of redirecting. Redirecting only helps browsers: an API
// client would resend its password or bearer token over HTTPS, but it has already crossed the
// network unencrypted. A hard error makes the misconfigured client fail visibly instead.
app.Use(async (context, next) =>
{
    if (!context.Request.IsHttps && context.Request.Path.StartsWithSegments("/api"))
    {
        context.RequestServices.GetRequiredService<SecurityEventLogger>().InsecureRequestRejected(context.Request.Path);
        await Results.Problem(
                statusCode: StatusCodes.Status400BadRequest,
                title: "HTTPS is required.",
                detail: "This API only accepts requests over HTTPS. Credentials sent over HTTP should be considered exposed.")
            .ExecuteAsync(context);
        return;
    }
    await next();
});

app.UseHttpsRedirection();
app.UseCookiePolicy();

// API request bodies are tiny (a username and password, or a token). Refuse anything over
// 16 KB before it is read, instead of Kestrel's 30 MB default, so oversized or padded
// payloads never reach the JSON parser.
const long MaxApiBodyBytes = 16 * 1024;
app.Use(async (context, next) =>
{
    if (context.Request.Path.StartsWithSegments("/api"))
    {
        if (context.Request.ContentLength > MaxApiBodyBytes)
        {
            await Results.Problem(statusCode: StatusCodes.Status413PayloadTooLarge, title: "Request body too large.")
                .ExecuteAsync(context);
            return;
        }

        // Also caps bodies sent without a Content-Length (chunked), enforced by Kestrel while reading.
        if (context.Features.Get<Microsoft.AspNetCore.Http.Features.IHttpMaxRequestBodySizeFeature>() is { IsReadOnly: false } limit)
            limit.MaxRequestBodySize = MaxApiBodyBytes;
    }
    await next();
});

// Security headers (OWASP A02 Security Misconfiguration).
app.Use(async (context, next) =>
{
    var headers = context.Response.Headers;
    headers.ContentSecurityPolicy =
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; object-src 'none'; " +
        "base-uri 'self'; form-action 'self'; frame-ancestors 'none'; " +
        "upgrade-insecure-requests"; // browsers fetch any stray http:// sub-resource over https://
    headers.XContentTypeOptions = "nosniff";
    headers.XFrameOptions = "DENY";
    headers["Referrer-Policy"] = "no-referrer";
    await next();
});

app.UseRouting();

// API requests that matched no endpoint (unknown path, or a route constraint like {id:guid}
// rejected the value) get 404, and wrong-method / wrong-content-type requests get the
// framework's 405 / 415, instead of falling through to the deny-by-default page policy,
// which would redirect an API client to the HTML login page.
app.Use(async (context, next) =>
{
    if (context.Request.Path.StartsWithSegments("/api") && context.GetEndpoint() is not RouteEndpoint)
    {
        if (context.GetEndpoint() is { RequestDelegate: { } frameworkStatus })
            await frameworkStatus(context); // the routing system's own 405 / 415 response, which holds no data
        else
            await Results.Problem(statusCode: StatusCodes.Status404NotFound, title: "Not found.").ExecuteAsync(context);
        return;
    }
    await next();
});

app.UseRateLimiter();
app.UseAuthentication();

// Pages and API responses for signed-in users must not be stored by the browser or proxies,
// or the Back button / a shared computer could show vault data after logout.
// Responses that set their own policy (e.g. fingerprinted static files) are left alone.
app.Use(async (context, next) =>
{
    context.Response.OnStarting(() =>
    {
        if (context.User.Identity?.IsAuthenticated == true && !context.Response.Headers.ContainsKey("Cache-Control"))
        {
            context.Response.Headers.CacheControl = "no-store";
            context.Response.Headers.Pragma = "no-cache";
        }
        return Task.CompletedTask;
    });
    await next();
});

app.UseAuthorization();

app.MapStaticAssets().AllowAnonymous(); // CSS must load on the login page, despite the fallback policy
app.MapRazorPages().WithStaticAssets();
app.MapAuthEndpoints();
app.MapUserEndpoints();
app.MapVaultEndpoints();
app.MapAdminEndpoints();

app.Run();

public partial class Program; // lets the integration tests host the app with WebApplicationFactory
