using System.Threading.RateLimiting;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.Options;

namespace SafeVault.Web.Security;

/// <summary>Limits for the "auth" rate-limiting policy, bound from configuration section RateLimiting:Auth.</summary>
public sealed class AuthRateLimitOptions
{
    public const string SectionName = "RateLimiting:Auth";
    public const string PolicyName = "auth";

    /// <summary>Credential submissions (login, registration, token) allowed per client IP per window.</summary>
    public int PermitLimit { get; set; } = 10;

    public int WindowSeconds { get; set; } = 60;
}

/// <summary>
/// Per-IP rate limiting for everything that accepts a password (OWASP A07).
/// Account lockout stops guessing one account's password; this stops one client trying a
/// common password against many accounts (password spraying) or replaying leaked
/// username/password lists (credential stuffing).
/// </summary>
public static class AuthRateLimiting
{
    public static IServiceCollection AddAuthRateLimiting(this IServiceCollection services, IConfiguration configuration)
    {
        services.AddOptions<AuthRateLimitOptions>()
            .Bind(configuration.GetSection(AuthRateLimitOptions.SectionName))
            .Validate(o => o.PermitLimit > 0 && o.WindowSeconds > 0, "RateLimiting:Auth values must be positive.")
            .ValidateOnStart();

        services.AddRateLimiter(options =>
        {
            options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            options.OnRejected = (context, _) =>
            {
                if (context.Lease.TryGetMetadata(MetadataName.RetryAfter, out var retryAfter))
                    context.HttpContext.Response.Headers.RetryAfter = ((int)Math.Ceiling(retryAfter.TotalSeconds)).ToString();

                context.HttpContext.RequestServices.GetRequiredService<SecurityEventLogger>()
                    .RateLimited(context.HttpContext.Request.Path);
                return ValueTask.CompletedTask;
            };

            options.AddPolicy(AuthRateLimitOptions.PolicyName, httpContext =>
            {
                // Only submissions count. Loading the login form is free.
                if (HttpMethods.IsGet(httpContext.Request.Method) || HttpMethods.IsHead(httpContext.Request.Method))
                    return RateLimitPartition.GetNoLimiter("read");

                var limits = httpContext.RequestServices.GetRequiredService<IOptions<AuthRateLimitOptions>>().Value;

                // One bucket per client IP, shared by login, registration and token requests.
                // Behind a reverse proxy, configure ForwardedHeaders so this is the real client IP.
                string clientIp = httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
                return RateLimitPartition.GetFixedWindowLimiter(clientIp, _ => new FixedWindowRateLimiterOptions
                {
                    PermitLimit = limits.PermitLimit,
                    Window = TimeSpan.FromSeconds(limits.WindowSeconds),
                    QueueLimit = 0,
                });
            });
        });

        return services;
    }
}
