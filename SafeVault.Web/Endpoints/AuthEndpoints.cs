using System.ComponentModel.DataAnnotations;
using System.Security.Claims;
using Microsoft.AspNetCore.Identity;
using Microsoft.IdentityModel.JsonWebTokens;
using SafeVault.Helpers;
using SafeVault.Web.Security;
using SafeVault.Web.Validation;

namespace SafeVault.Web.Endpoints;

/// <summary>
/// JSON API for token-based authentication:
/// <list type="bullet">
/// <item>POST /api/auth/token: username + password → short-lived access token + refresh token</item>
/// <item>POST /api/auth/refresh: refresh token → new access token + new refresh token (rotation)</item>
/// <item>POST /api/auth/revoke: refresh token → revoked (API logout)</item>
/// <item>GET /api/auth/me: requires the access token</item>
/// </list>
/// </summary>
public static class AuthEndpoints
{
    // Request bodies are validated declaratively before the handler runs (AddValidation in
    // Program.cs): a request that breaks these rules gets a 400 listing the fields, and never
    // reaches the credential or token logic. Unknown and duplicate JSON properties are rejected too.

    public sealed class TokenRequest
    {
        [Required, SafeUsername]
        public string? Username { get; init; }

        [Required, StringLength(PasswordPolicy.MaxLength)] // any characters allowed: passwords are only hashed
        public string? Password { get; init; }
    }

    public sealed class RefreshRequest
    {
        [Required, RefreshTokenFormat]
        public string? RefreshToken { get; init; }
    }

    public sealed record TokenResponse(string AccessToken, string TokenType, int ExpiresIn, string RefreshToken, int RefreshTokenExpiresIn);

    /// <summary>Same message for every refresh failure, so callers learn nothing about why.</summary>
    public const string InvalidRefreshToken = "Invalid or expired refresh token.";

    public static IEndpointRouteBuilder MapAuthEndpoints(this IEndpointRouteBuilder app)
    {
        var group = app.MapGroup("/api/auth");

        // Possession of the password or refresh token is the credential, so these are anonymous;
        // all share the per-IP rate limit for credential submissions.
        group.MapPost("/token", IssueTokenAsync).AllowAnonymous().RequireRateLimiting(AuthRateLimitOptions.PolicyName);
        group.MapPost("/refresh", RefreshAsync).AllowAnonymous().RequireRateLimiting(AuthRateLimitOptions.PolicyName);
        group.MapPost("/revoke", RevokeAsync).AllowAnonymous().RequireRateLimiting(AuthRateLimitOptions.PolicyName);

        // Any active account with a valid access token (never the login cookie; see AuthorizationSetup).
        group.MapGet("/me", GetCurrentUser).RequireAuthorization(Policies.ApiUser);

        return app;
    }

    private static async Task<IResult> IssueTokenAsync(
        TokenRequest request, CredentialService credentials, UserManager<IdentityUser> userManager,
        TokenService tokens, RefreshTokenService refreshTokens, TimeProvider time, HttpContext httpContext,
        SecurityEventLogger events)
    {
        var user = await credentials.ValidateCredentialsAsync(request.Username, request.Password, SecurityEventLogger.ApiChannel);
        if (user is null)
            return Results.Problem(statusCode: StatusCodes.Status401Unauthorized, title: "Invalid username or password.");

        var (response, tokenId) = await IssuePairAsync(user, await refreshTokens.IssueAsync(user), userManager, tokens, time, httpContext);
        events.TokensIssued(user.UserName!, user.Id, tokenId);
        return response;
    }

    private static async Task<IResult> RefreshAsync(
        RefreshRequest request, RefreshTokenService refreshTokens, UserManager<IdentityUser> userManager,
        TokenService tokens, TimeProvider time, HttpContext httpContext)
    {
        var result = await refreshTokens.RotateAsync(request.RefreshToken);
        if (!result.Succeeded)
            return Results.Problem(statusCode: StatusCodes.Status401Unauthorized, title: InvalidRefreshToken);

        // Roles are read fresh from the database, so a new access token reflects role changes.
        // (RefreshTokenService logs the refresh, including its token family.)
        return (await IssuePairAsync(result.User!, result.NewRefreshToken!, userManager, tokens, time, httpContext)).Response;
    }

    private static async Task<IResult> RevokeAsync(RefreshRequest request, RefreshTokenService refreshTokens)
    {
        await refreshTokens.RevokeAsync(request.RefreshToken);
        return Results.NoContent(); // same answer whether or not the token existed (RFC 7009 §2.2)
    }

    private static async Task<(IResult Response, string TokenId)> IssuePairAsync(
        IdentityUser user, IssuedRefreshToken refreshToken, UserManager<IdentityUser> userManager,
        TokenService tokens, TimeProvider time, HttpContext httpContext)
    {
        var accessToken = tokens.CreateToken(user, await userManager.GetRolesAsync(user));
        int refreshSeconds = (int)(refreshToken.ExpiresAtUtc - time.GetUtcNow().UtcDateTime).TotalSeconds;

        // Tokens are credentials: stop browsers and proxies from caching the response (RFC 6749 §5.1).
        httpContext.Response.Headers.CacheControl = "no-store";
        httpContext.Response.Headers.Pragma = "no-cache";
        var response = Results.Ok(new TokenResponse(
            accessToken.Token, "Bearer", (int)accessToken.Lifetime.TotalSeconds, refreshToken.Token, refreshSeconds));
        return (response, accessToken.TokenId);
    }

    private static IResult GetCurrentUser(ClaimsPrincipal user) => Results.Ok(new
    {
        UserId = user.FindFirstValue(JwtRegisteredClaimNames.Sub),
        Username = user.Identity?.Name,
        Roles = user.FindAll(TokenService.RoleClaim).Select(c => c.Value),
    });
}
