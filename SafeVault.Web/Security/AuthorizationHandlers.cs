using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;

namespace SafeVault.Web.Security;

/// <summary>
/// The account behind the request must, according to the database right now:
/// <list type="bullet">
/// <item>still exist and not be locked out;</item>
/// <item>have the same security stamp as when the cookie or token was issued, so a password
///   change, role change or logout revokes it;</item>
/// <item>hold one of the listed roles, if any are listed.</item>
/// </list>
/// Cookies and JWTs are snapshots: their claims don't change until they expire. This check
/// makes revocation take effect immediately instead of up to 5 minutes (cookie) or
/// 15 minutes (token) later.
/// </summary>
public sealed class ActiveUserRequirement(params string[] allowedRoles) : IAuthorizationRequirement
{
    public IReadOnlyList<string> AllowedRoles { get; } = allowedRoles;
}

/// <remarks>
/// Denials carry a reason (<see cref="AuthorizationFailureReason"/>), which
/// <see cref="AuditingAuthorizationResultHandler"/> writes into the access-denied security event.
/// </remarks>
public sealed class ActiveUserHandler(
    UserManager<IdentityUser> userManager,
    IOptions<IdentityOptions> identityOptions) : AuthorizationHandler<ActiveUserRequirement>
{
    protected override async Task HandleRequirementAsync(AuthorizationHandlerContext context, ActiveUserRequirement requirement)
    {
        string? userId = AuthorizationClaims.GetUserId(context.User);
        if (userId is null)
        {
            context.Fail(new AuthorizationFailureReason(this, "credentials carry no user ID"));
            return;
        }

        var user = await userManager.FindByIdAsync(userId);
        if (user is null)
        {
            context.Fail(new AuthorizationFailureReason(this, "account deleted"));
            return;
        }

        if (await userManager.IsLockedOutAsync(user))
        {
            context.Fail(new AuthorizationFailureReason(this, "account locked out"));
            return;
        }

        if (!SecurityStampMatches(context.User, await userManager.GetSecurityStampAsync(user)))
        {
            context.Fail(new AuthorizationFailureReason(this, "session or token revoked"));
            return;
        }

        if (requirement.AllowedRoles.Count > 0)
        {
            var currentRoles = await userManager.GetRolesAsync(user);
            if (!currentRoles.Intersect(requirement.AllowedRoles, StringComparer.Ordinal).Any())
            {
                context.Fail(new AuthorizationFailureReason(this, $"lacks role {string.Join(" or ", requirement.AllowedRoles)}"));
                return;
            }
        }

        context.Succeed(requirement);
    }

    private bool SecurityStampMatches(ClaimsPrincipal principal, string currentStamp)
    {
        // JWT: carries a hash of the stamp.
        if (principal.FindFirstValue(TokenService.SecurityStampClaim) is { } tokenStampHash)
            return FixedTimeEquals(tokenStampHash, TokenService.HashSecurityStamp(currentStamp));

        // Login cookie: Identity stores the stamp itself (the cookie is encrypted).
        if (principal.FindFirstValue(identityOptions.Value.ClaimsIdentity.SecurityStampClaimType) is { } cookieStamp)
            return FixedTimeEquals(cookieStamp, currentStamp);

        return false; // credentials without a stamp can't be checked for revocation, so they're refused
    }

    private static bool FixedTimeEquals(string a, string b) =>
        CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(a), Encoding.UTF8.GetBytes(b));
}

/// <summary>
/// Resource-based rule for per-user data: the caller may access the user record identified by
/// the resource (a user ID) only if it is their own, or if they are currently an admin.
/// This blocks insecure direct object references (IDOR), where someone changes the ID in
/// /api/users/{id} to read another person's data.
/// </summary>
public sealed class SelfOrAdminRequirement : IAuthorizationRequirement;

public sealed class SelfOrAdminHandler(UserManager<IdentityUser> userManager)
    : AuthorizationHandler<SelfOrAdminRequirement, string>
{
    protected override async Task HandleRequirementAsync(
        AuthorizationHandlerContext context, SelfOrAdminRequirement requirement, string targetUserId)
    {
        string? callerId = AuthorizationClaims.GetUserId(context.User);
        if (callerId is null)
            return;

        if (string.Equals(callerId, targetUserId, StringComparison.Ordinal))
        {
            context.Succeed(requirement);
            return;
        }

        var caller = await userManager.FindByIdAsync(callerId);
        if (caller is not null && await userManager.IsInRoleAsync(caller, Roles.Admin))
        {
            context.Succeed(requirement);
            return;
        }

        context.Fail(new AuthorizationFailureReason(this, "not the record's owner or an admin"));
    }
}

internal static class AuthorizationClaims
{
    /// <summary>User ID from a JWT ("sub") or from the Identity login cookie (NameIdentifier).</summary>
    public static string? GetUserId(ClaimsPrincipal user) =>
        user.FindFirstValue(JwtRegisteredClaimNames.Sub) ?? user.FindFirstValue(ClaimTypes.NameIdentifier);
}
