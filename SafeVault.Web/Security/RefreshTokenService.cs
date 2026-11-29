using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using SafeVault.Web.Data;

namespace SafeVault.Web.Security;

public sealed record IssuedRefreshToken(string Token, DateTime ExpiresAtUtc);

public enum RefreshFailure { None, Invalid, Expired, Revoked, Reused, AccountChanged }

public sealed record RefreshResult(IdentityUser? User, IssuedRefreshToken? NewRefreshToken, RefreshFailure Failure)
{
    public bool Succeeded => Failure == RefreshFailure.None;
}

/// <summary>
/// Issues, rotates and revokes refresh tokens, following the OAuth 2.0 Security Best Current
/// Practice (RFC 9700 §4.14):
/// <list type="bullet">
/// <item>tokens are 256-bit random values, stored only as SHA-256 hashes;</item>
/// <item>every refresh uses up the token and returns a new one (rotation);</item>
/// <item>presenting a used token again means it was copied, so the whole family is revoked
///   (reuse detection), locking out both the thief and the victim until a fresh login;</item>
/// <item>each token expires if unused, and the family has a hard limit that rotation can't extend;</item>
/// <item>a password change, logout, role change or lockout invalidates the tokens.</item>
/// </list>
/// </summary>
public sealed class RefreshTokenService(
    ApplicationDbContext db,
    UserManager<IdentityUser> userManager,
    IOptions<JwtOptions> options,
    TimeProvider timeProvider,
    SecurityEventLogger events)
{
    private const int TokenBytes = 32;
    private const int MaxPresentedLength = 100; // real tokens are 43 characters

    public async Task<IssuedRefreshToken> IssueAsync(IdentityUser user) =>
        await IssueAsync(user, familyId: Guid.NewGuid(), familyExpiresAtUtc: null);

    /// <summary>Exchanges a refresh token for a new one. The presented token can never be used again.</summary>
    public async Task<RefreshResult> RotateAsync(string? presentedToken)
    {
        if (string.IsNullOrEmpty(presentedToken) || presentedToken.Length > MaxPresentedLength)
            return Fail(RefreshFailure.Invalid);

        string tokenHash = Hash(presentedToken);
        var stored = await db.RefreshTokens.AsNoTracking().SingleOrDefaultAsync(t => t.TokenHash == tokenHash);
        if (stored is null)
        {
            events.RefreshRejected("unknown token");
            return Fail(RefreshFailure.Invalid);
        }

        var now = Now();
        if (stored.RevokedAtUtc is not null)
        {
            events.RefreshRejected("token revoked", stored.UserId);
            return Fail(RefreshFailure.Revoked);
        }

        if (stored.UsedAtUtc is not null)
            return await ReuseDetectedAsync(stored);

        if (stored.ExpiresAtUtc <= now || stored.FamilyExpiresAtUtc <= now)
        {
            events.RefreshRejected("token expired", stored.UserId);
            return Fail(RefreshFailure.Expired);
        }

        // Claim the token atomically. If two requests race with the same token, only one UPDATE
        // matches, and the loser is treated as reuse.
        int claimed = await db.RefreshTokens
            .Where(t => t.Id == stored.Id && t.UsedAtUtc == null && t.RevokedAtUtc == null)
            .ExecuteUpdateAsync(s => s.SetProperty(t => t.UsedAtUtc, (DateTime?)now));
        if (claimed == 0)
            return await ReuseDetectedAsync(stored);

        var user = await userManager.FindByIdAsync(stored.UserId);
        if (user is null
            || await userManager.IsLockedOutAsync(user)
            || !FixedTimeEquals(TokenService.HashSecurityStamp(user.SecurityStamp), stored.SecurityStampHash))
        {
            await RevokeFamilyAsync(stored.FamilyId, "account changed");
            events.RefreshRejected("account locked, deleted or credentials changed", stored.UserId);
            return Fail(RefreshFailure.AccountChanged);
        }

        var next = await IssueAsync(user, stored.FamilyId, stored.FamilyExpiresAtUtc);
        events.TokensRefreshed(user.UserName!, user.Id, stored.FamilyId);
        return new RefreshResult(user, next, RefreshFailure.None);
    }

    /// <summary>
    /// Revokes the token's whole family (API logout). Returns nothing either way, so the
    /// endpoint can't be used to test which tokens exist.
    /// </summary>
    public async Task RevokeAsync(string? presentedToken)
    {
        if (string.IsNullOrEmpty(presentedToken) || presentedToken.Length > MaxPresentedLength)
            return;

        string tokenHash = Hash(presentedToken);
        var stored = await db.RefreshTokens.AsNoTracking().SingleOrDefaultAsync(t => t.TokenHash == tokenHash);
        if (stored is not null)
        {
            await RevokeFamilyAsync(stored.FamilyId, "revoked by client");
            events.RefreshTokenRevoked(stored.UserId);
        }
    }

    /// <summary>Revokes every refresh token of a user (logout everywhere).</summary>
    public Task<int> RevokeAllForUserAsync(string userId, string reason) =>
        db.RefreshTokens
            .Where(t => t.UserId == userId && t.RevokedAtUtc == null)
            .ExecuteUpdateAsync(s => s
                .SetProperty(t => t.RevokedAtUtc, (DateTime?)Now())
                .SetProperty(t => t.RevokedReason, reason));

    private async Task<IssuedRefreshToken> IssueAsync(IdentityUser user, Guid familyId, DateTime? familyExpiresAtUtc)
    {
        var jwt = options.Value;
        var now = Now();
        var familyExpires = familyExpiresAtUtc ?? now.AddDays(jwt.RefreshTokenAbsoluteLifetimeDays);
        var expires = Min(now.AddDays(jwt.RefreshTokenLifetimeDays), familyExpires);

        string token = Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(TokenBytes));
        db.RefreshTokens.Add(new RefreshToken
        {
            Id = Guid.NewGuid(),
            UserId = user.Id,
            TokenHash = Hash(token),
            FamilyId = familyId,
            CreatedAtUtc = now,
            ExpiresAtUtc = expires,
            FamilyExpiresAtUtc = familyExpires,
            SecurityStampHash = TokenService.HashSecurityStamp(user.SecurityStamp),
        });
        await db.SaveChangesAsync();

        // Housekeeping: drop this user's tokens whose family has expired.
        await db.RefreshTokens.Where(t => t.UserId == user.Id && t.FamilyExpiresAtUtc < now).ExecuteDeleteAsync();

        return new IssuedRefreshToken(token, expires);
    }

    private async Task<RefreshResult> ReuseDetectedAsync(RefreshToken stored)
    {
        await RevokeFamilyAsync(stored.FamilyId, "reuse detected");
        events.RefreshTokenReuse(stored.UserId, stored.FamilyId); // Critical: likely token theft
        return Fail(RefreshFailure.Reused);
    }

    private Task<int> RevokeFamilyAsync(Guid familyId, string reason) =>
        db.RefreshTokens
            .Where(t => t.FamilyId == familyId && t.RevokedAtUtc == null)
            .ExecuteUpdateAsync(s => s
                .SetProperty(t => t.RevokedAtUtc, (DateTime?)Now())
                .SetProperty(t => t.RevokedReason, reason));

    private DateTime Now() => timeProvider.GetUtcNow().UtcDateTime;

    private static DateTime Min(DateTime a, DateTime b) => a < b ? a : b;

    private static RefreshResult Fail(RefreshFailure failure) => new(null, null, failure);

    internal static string Hash(string token) => Base64UrlEncoder.Encode(SHA256.HashData(Encoding.UTF8.GetBytes(token)));

    private static bool FixedTimeEquals(string a, string b) =>
        CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(a), Encoding.UTF8.GetBytes(b));
}
