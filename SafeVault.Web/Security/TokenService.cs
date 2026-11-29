using System.Security.Claims;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace SafeVault.Web.Security;

/// <param name="TokenId">The token's "jti" claim, logged so a specific token can be traced or revoked.</param>
public sealed record AccessToken(string Token, DateTime ExpiresAtUtc, TimeSpan Lifetime, string TokenId);

/// <summary>
/// Issues short-lived HS256-signed JWT access tokens and defines how they are validated.
/// </summary>
public sealed class TokenService(IOptions<JwtOptions> options, TimeProvider timeProvider)
{
    public const string NameClaim = JwtRegisteredClaimNames.Name; // "name"
    public const string RoleClaim = "role";

    /// <summary>
    /// Hash of the user's security stamp when the token was issued. Identity changes the stamp
    /// on password change, role change and logout, which makes every older token fail the
    /// ActiveUser check, so tokens can be revoked before they expire.
    /// </summary>
    public const string SecurityStampClaim = "sst";

    /// <summary>
    /// The token holds only a hash, never the raw stamp: JWT payloads are readable by anyone
    /// holding the token.
    /// </summary>
    public static string HashSecurityStamp(string? stamp) =>
        Base64UrlEncoder.Encode(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(stamp ?? string.Empty)));

    private static readonly JsonWebTokenHandler Handler = new();

    public AccessToken CreateToken(IdentityUser user, IEnumerable<string> roles)
    {
        var jwt = options.Value;
        var now = timeProvider.GetUtcNow().UtcDateTime;
        var lifetime = TimeSpan.FromMinutes(jwt.LifetimeMinutes);
        string tokenId = Guid.NewGuid().ToString();

        // Only identifiers and roles go in the token: a JWT is signed, not encrypted, so anyone
        // holding it can read the payload. Never put emails, password hashes or secrets here.
        var claims = new List<Claim>
        {
            new(JwtRegisteredClaimNames.Sub, user.Id),
            new(NameClaim, user.UserName!),
            new(JwtRegisteredClaimNames.Jti, tokenId), // unique ID, enables revocation lists and log tracing
            new(SecurityStampClaim, HashSecurityStamp(user.SecurityStamp)),
        };
        claims.AddRange(roles.Select(role => new Claim(RoleClaim, role)));

        string token = Handler.CreateToken(new SecurityTokenDescriptor
        {
            Issuer = jwt.Issuer,
            Audience = jwt.Audience,
            Subject = new ClaimsIdentity(claims),
            IssuedAt = now,
            NotBefore = now,
            Expires = now + lifetime,
            SigningCredentials = new SigningCredentials(
                new SymmetricSecurityKey(jwt.GetSigningKey()), SecurityAlgorithms.HmacSha256),
        });

        return new AccessToken(token, now + lifetime, lifetime, tokenId);
    }

    /// <summary>
    /// Strict validation rules used by the JWT bearer handler: signature, issuer, audience and
    /// expiry are all required, and only HS256 is accepted, which blocks "alg: none" and
    /// algorithm-substitution attacks.
    /// </summary>
    public static TokenValidationParameters CreateValidationParameters(JwtOptions jwt) => new()
    {
        ValidateIssuer = true,
        ValidIssuer = jwt.Issuer,
        ValidateAudience = true,
        ValidAudience = jwt.Audience,
        ValidateLifetime = true,
        RequireExpirationTime = true,
        ClockSkew = TimeSpan.FromSeconds(30), // default is 5 minutes, too generous for 15-minute tokens
        ValidateIssuerSigningKey = true,
        IssuerSigningKey = new SymmetricSecurityKey(jwt.GetSigningKey()),
        RequireSignedTokens = true,
        ValidAlgorithms = [SecurityAlgorithms.HmacSha256],
        NameClaimType = NameClaim,
        RoleClaimType = RoleClaim,
    };
}
