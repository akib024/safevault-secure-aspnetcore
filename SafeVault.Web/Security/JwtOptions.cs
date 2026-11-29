namespace SafeVault.Web.Security;

/// <summary>
/// JWT settings, bound from the "Jwt" configuration section and validated at startup.
/// </summary>
public sealed class JwtOptions
{
    public const string SectionName = "Jwt";
    public const int MinKeyBytes = 32; // HS256 needs a key of at least 256 bits

    public const int MaxAccessTokenMinutes = 15;

    public string Issuer { get; set; } = string.Empty;
    public string Audience { get; set; } = string.Empty;

    /// <summary>
    /// Access-token lifetime. Kept short (default 5 minutes, at most 15): a leaked access token
    /// can't be revoked by itself, so its usefulness to a thief is limited by this window.
    /// Clients use the refresh token to get a new one.
    /// </summary>
    public int LifetimeMinutes { get; set; } = 5;

    /// <summary>
    /// How long an unused refresh token stays valid. Each refresh replaces it with a new one
    /// (rotation), so an active client never runs into this limit.
    /// </summary>
    public int RefreshTokenLifetimeDays { get; set; } = 7;

    /// <summary>
    /// Hard limit for one login session (a chain of rotated refresh tokens). After this, the user
    /// must sign in with their password again, however actively the token has been refreshed.
    /// </summary>
    public int RefreshTokenAbsoluteLifetimeDays { get; set; } = 30;

    /// <summary>
    /// Base64-encoded HMAC key. Never put it in appsettings.json: use user-secrets in development
    /// and an environment variable (Jwt__SigningKey) or a key vault in production.
    /// </summary>
    public string SigningKey { get; set; } = string.Empty;

    public bool TryGetSigningKey(out byte[] key)
    {
        key = [];
        try
        {
            key = Convert.FromBase64String(SigningKey);
            return key.Length >= MinKeyBytes;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    public byte[] GetSigningKey() =>
        TryGetSigningKey(out byte[] key) ? key : throw new InvalidOperationException("Jwt:SigningKey is missing or too short.");
}
