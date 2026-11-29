namespace SafeVault.Web.Data;

/// <summary>
/// A refresh token as stored in the database. The token itself is never stored, only its
/// SHA-256 hash, so a database leak doesn't hand out working tokens.
/// </summary>
public class RefreshToken
{
    public Guid Id { get; set; }

    public required string UserId { get; set; }

    /// <summary>SHA-256 of the token (base64url). Tokens are 256-bit random values, so a fast hash is enough.</summary>
    public required string TokenHash { get; set; }

    /// <summary>
    /// All tokens produced by rotating one login's refresh token share a family. If a used token
    /// is presented again, the whole family is revoked, because someone has a copy.
    /// </summary>
    public Guid FamilyId { get; set; }

    public DateTime CreatedAtUtc { get; set; }

    /// <summary>When this token stops working if it isn't used.</summary>
    public DateTime ExpiresAtUtc { get; set; }

    /// <summary>When the whole family stops working. Rotation never extends this.</summary>
    public DateTime FamilyExpiresAtUtc { get; set; }

    /// <summary>Set when the token is exchanged. A token can only be used once.</summary>
    public DateTime? UsedAtUtc { get; set; }

    public DateTime? RevokedAtUtc { get; set; }

    public string? RevokedReason { get; set; }

    /// <summary>Hash of the user's security stamp at issue time. A password change, logout or role change revokes the token.</summary>
    public required string SecurityStampHash { get; set; }
}
