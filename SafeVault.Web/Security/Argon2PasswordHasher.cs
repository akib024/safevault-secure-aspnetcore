using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using SafeVault.Helpers;

namespace SafeVault.Web.Security;

/// <summary>
/// Replaces ASP.NET Identity's default PBKDF2 hasher with salted, peppered Argon2id
/// (see <see cref="PasswordHasher"/>). When a stored hash is outdated (weaker parameters, an
/// old or missing pepper key, or pre-normalization), Identity re-hashes the password with the
/// current settings on the next successful login, so upgrades need no password reset.
/// </summary>
public sealed class Argon2PasswordHasher<TUser>(IOptions<PasswordHashingOptions> options) : IPasswordHasher<TUser>
    where TUser : class
{
    private readonly PepperKeyRing? _peppers = options.Value.BuildKeyRing();

    public string HashPassword(TUser user, string password) => PasswordHasher.Hash(password, _peppers);

    public PasswordVerificationResult VerifyHashedPassword(TUser user, string hashedPassword, string providedPassword) =>
        PasswordHasher.VerifyAndCheckRehash(providedPassword, hashedPassword, _peppers) switch
        {
            PasswordVerification.Success => PasswordVerificationResult.Success,
            PasswordVerification.SuccessRehashNeeded => PasswordVerificationResult.SuccessRehashNeeded,
            _ => PasswordVerificationResult.Failed,
        };
}
