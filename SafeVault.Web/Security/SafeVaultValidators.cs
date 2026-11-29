using Microsoft.AspNetCore.Identity;
using SafeVault.Helpers;

namespace SafeVault.Web.Security;

/// <summary>
/// Applies SafeVault's length-based password policy (<see cref="PasswordPolicy"/>) to ASP.NET Identity.
/// Registered in place of Identity's default composition rules (digit/upper/symbol), which
/// NIST SP 800-63B and OWASP ASVS advise against.
/// </summary>
public sealed class SafeVaultPasswordValidator : IPasswordValidator<IdentityUser>
{
    public Task<IdentityResult> ValidateAsync(UserManager<IdentityUser> manager, IdentityUser user, string? password)
    {
        var errors = PasswordPolicy.GetViolations(password, user.UserName)
            .Select(message => new IdentityError { Code = "PasswordPolicy", Description = message })
            .ToArray();

        return Task.FromResult(errors.Length == 0 ? IdentityResult.Success : IdentityResult.Failed(errors));
    }
}

/// <summary>
/// Reuses the Activity 1 allow-list rules for usernames and emails. Identity's built-in
/// validator still runs too and enforces unique usernames and emails.
/// </summary>
public sealed class SafeVaultUserValidator : IUserValidator<IdentityUser>
{
    public Task<IdentityResult> ValidateAsync(UserManager<IdentityUser> manager, IdentityUser user)
    {
        var errors = new List<IdentityError>();

        if (user.UserName is not { Length: <= InputSanitizer.MaxFieldLength } || !ValidationHelpers.IsValidInput(user.UserName))
            errors.Add(new IdentityError
            {
                Code = "InvalidUserName",
                Description = Validation.SafeUsernameAttribute.Message,
            });

        if (InputSanitizer.SanitizeEmail(user.Email) != user.Email)
            errors.Add(new IdentityError { Code = "InvalidEmail", Description = "Enter a valid email address." });

        return Task.FromResult(errors.Count == 0 ? IdentityResult.Success : IdentityResult.Failed([.. errors]));
    }
}
