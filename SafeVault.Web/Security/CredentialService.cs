using Microsoft.AspNetCore.Identity;
using SafeVault.Helpers;

namespace SafeVault.Web.Security;

/// <summary>
/// The one place where usernames and passwords are checked, shared by the login form
/// (cookie sign-in) and the token endpoint (JWT), so both get the same protections:
/// input validation, Identity lockout, uniform timing and security logging.
/// </summary>
public sealed class CredentialService(
    UserManager<IdentityUser> userManager,
    SignInManager<IdentityUser> signInManager,
    IPasswordHasher<IdentityUser> passwordHasher,
    SecurityEventLogger events)
{
    private static readonly IdentityUser DummyUser = new();
    private static readonly string DummyHash = PasswordHasher.Hash("dummy-password-for-timing");

    /// <summary>
    /// Returns the user if the credentials are valid and the account is not locked; otherwise null.
    /// Every kind of failure returns the same null so callers can only show a generic message.
    /// </summary>
    /// <param name="channel"><see cref="SecurityEventLogger.FormChannel"/> or <see cref="SecurityEventLogger.ApiChannel"/>, for the log.</param>
    public async Task<IdentityUser?> ValidateCredentialsAsync(string? username, string? password, string channel)
    {
        if (!IsWellFormed(username, password))
        {
            events.LoginRejectedInvalidInput(channel); // the raw input is not logged (log injection)
            return null;
        }

        var user = await userManager.FindByNameAsync(username!);
        if (user is null)
        {
            // Hash anyway so an unknown username takes as long as a wrong password.
            passwordHasher.VerifyHashedPassword(DummyUser, DummyHash, password!);
            // The attempted name is deliberately not logged: people sometimes type their password
            // into the username box, and it would end up in the log in plain text.
            events.LoginFailedUnknownUser(channel);
            return null;
        }

        bool wasAlreadyLocked = await userManager.IsLockedOutAsync(user);

        // lockoutOnFailure: true counts the failure towards Identity's lockout limit.
        var result = await signInManager.CheckPasswordSignInAsync(user, password!, lockoutOnFailure: true);
        if (result.Succeeded)
        {
            events.LoginSucceeded(user.UserName!, user.Id, channel);
            return user;
        }

        if (wasAlreadyLocked)
        {
            passwordHasher.VerifyHashedPassword(DummyUser, DummyHash, password!); // Identity skipped hashing; keep timing uniform
            events.LoginFailed(user.UserName!, user.Id, "account is locked out", channel);
        }
        else if (result.IsLockedOut)
        {
            events.LoginFailed(user.UserName!, user.Id, "wrong password", channel);
            events.AccountLockedOut(user.UserName!, user.Id, channel); // this attempt triggered the lock: alert-worthy
        }
        else
        {
            events.LoginFailed(user.UserName!, user.Id, result.IsNotAllowed ? "sign-in not allowed" : "wrong password", channel);
        }
        return null;
    }

    private static bool IsWellFormed(string? username, string? password) =>
        username is { Length: > 0 and <= InputSanitizer.MaxFieldLength }
        && ValidationHelpers.IsValidInput(username)
        && password is { Length: > 0 and <= PasswordPolicy.MaxLength };
}
