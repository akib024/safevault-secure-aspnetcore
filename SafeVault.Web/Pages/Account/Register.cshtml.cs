using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;
using SafeVault.Helpers;
using SafeVault.Web.Security;
using SafeVault.Web.Validation;

namespace SafeVault.Web.Pages.Account;

[AllowAnonymous]
[EnableRateLimiting(AuthRateLimitOptions.PolicyName)] // stops scripted mass account creation
public class RegisterModel(
    UserManager<IdentityUser> userManager,
    SignInManager<IdentityUser> signInManager,
    SecurityEventLogger events,
    ILogger<RegisterModel> logger) : PageModel
{
    [BindProperty]
    public RegisterInput Input { get; set; } = new();

    public void OnGet() { }

    public async Task<IActionResult> OnPostAsync()
    {
        if (!ModelState.IsValid)
            return Page();

        var user = new IdentityUser
        {
            UserName = Input.Username,
            Email = InputSanitizer.SanitizeEmail(Input.Email) ?? Input.Email, // trimmed + lower-cased if valid
        };

        // CreateAsync runs SafeVaultUserValidator, SafeVaultPasswordValidator and Identity's uniqueness
        // checks, then stores only the Argon2id hash of the password (Argon2PasswordHasher).
        var result = await userManager.CreateAsync(user, Input.Password);
        if (!result.Succeeded)
        {
            foreach (var error in result.Errors)
                ModelState.AddModelError(string.Empty, error.Description); // Razor HTML-encodes these on output
            Input.Password = Input.ConfirmPassword = string.Empty;
            return Page();
        }

        // Least privilege: self-registration only ever grants the standard User role.
        // Admin can only be granted by an existing admin (or the startup seed).
        var roleResult = await userManager.AddToRoleAsync(user, Roles.User);
        if (!roleResult.Succeeded)
        {
            await userManager.DeleteAsync(user); // don't leave a half-created account behind
            logger.LogError("Could not assign the {Role} role to new user {Username}", Roles.User, user.UserName);
            ModelState.AddModelError(string.Empty, "Registration failed. Please try again.");
            return Page();
        }

        events.Registered(user.UserName!, user.Id, Roles.User);
        await signInManager.SignInAsync(user, isPersistent: false); // the cookie now includes the User role
        return RedirectToPage("/Vault");
    }

    public sealed class RegisterInput
    {
        [Required, StringLength(100), SafeUsername] // rejected at model binding, before Identity looks the name up
        public string Username { get; set; } = string.Empty;

        [Required, EmailAddress, StringLength(100)]
        public string Email { get; set; } = string.Empty;

        [Required, StringLength(PasswordPolicy.MaxLength), DataType(DataType.Password)]
        public string Password { get; set; } = string.Empty;

        [Required, DataType(DataType.Password), Display(Name = "Confirm password")]
        [Compare(nameof(Password), ErrorMessage = "The passwords do not match.")]
        public string ConfirmPassword { get; set; } = string.Empty;
    }
}
