using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;
using SafeVault.Web.Security;
using SafeVault.Web.Validation;

namespace SafeVault.Web.Pages.Account;

[AllowAnonymous]
[EnableRateLimiting(AuthRateLimitOptions.PolicyName)] // POSTs only; see AuthRateLimiting
public class LoginModel(CredentialService credentials, SignInManager<IdentityUser> signInManager) : PageModel
{
    // One message for every failure (unknown user, wrong password, locked account), so the
    // page can't be used to find out which usernames exist (OWASP A07).
    public const string GenericError = "Invalid username or password.";

    [BindProperty]
    public LoginInput Input { get; set; } = new();

    public string? ReturnUrl { get; set; }

    public void OnGet(string? returnUrl) => ReturnUrl = returnUrl;

    public async Task<IActionResult> OnPostAsync(string? returnUrl)
    {
        ReturnUrl = returnUrl;
        if (!ModelState.IsValid)
            return Page();

        var user = await credentials.ValidateCredentialsAsync(Input.Username, Input.Password, SecurityEventLogger.FormChannel);
        if (user is null)
        {
            ModelState.AddModelError(string.Empty, GenericError);
            Input.Password = string.Empty; // never echo the password back into the page
            return Page();
        }

        await signInManager.SignInAsync(user, isPersistent: false);

        // Only redirect to URLs on this site, so a link like /Account/Login?returnUrl=https://evil.example
        // can't send the user to a phishing page after they log in (open redirect).
        return LocalRedirect(Url.IsLocalUrl(returnUrl) ? returnUrl! : "/Vault");
    }

    public sealed class LoginInput
    {
        // Validated with the same allow-list as the API at model binding, so malformed input stops
        // here instead of travelling on to the credential check.
        [Required, StringLength(100), SafeUsername]
        public string Username { get; set; } = string.Empty;

        [Required, StringLength(128), DataType(DataType.Password)]
        public string Password { get; set; } = string.Empty;
    }
}
