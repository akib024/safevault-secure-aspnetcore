using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using SafeVault.Web.Security;

namespace SafeVault.Web.Pages.Account;

/// <summary>
/// Logout only works as a POST carrying an antiforgery token. A GET would let any site log
/// users out with a hidden image tag. Open to revoked sessions too, so anyone can always log out.
/// </summary>
[AllowAnonymous]
public class LogoutModel(
    SignInManager<IdentityUser> signInManager,
    UserManager<IdentityUser> userManager,
    RefreshTokenService refreshTokens,
    SecurityEventLogger events) : PageModel
{
    public IActionResult OnGet() => RedirectToPage("/Index");

    public async Task<IActionResult> OnPostAsync()
    {
        var user = await userManager.GetUserAsync(User);
        if (user is not null)
        {
            // Deleting the browser's cookie isn't enough: a copy stolen earlier would stay valid
            // until it expired. Changing the security stamp revokes every cookie and JWT issued
            // for this account, on every device.
            await userManager.UpdateSecurityStampAsync(user);
            await refreshTokens.RevokeAllForUserAsync(user.Id, "logout");
            events.LoggedOut(user.UserName!, user.Id);
        }

        await signInManager.SignOutAsync();

        // Tell the browser to drop cached pages and site data, so the Back button can't show vault pages.
        Response.Headers["Clear-Site-Data"] = "\"cache\", \"cookies\", \"storage\"";
        return RedirectToPage("/Index");
    }
}
