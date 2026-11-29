using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using SafeVault.Web.Security;

namespace SafeVault.Web.Pages.Admin;

/// <summary>
/// Admin Dashboard: lists users and lets admins grant or revoke roles.
/// Protected twice: by this attribute and by the AuthorizeFolder("/Admin") convention.
/// The checks run on the server for GET and for every POST handler, so hiding the
/// nav link is only cosmetic, not the protection.
/// </summary>
[Authorize(Policy = Policies.RequireAdmin)]
public class IndexModel(UserRoleService roleService, UserManager<IdentityUser> userManager) : PageModel
{
    public IReadOnlyList<UserWithRoles> Users { get; private set; } = [];

    public string? CurrentUserId { get; private set; }

    [TempData]
    public string? StatusMessage { get; set; }

    public async Task OnGetAsync()
    {
        CurrentUserId = userManager.GetUserId(User);
        Users = await roleService.ListUsersAsync();
    }

    public Task<IActionResult> OnPostAssignAsync(string? userId, string? role) => ChangeRoleAsync(userId, role, add: true);

    public Task<IActionResult> OnPostRemoveAsync(string? userId, string? role) => ChangeRoleAsync(userId, role, add: false);

    private async Task<IActionResult> ChangeRoleAsync(string? userId, string? role, bool add)
    {
        // Validate the posted fields before using them: a user ID must be a GUID and the role
        // one of the fixed roles. Tampered form values stop here.
        if (!Guid.TryParse(userId, out _) || !Roles.IsKnown(role))
        {
            StatusMessage = "Invalid request.";
            return RedirectToPage();
        }

        string actorId = userManager.GetUserId(User)!;
        var result = add
            ? await roleService.AssignAsync(actorId, userId, role)
            : await roleService.RemoveAsync(actorId, userId, role);

        StatusMessage = result switch
        {
            RoleChangeResult.Success => add ? $"Granted {role}." : $"Revoked {role}.", // role is from the fixed list
            RoleChangeResult.UnknownRole => "Unknown role.",
            RoleChangeResult.UserNotFound => "User not found.",
            RoleChangeResult.AlreadyInRole => "The user already has that role.",
            RoleChangeResult.NotInRole => "The user doesn't have that role.",
            RoleChangeResult.CannotRemoveOwnAdminRole => "You can't remove your own Admin role.",
            _ => "The role change failed.",
        };

        // Post/Redirect/Get: refreshing the page won't resubmit the change.
        return RedirectToPage();
    }
}
