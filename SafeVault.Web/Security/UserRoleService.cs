using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace SafeVault.Web.Security;

public enum RoleChangeResult
{
    Success,
    UnknownRole,
    UserNotFound,
    AlreadyInRole,
    NotInRole,
    CannotRemoveOwnAdminRole,
    Failed,
}

public sealed record UserWithRoles(string Id, string UserName, string? Email, IReadOnlyList<string> Roles, bool IsLockedOut);

/// <summary>
/// Assigns and removes roles. Callers must already be authorized as Admin; this service adds
/// the business rules: only known roles, no removing your own Admin role, sessions refreshed,
/// and every change audited.
/// </summary>
public sealed class UserRoleService(UserManager<IdentityUser> userManager, SecurityEventLogger events)
{
    public const int MaxListedUsers = 100;

    public async Task<IReadOnlyList<UserWithRoles>> ListUsersAsync()
    {
        var users = await userManager.Users.OrderBy(u => u.UserName).Take(MaxListedUsers).ToListAsync();
        var result = new List<UserWithRoles>(users.Count);
        foreach (var user in users)
        {
            var roles = (await userManager.GetRolesAsync(user)).Order(StringComparer.Ordinal).ToList();
            result.Add(new UserWithRoles(user.Id, user.UserName!, user.Email, roles, await userManager.IsLockedOutAsync(user)));
        }
        return result;
    }

    public Task<RoleChangeResult> AssignAsync(string actorId, string targetUserId, string role) =>
        ChangeAsync(actorId, targetUserId, role, add: true);

    public Task<RoleChangeResult> RemoveAsync(string actorId, string targetUserId, string role) =>
        ChangeAsync(actorId, targetUserId, role, add: false);

    private async Task<RoleChangeResult> ChangeAsync(string actorId, string targetUserId, string role, bool add)
    {
        var actor = await userManager.FindByIdAsync(actorId);
        string actorName = actor?.UserName ?? "unknown";

        if (!Roles.IsKnown(role))
        {
            events.RoleChangeRejected(actorName, "unknown role"); // raw value not logged
            return RoleChangeResult.UnknownRole;
        }

        var target = await userManager.FindByIdAsync(targetUserId);
        if (target is null)
            return RoleChangeResult.UserNotFound;

        // An admin can't demote themselves, so there is always at least one admin left
        // and nobody locks the whole team out of the dashboard by mistake.
        if (!add && role == Roles.Admin && target.Id == actorId)
        {
            events.RoleChangeRejected(actorName, "tried to remove own Admin role");
            return RoleChangeResult.CannotRemoveOwnAdminRole;
        }

        bool inRole = await userManager.IsInRoleAsync(target, role);
        if (add && inRole) return RoleChangeResult.AlreadyInRole;
        if (!add && !inRole) return RoleChangeResult.NotInRole;

        var result = add
            ? await userManager.AddToRoleAsync(target, role)
            : await userManager.RemoveFromRoleAsync(target, role);
        if (!result.Succeeded)
        {
            events.RoleChangeRejected(actorName, "store error: " + string.Join("; ", result.Errors.Select(e => e.Code)));
            return RoleChangeResult.Failed;
        }

        // Changing the security stamp makes the user's existing login cookie fail its next
        // check (at most 5 minutes later), so they must sign in again and get the new roles.
        // Without this, a demoted user would keep their old permissions until the cookie expired.
        await userManager.UpdateSecurityStampAsync(target);

        events.RoleChanged(actorName, add, role, target.UserName!);
        return RoleChangeResult.Success;
    }
}
