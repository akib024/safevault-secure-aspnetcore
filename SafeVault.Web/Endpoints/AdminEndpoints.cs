using System.Security.Claims;
using SafeVault.Web.Security;

namespace SafeVault.Web.Endpoints;

/// <summary>
/// Admin-only JSON API. Every route requires the ApiAdmin policy: a bearer token from an
/// account that is an Admin *right now* in the database, not just when the token was issued.
/// </summary>
public static class AdminEndpoints
{
    public static IEndpointRouteBuilder MapAdminEndpoints(this IEndpointRouteBuilder app)
    {
        var group = app.MapGroup("/api/admin").RequireAuthorization(Policies.ApiAdmin);

        group.MapGet("/users", async (UserRoleService roles) =>
            Results.Ok((await roles.ListUsersAsync()).Select(u => new { u.Id, u.UserName, u.Roles })));

        // {userId:guid} rejects malformed IDs at routing. {role} is checked against the fixed role
        // list by UserRoleService, which answers 400 "Unknown role." for anything else.
        group.MapPost("/users/{userId:guid}/roles/{role}", (string userId, string role, ClaimsPrincipal caller, UserRoleService roles) =>
            ChangeRoleAsync(roles.AssignAsync, caller, userId, role));

        group.MapDelete("/users/{userId:guid}/roles/{role}", (string userId, string role, ClaimsPrincipal caller, UserRoleService roles) =>
            ChangeRoleAsync(roles.RemoveAsync, caller, userId, role));

        return app;
    }

    private static async Task<IResult> ChangeRoleAsync(
        Func<string, string, string, Task<RoleChangeResult>> change, ClaimsPrincipal caller, string userId, string role)
    {
        string actorId = AuthorizationClaims.GetUserId(caller)!; // guaranteed by the ApiAdmin policy
        return await change(actorId, userId, role) switch
        {
            RoleChangeResult.Success => Results.NoContent(),
            RoleChangeResult.UnknownRole => Results.Problem(statusCode: 400, title: "Unknown role."),
            RoleChangeResult.CannotRemoveOwnAdminRole => Results.Problem(statusCode: 400, title: "You can't remove your own Admin role."),
            RoleChangeResult.UserNotFound => Results.Problem(statusCode: 404, title: "User not found."),
            RoleChangeResult.AlreadyInRole => Results.Problem(statusCode: 409, title: "The user already has that role."),
            RoleChangeResult.NotInRole => Results.Problem(statusCode: 409, title: "The user doesn't have that role."),
            _ => Results.Problem(statusCode: 500, title: "The role change failed."),
        };
    }
}
