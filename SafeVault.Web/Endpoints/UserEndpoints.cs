using System.Security.Claims;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using SafeVault.Web.Security;

namespace SafeVault.Web.Endpoints;

/// <summary>GET /api/users/{id}: a user's own record, or any record for admins.</summary>
public static class UserEndpoints
{
    public static IEndpointRouteBuilder MapUserEndpoints(this IEndpointRouteBuilder app)
    {
        // {id:guid}: user IDs are GUIDs, so anything else doesn't even match the route (404).
        app.MapGet("/api/users/{id:guid}", GetUserAsync).RequireAuthorization(Policies.ApiUser);
        return app;
    }

    private static async Task<IResult> GetUserAsync(
        string id, ClaimsPrincipal caller, IAuthorizationService authorization, UserManager<IdentityUser> userManager,
        SecurityEventLogger events, HttpContext httpContext)
    {
        // Authorize BEFORE looking the record up. A non-admin then gets the same 403 whether or not
        // the ID exists, so the endpoint can't be used to discover which user IDs are real.
        var check = await authorization.AuthorizeAsync(caller, id, Policies.SelfOrAdmin);
        if (!check.Succeeded)
        {
            // This check runs inside the endpoint, not in the middleware, so log the denial here.
            string reason = string.Join("; ", check.Failure?.FailureReasons.Select(r => r.Message) ?? []);
            events.AccessDeniedForbidden(caller, $"GET /api/users/{id}", reason.Length > 0 ? reason : "not permitted");
            return Results.Forbid(authenticationSchemes: [JwtBearerDefaults.AuthenticationScheme]); // 403, not a cookie redirect
        }

        var user = await userManager.FindByIdAsync(id);
        if (user is null)
            return Results.NotFound();

        return Results.Ok(new
        {
            user.Id,
            user.UserName,
            user.Email,
            Roles = await userManager.GetRolesAsync(user),
        });
    }
}
