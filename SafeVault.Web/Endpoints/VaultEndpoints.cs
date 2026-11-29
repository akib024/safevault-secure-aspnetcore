using System.Security.Claims;
using SafeVault.Web.Security;

namespace SafeVault.Web.Endpoints;

/// <summary>
/// Vault API, restricted to the Admin and User roles; Guests get 403. Returns only the caller's
/// own items. JSON output is safe for user content: the serializer is configured (Program.cs) to
/// escape &lt; &gt; &amp; ' " as \uXXXX, and the response is served as application/json with nosniff.
/// </summary>
public static class VaultEndpoints
{
    public static IEndpointRouteBuilder MapVaultEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapGet("/api/vault", async (ClaimsPrincipal caller, VaultService vault) =>
        {
            string ownerId = AuthorizationClaims.GetUserId(caller)!; // guaranteed by the ApiVaultAccess policy
            var items = await vault.ListAsync(ownerId);
            return Results.Ok(new
            {
                Owner = caller.Identity?.Name,
                Items = items.Select(i => new { i.Id, i.Title, i.Notes, Url = i.Link?.AbsoluteUri, i.CreatedAtUtc }),
            });
        })
        .RequireAuthorization(Policies.ApiVaultAccess);

        return app;
    }
}
