using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;

namespace SafeVault.Web.Security;

/// <summary>
/// All authorization policies in one place (OWASP A01 Broken Access Control).
/// </summary>
public static class AuthorizationSetup
{
    public static IServiceCollection AddSafeVaultAuthorization(this IServiceCollection services)
    {
        // Scoped, because the handlers query the database through UserManager.
        services.AddScoped<IAuthorizationHandler, ActiveUserHandler>();
        services.AddScoped<IAuthorizationHandler, SelfOrAdminHandler>();

        // Signed in, and the account is still active with an unrevoked session (checked in the database).
        var activeUser = new AuthorizationPolicyBuilder()
            .RequireAuthenticatedUser()
            .AddRequirements(new ActiveUserRequirement())
            .Build();

        services.AddAuthorizationBuilder()
            // ----- Razor Pages: login cookie, with roles and revocation checked live -----
            .AddPolicy(Policies.RequireAdmin, policy => policy
                .RequireAuthenticatedUser()
                .AddRequirements(new ActiveUserRequirement(Roles.Admin)))
            .AddPolicy(Policies.VaultAccess, policy => policy
                .RequireAuthenticatedUser()
                .AddRequirements(new ActiveUserRequirement(Roles.Admin, Roles.User)))

            // Used by a plain [Authorize] (e.g. the Profile page).
            .SetDefaultPolicy(activeUser)

            // ----- API: bearer token only, account state and roles checked live -----
            .AddPolicy(Policies.ApiUser, ApiPolicy(new ActiveUserRequirement()))
            .AddPolicy(Policies.ApiVaultAccess, ApiPolicy(new ActiveUserRequirement(Roles.Admin, Roles.User)))
            .AddPolicy(Policies.ApiAdmin, ApiPolicy(new ActiveUserRequirement(Roles.Admin)))
            .AddPolicy(Policies.SelfOrAdmin, ApiPolicy(new ActiveUserRequirement(), new SelfOrAdminRequirement()))

            // Deny by default: any page or endpoint without its own rule requires a signed-in user.
            // A new page that someone forgets to protect is therefore closed, not open.
            // Public pages opt out explicitly with [AllowAnonymous].
            .SetFallbackPolicy(activeUser);

        return services;
    }

    /// <summary>
    /// API policies authenticate only with the JWT bearer scheme. The login cookie is never
    /// accepted, because browsers attach cookies to cross-site requests automatically (CSRF),
    /// and failures return 401/403 instead of redirecting to the login page.
    /// </summary>
    private static AuthorizationPolicy ApiPolicy(params IAuthorizationRequirement[] requirements) =>
        new AuthorizationPolicyBuilder(JwtBearerDefaults.AuthenticationScheme)
            .RequireAuthenticatedUser()
            .AddRequirements(requirements)
            .Build();
}
