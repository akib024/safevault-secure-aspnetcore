using Microsoft.AspNetCore.Identity;

namespace SafeVault.Web.Security;

/// <summary>
/// Runs at startup: makes sure the Admin, User and Guest roles exist and, if configured,
/// creates the first administrator account.
/// </summary>
public static class RoleSeeder
{
    public static async Task SeedAsync(IServiceProvider services)
    {
        using var scope = services.CreateScope();
        var provider = scope.ServiceProvider;
        var roleManager = provider.GetRequiredService<RoleManager<IdentityRole>>();
        var logger = provider.GetRequiredService<ILoggerFactory>().CreateLogger(typeof(RoleSeeder));

        foreach (var role in Roles.All)
        {
            if (await roleManager.RoleExistsAsync(role))
                continue;

            var created = await roleManager.CreateAsync(new IdentityRole(role));
            if (!created.Succeeded)
                throw new InvalidOperationException($"Could not create role '{role}'.");
            logger.LogInformation("Created role {Role}", role);
        }

        await SeedAdminAsync(provider, logger);
    }

    /// <summary>
    /// Nobody can open the Admin Dashboard until someone is an admin, so the first admin comes
    /// from configuration: Seed:AdminUsername, Seed:AdminEmail and Seed:AdminPassword. Keep the
    /// password in user-secrets or an environment variable, never in appsettings.json.
    /// </summary>
    private static async Task SeedAdminAsync(IServiceProvider provider, ILogger logger)
    {
        var seed = provider.GetRequiredService<IConfiguration>().GetSection("Seed");
        string? username = seed["AdminUsername"];
        if (string.IsNullOrWhiteSpace(username))
            return;

        string? email = seed["AdminEmail"];
        string? password = seed["AdminPassword"];
        if (string.IsNullOrWhiteSpace(email) || string.IsNullOrWhiteSpace(password))
            throw new InvalidOperationException("Seed:AdminEmail and Seed:AdminPassword are required when Seed:AdminUsername is set.");

        var userManager = provider.GetRequiredService<UserManager<IdentityUser>>();
        var admin = await userManager.FindByNameAsync(username);
        if (admin is null)
        {
            admin = new IdentityUser { UserName = username, Email = email };
            var created = await userManager.CreateAsync(admin, password); // same validators and Argon2 hashing as registration
            if (!created.Succeeded)
                throw new InvalidOperationException("Could not create the seed admin: " +
                    string.Join(" ", created.Errors.Select(e => e.Description)));
            logger.LogInformation("Created seed admin account {Username}", username);
        }

        if (!await userManager.IsInRoleAsync(admin, Roles.Admin))
        {
            await userManager.AddToRoleAsync(admin, Roles.Admin);
            logger.LogWarning("Audit: granted role {Role} to {Username} from configuration", Roles.Admin, username);
        }
    }
}
