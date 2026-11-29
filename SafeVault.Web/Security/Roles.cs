namespace SafeVault.Web.Security;

/// <summary>
/// The fixed set of SafeVault roles. Only these can be assigned, so nobody can invent new
/// roles through the admin tools.
/// </summary>
public static class Roles
{
    /// <summary>Full access, including the Admin Dashboard and role management.</summary>
    public const string Admin = "Admin";

    /// <summary>Standard account: can use their vault. Given to every new registration.</summary>
    public const string User = "User";

    /// <summary>Restricted, read-only account: can sign in and see their profile, but not open the vault.</summary>
    public const string Guest = "Guest";

    public static readonly IReadOnlyList<string> All = [Admin, User, Guest];

    public static bool IsKnown([System.Diagnostics.CodeAnalysis.NotNullWhen(true)] string? role) =>
        role is not null && All.Contains(role, StringComparer.Ordinal);
}

/// <summary>Named authorization policies, so pages and endpoints state *what* they need, not role lists.</summary>
public static class Policies
{
    // ----- Razor Pages (login cookie) -----

    /// <summary>Admin role.</summary>
    public const string RequireAdmin = nameof(RequireAdmin);

    /// <summary>Admin or User role: anyone allowed to open a vault. Guests are excluded.</summary>
    public const string VaultAccess = nameof(VaultAccess);

    // ----- API (JWT bearer token only; roles re-checked against the database) -----

    /// <summary>Any signed-in account that still exists and isn't locked out.</summary>
    public const string ApiUser = nameof(ApiUser);

    /// <summary>Admin or User role.</summary>
    public const string ApiVaultAccess = nameof(ApiVaultAccess);

    /// <summary>Admin role.</summary>
    public const string ApiAdmin = nameof(ApiAdmin);

    /// <summary>
    /// Resource-based: the caller is the user being accessed, or an admin. Checked in the
    /// endpoint with IAuthorizationService, because the target user ID comes from the route.
    /// </summary>
    public const string SelfOrAdmin = nameof(SelfOrAdmin);
}
