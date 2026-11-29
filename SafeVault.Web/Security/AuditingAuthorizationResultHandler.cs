using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;

namespace SafeVault.Web.Security;

/// <summary>
/// Sees the outcome of every authorization decision made by the middleware and logs it in one
/// place, so no page or endpoint can forget to:
/// <list type="bullet">
/// <item>every denial: not signed in (401 / login redirect) or forbidden (403 / Access Denied),
///   with the handlers' reasons, e.g. "lacks role Admin" or "session or token revoked";</item>
/// <item>successful access to sensitive resources (the vault and admin tools). Routine
///   authenticated pages aren't logged, to keep the log useful.</item>
/// </list>
/// Public ([AllowAnonymous]) endpoints never reach this handler, so they produce no noise.
/// </summary>
public sealed class AuditingAuthorizationResultHandler(SecurityEventLogger events) : IAuthorizationMiddlewareResultHandler
{
    private static readonly HashSet<string> SensitivePolicies =
        [Policies.RequireAdmin, Policies.VaultAccess, Policies.ApiAdmin, Policies.ApiVaultAccess];

    private readonly AuthorizationMiddlewareResultHandler _default = new();

    public async Task HandleAsync(RequestDelegate next, HttpContext context, AuthorizationPolicy policy, PolicyAuthorizationResult result)
    {
        string resource = Describe(context);

        if (result.Challenged)
            events.AccessDeniedUnauthenticated(resource);
        else if (result.Forbidden)
            events.AccessDeniedForbidden(context.User, resource, ReasonFor(result));
        else if (result.Succeeded && IsSensitive(context))
            events.AccessGranted(context.User, resource);

        await _default.HandleAsync(next, context, policy, result); // the usual 401/403/redirect/next behaviour
    }

    private static string ReasonFor(PolicyAuthorizationResult result)
    {
        var reasons = result.AuthorizationFailure?.FailureReasons.Select(r => r.Message).ToList() ?? [];
        return reasons.Count > 0 ? string.Join("; ", reasons) : "policy requirements not met";
    }

    private static bool IsSensitive(HttpContext context) =>
        context.GetEndpoint()?.Metadata.GetOrderedMetadata<IAuthorizeData>()
            .Any(a => a.Policy is not null && SensitivePolicies.Contains(a.Policy)) == true;

    internal static string Describe(HttpContext context)
    {
        string route = context.GetEndpoint() is RouteEndpoint { RoutePattern.RawText: { } raw } ? "/" + raw.TrimStart('/') : context.Request.Path.ToString();
        return $"{context.Request.Method} {route}";
    }
}
