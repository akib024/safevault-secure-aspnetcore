using System.Security.Claims;
using SafeVault.Web.Validation;

namespace SafeVault.Web.Security;

/// <summary>
/// Structured security event log (OWASP A09 Security Logging and Alerting Failures).
/// <list type="bullet">
/// <item>Every event has a fixed numeric ID and a dotted name (e.g. 1000 / auth.login.success),
///   so a SIEM can filter, count and alert on it reliably instead of parsing message text.</item>
/// <item>All events go to one category, <see cref="Category"/>, which can be routed to its own
///   sink and kept at Information level even when other logging is turned down.</item>
/// <item>Each event records who (username + user ID), from where (client IP), how (web form or
///   API) and the request's trace ID, which links it to every other log line of that request.</item>
/// <item>Never logged: passwords, tokens, hashes, pepper keys, or usernames that didn't match an
///   account (they may be a password typed into the wrong box). Request-derived text is sanitized.</item>
/// </list>
/// Event ID ranges: 1000s authentication, 1010s tokens, 1020s access, 1030s admin, 1040s abuse.
/// </summary>
public sealed partial class SecurityEventLogger(ILoggerFactory loggerFactory, IHttpContextAccessor httpContextAccessor)
{
    public const string Category = "SafeVault.Security";
    public const string FormChannel = "form";
    public const string ApiChannel = "api";

    private readonly ILogger _logger = loggerFactory.CreateLogger(Category);

    private HttpContext? Http => httpContextAccessor.HttpContext;
    private string ClientIp => Http?.Connection.RemoteIpAddress?.ToString() ?? "n/a";
    private string TraceId => Http?.TraceIdentifier ?? "n/a";

    // ---------- Authentication ----------

    public void LoginSucceeded(string username, string userId, string channel) =>
        LogLoginSucceeded(username, userId, channel, ClientIp, TraceId);

    public void LoginFailed(string username, string userId, string reason, string channel) =>
        LogLoginFailed(username, userId, reason, channel, ClientIp, TraceId);

    public void LoginFailedUnknownUser(string channel) => LogLoginFailedUnknownUser(channel, ClientIp, TraceId);

    public void LoginRejectedInvalidInput(string channel) => LogLoginRejectedInvalidInput(channel, ClientIp, TraceId);

    public void AccountLockedOut(string username, string userId, string channel) =>
        LogAccountLockedOut(username, userId, channel, ClientIp, TraceId);

    public void LoggedOut(string username, string userId) => LogLoggedOut(username, userId, ClientIp, TraceId);

    public void Registered(string username, string userId, string role) => LogRegistered(username, userId, role, ClientIp, TraceId);

    // ---------- Tokens ----------

    public void TokensIssued(string username, string userId, string tokenId) =>
        LogTokensIssued(username, userId, tokenId, ClientIp, TraceId);

    public void TokensRefreshed(string username, string userId, Guid familyId) =>
        LogTokensRefreshed(username, userId, familyId, ClientIp, TraceId);

    public void RefreshRejected(string reason, string? userId = null) =>
        LogRefreshRejected(reason, userId ?? "n/a", ClientIp, TraceId);

    public void RefreshTokenReuse(string userId, Guid familyId) => LogRefreshTokenReuse(userId, familyId, ClientIp, TraceId);

    public void RefreshTokenRevoked(string userId) => LogRefreshTokenRevoked(userId, ClientIp, TraceId);

    // ---------- Access ----------

    public void AccessGranted(ClaimsPrincipal user, string resource) =>
        LogAccessGranted(LogSanitizer.Clean(resource), NameOf(user), IdOf(user), ClientIp, TraceId);

    public void AccessDeniedUnauthenticated(string resource) =>
        LogAccessDeniedUnauthenticated(LogSanitizer.Clean(resource), ClientIp, TraceId);

    public void AccessDeniedForbidden(ClaimsPrincipal user, string resource, string reason) =>
        LogAccessDeniedForbidden(LogSanitizer.Clean(resource), NameOf(user), IdOf(user), LogSanitizer.Clean(reason), ClientIp, TraceId);

    // ---------- Administration ----------

    public void RoleChanged(string actor, bool granted, string role, string target) =>
        LogRoleChanged(actor, granted ? "granted" : "revoked", role, target, ClientIp, TraceId);

    public void RoleChangeRejected(string actor, string reason) => LogRoleChangeRejected(actor, reason, ClientIp, TraceId);

    // ---------- Abuse and transport ----------

    public void RateLimited(string path) => LogRateLimited(LogSanitizer.Clean(path), ClientIp, TraceId);

    public void InsecureRequestRejected(string path) => LogInsecureRequestRejected(LogSanitizer.Clean(path), ClientIp, TraceId);

    private static string NameOf(ClaimsPrincipal user) => LogSanitizer.Clean(user.Identity?.Name) is { Length: > 0 } name ? name : "anonymous";
    private static string IdOf(ClaimsPrincipal user) => LogSanitizer.Clean(AuthorizationClaims.GetUserId(user)) is { Length: > 0 } id ? id : "n/a";

    // ---------- Event definitions (compile-time generated, structured) ----------

    [LoggerMessage(EventId = 1000, EventName = "auth.login.success", Level = LogLevel.Information,
        Message = "User {Username} authenticated via {Channel} (user {UserId}, ip {ClientIp}, trace {TraceId})")]
    private partial void LogLoginSucceeded(string username, string userId, string channel, string clientIp, string traceId);

    [LoggerMessage(EventId = 1001, EventName = "auth.login.failure", Level = LogLevel.Warning,
        Message = "Failed login for {Username} via {Channel}: {Reason} (user {UserId}, ip {ClientIp}, trace {TraceId})")]
    private partial void LogLoginFailed(string username, string userId, string reason, string channel, string clientIp, string traceId);

    [LoggerMessage(EventId = 1002, EventName = "auth.login.failure.unknown_user", Level = LogLevel.Warning,
        Message = "Failed login for an unknown username via {Channel} (ip {ClientIp}, trace {TraceId})")]
    private partial void LogLoginFailedUnknownUser(string channel, string clientIp, string traceId);

    [LoggerMessage(EventId = 1003, EventName = "auth.login.invalid_input", Level = LogLevel.Warning,
        Message = "Login rejected: input failed validation via {Channel} (ip {ClientIp}, trace {TraceId})")]
    private partial void LogLoginRejectedInvalidInput(string channel, string clientIp, string traceId);

    [LoggerMessage(EventId = 1004, EventName = "auth.lockout", Level = LogLevel.Warning,
        Message = "Account {Username} locked out after repeated failed logins via {Channel} (user {UserId}, ip {ClientIp}, trace {TraceId})")]
    private partial void LogAccountLockedOut(string username, string userId, string channel, string clientIp, string traceId);

    [LoggerMessage(EventId = 1005, EventName = "auth.logout", Level = LogLevel.Information,
        Message = "User {Username} logged out; all sessions and tokens revoked (user {UserId}, ip {ClientIp}, trace {TraceId})")]
    private partial void LogLoggedOut(string username, string userId, string clientIp, string traceId);

    [LoggerMessage(EventId = 1006, EventName = "auth.register", Level = LogLevel.Information,
        Message = "User {Username} registered with role {Role} (user {UserId}, ip {ClientIp}, trace {TraceId})")]
    private partial void LogRegistered(string username, string userId, string role, string clientIp, string traceId);

    [LoggerMessage(EventId = 1010, EventName = "auth.token.issued", Level = LogLevel.Information,
        Message = "Access and refresh tokens issued to {Username} (user {UserId}, token {TokenId}, ip {ClientIp}, trace {TraceId})")]
    private partial void LogTokensIssued(string username, string userId, string tokenId, string clientIp, string traceId);

    [LoggerMessage(EventId = 1011, EventName = "auth.token.refreshed", Level = LogLevel.Information,
        Message = "Tokens refreshed for {Username} (user {UserId}, family {FamilyId}, ip {ClientIp}, trace {TraceId})")]
    private partial void LogTokensRefreshed(string username, string userId, Guid familyId, string clientIp, string traceId);

    [LoggerMessage(EventId = 1012, EventName = "auth.refresh.failure", Level = LogLevel.Warning,
        Message = "Refresh token rejected: {Reason} (user {UserId}, ip {ClientIp}, trace {TraceId})")]
    private partial void LogRefreshRejected(string reason, string userId, string clientIp, string traceId);

    [LoggerMessage(EventId = 1013, EventName = "auth.refresh.reuse", Level = LogLevel.Critical,
        Message = "Refresh token reuse detected for user {UserId}: token family {FamilyId} revoked (ip {ClientIp}, trace {TraceId})")]
    private partial void LogRefreshTokenReuse(string userId, Guid familyId, string clientIp, string traceId);

    [LoggerMessage(EventId = 1014, EventName = "auth.refresh.revoked", Level = LogLevel.Information,
        Message = "Refresh token family revoked by client for user {UserId} (ip {ClientIp}, trace {TraceId})")]
    private partial void LogRefreshTokenRevoked(string userId, string clientIp, string traceId);

    [LoggerMessage(EventId = 1020, EventName = "access.granted", Level = LogLevel.Information,
        Message = "Access granted to {Resource} for {Username} (user {UserId}, ip {ClientIp}, trace {TraceId})")]
    private partial void LogAccessGranted(string resource, string username, string userId, string clientIp, string traceId);

    [LoggerMessage(EventId = 1021, EventName = "access.denied.unauthenticated", Level = LogLevel.Information,
        Message = "Access denied to {Resource}: not signed in (ip {ClientIp}, trace {TraceId})")]
    private partial void LogAccessDeniedUnauthenticated(string resource, string clientIp, string traceId);

    [LoggerMessage(EventId = 1022, EventName = "access.denied.forbidden", Level = LogLevel.Warning,
        Message = "Access denied to {Resource} for {Username}: {Reason} (user {UserId}, ip {ClientIp}, trace {TraceId})")]
    private partial void LogAccessDeniedForbidden(string resource, string username, string userId, string reason, string clientIp, string traceId);

    [LoggerMessage(EventId = 1030, EventName = "admin.role.changed", Level = LogLevel.Warning,
        Message = "Audit: {Actor} {Action} role {Role} for {Target} (ip {ClientIp}, trace {TraceId})")]
    private partial void LogRoleChanged(string actor, string action, string role, string target, string clientIp, string traceId);

    [LoggerMessage(EventId = 1031, EventName = "admin.role.change_rejected", Level = LogLevel.Warning,
        Message = "Audit: role change by {Actor} rejected: {Reason} (ip {ClientIp}, trace {TraceId})")]
    private partial void LogRoleChangeRejected(string actor, string reason, string clientIp, string traceId);

    [LoggerMessage(EventId = 1040, EventName = "abuse.rate_limited", Level = LogLevel.Warning,
        Message = "Rate limit exceeded on {Path} (ip {ClientIp}, trace {TraceId})")]
    private partial void LogRateLimited(string path, string clientIp, string traceId);

    [LoggerMessage(EventId = 1041, EventName = "transport.insecure_rejected", Level = LogLevel.Warning,
        Message = "Rejected plain-HTTP API request to {Path} (ip {ClientIp}, trace {TraceId})")]
    private partial void LogInsecureRequestRejected(string path, string clientIp, string traceId);
}
