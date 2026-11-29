namespace SafeVault.Models;

/// <summary>
/// Minimal user data for search results. Email is left out so a search can't be used
/// to harvest other users' addresses (OWASP A01 Broken Access Control: data minimisation).
/// </summary>
public sealed record UserSummary(int UserId, string Username);
