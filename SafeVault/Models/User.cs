namespace SafeVault.Models;

/// <summary>
/// Public view of a user. Deliberately has no PasswordHash, so the hash can't leak
/// through APIs, logs or pages that display user data.
/// </summary>
public sealed record User(int UserId, string Username, string Email);
