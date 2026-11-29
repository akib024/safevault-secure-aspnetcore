namespace SafeVault.Helpers;

/// <summary>
/// Password rules following OWASP ASVS / NIST SP 800-63B (OWASP A07 Authentication Failures):
/// length matters, composition rules don't. Every character is allowed, including spaces and
/// symbols, so passphrases work. That is safe because passwords are only ever hashed,
/// never placed in SQL or HTML.
/// </summary>
public static class PasswordPolicy
{
    public const int MinLength = 12;
    public const int MaxLength = 128; // upper bound stops huge inputs being used to burn CPU while hashing

    // A real deployment should check a breached-password list (e.g. Have I Been Pwned k-anonymity API).
    private static readonly HashSet<string> CommonPasswords = new(StringComparer.OrdinalIgnoreCase)
    {
        "password1234", "123456789012", "qwertyuiop12", "letmein12345", "welcome12345",
        "administrator", "passwordpassword", "iloveyou1234", "changeme1234", "safevault123",
    };

    /// <summary>Returns a user-facing message for each rule the password breaks; empty if it is acceptable.</summary>
    public static IReadOnlyList<string> GetViolations(string? password, string? username)
    {
        if (string.IsNullOrWhiteSpace(password))
            return ["Password is required."];

        var violations = new List<string>();
        if (password.Length < MinLength)
            violations.Add($"Password must be at least {MinLength} characters.");
        if (password.Length > MaxLength)
            violations.Add($"Password must be at most {MaxLength} characters.");
        if (!string.IsNullOrEmpty(username) && password.Contains(username, StringComparison.OrdinalIgnoreCase))
            violations.Add("Password must not contain the username.");
        if (CommonPasswords.Contains(password))
            violations.Add("This password is too common. Choose a longer, less predictable passphrase.");
        return violations;
    }

    public static bool IsAcceptable(string? password, string? username) => GetViolations(password, username).Count == 0;
}
