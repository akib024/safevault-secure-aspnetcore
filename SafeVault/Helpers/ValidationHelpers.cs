namespace SafeVault.Helpers;

/// <summary>
/// Allow-list based input validation for SafeVault identifiers (usernames).
/// Rejects any input containing characters outside the permitted set,
/// which blocks common SQL injection (', ", ;, --) and XSS (&lt;, &gt;, /, =) payloads.
/// </summary>
public static class ValidationHelpers
{
    /// <summary>The special characters SafeVault permits by default: @, # and $.</summary>
    public const string DefaultAllowedSpecialCharacters = "@#$";

    /// <summary>
    /// Returns true only if <paramref name="input"/> is non-empty and every character is an
    /// ASCII letter (A–Z, a–z), an ASCII digit (0–9), or one of <paramref name="allowedSpecialCharacters"/>.
    /// <para>
    /// ASCII only, on purpose: <see cref="char.IsLetterOrDigit(char)"/> accepts letters and digits from
    /// every script, which lets attackers register look-alike names such as "аdmin" (Cyrillic а),
    /// "ａｄｍｉｎ" (full-width) or "admın" (dotless ı) that display exactly like "admin" and can be
    /// used to impersonate other users (homoglyph spoofing).
    /// </para>
    /// </summary>
    public static bool IsValidInput(string? input, string allowedSpecialCharacters = DefaultAllowedSpecialCharacters)
    {
        if (string.IsNullOrEmpty(input))
            return false;

        var validCharacters = (allowedSpecialCharacters ?? string.Empty).ToHashSet();

        return input.All(c => char.IsAsciiLetterOrDigit(c) || validCharacters.Contains(c));
    }
}
