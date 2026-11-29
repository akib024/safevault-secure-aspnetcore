using System.Net;
using System.Text.RegularExpressions;

namespace SafeVault.Helpers;

/// <summary>
/// Cleans web-form input before it is used, and encodes data before it is rendered.
/// </summary>
public static partial class InputSanitizer
{
    public const int MaxFieldLength = 100; // matches VARCHAR(100) in database.sql

    /// <summary>
    /// Strips every character that is not a letter, digit, or allowed special character,
    /// then truncates to <see cref="MaxFieldLength"/>. "&lt;script&gt;bob" becomes "scriptbob".
    /// </summary>
    /// <remarks>
    /// Do not use this for identifiers. Stripping maps different inputs onto the same name:
    /// "ad'min", "ad min" and "a&lt;d&gt;min" all become "admin", so an attacker's input can land on
    /// someone else's account. Validate and reject instead (<see cref="ValidationHelpers.IsValidInput"/>).
    /// </remarks>
    [Obsolete("Stripping characters from identifiers causes collisions (\"ad'min\" → \"admin\"). " +
              "Validate and reject with ValidationHelpers.IsValidInput instead.")]
    public static string SanitizeUsername(string? input,
        string allowedSpecialCharacters = ValidationHelpers.DefaultAllowedSpecialCharacters)
    {
        if (string.IsNullOrWhiteSpace(input))
            return string.Empty;

        var allowed = allowedSpecialCharacters.ToHashSet();
        return new string(input
            .Where(c => char.IsLetterOrDigit(c) || allowed.Contains(c))
            .Take(MaxFieldLength)
            .ToArray());
    }

    /// <summary>
    /// Trims and lower-cases an email and returns it only if it is a plain, well-formed address;
    /// otherwise returns null. Emails are rejected rather than "repaired", because silently
    /// rewriting an address could point it at someone else's inbox.
    /// </summary>
    public static string? SanitizeEmail(string? input)
    {
        if (string.IsNullOrWhiteSpace(input))
            return null;

        var email = input.Trim().ToLowerInvariant();
        try
        {
            return email.Length <= MaxFieldLength && EmailPattern().IsMatch(email) ? email : null;
        }
        catch (RegexMatchTimeoutException)
        {
            return null; // fail closed
        }
    }

    /// <summary>
    /// HTML-encodes text before it is written into a page, so stored data such as
    /// "&lt;script&gt;" is displayed as text and never executed (XSS defence on output).
    /// </summary>
    public static string EncodeForHtml(string? input) => WebUtility.HtmlEncode(input ?? string.Empty);

    [GeneratedRegex(@"^[a-z0-9._%+-]+@[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}$",
        RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    private static partial Regex EmailPattern();
}
