using System.ComponentModel.DataAnnotations;
using SafeVault.Helpers;

namespace SafeVault.Web.Validation;

/// <summary>
/// Allow-list rule for usernames, shared by the forms, the API and Identity: ASCII letters,
/// digits and @ # $ only, up to 100 characters. Anything else, including quotes, semicolons,
/// angle brackets, whitespace, control characters and look-alike Unicode letters, is rejected
/// before it reaches any logic.
/// </summary>
public sealed class SafeUsernameAttribute() : ValidationAttribute(Message)
{
    public const string Message =
        "Username may contain only letters, digits and @#$ (A-Z, 0-9; up to 100 characters).";

    public override bool IsValid(object? value) =>
        value is null // [Required] reports missing values
        || value is string s && s.Length <= InputSanitizer.MaxFieldLength && ValidationHelpers.IsValidInput(s);
}

/// <summary>
/// A refresh token is exactly 32 random bytes in base64url: 43 characters from [A-Za-z0-9_-].
/// Anything else can't be a token we issued, so it is rejected by format before the database
/// is queried.
/// </summary>
public sealed class RefreshTokenFormatAttribute() : RegularExpressionAttribute("^[A-Za-z0-9_-]{43}$")
{
    public override string FormatErrorMessage(string name) => "The refresh token is malformed.";
}

/// <summary>
/// For free text that users write (titles, notes). Any printable character is allowed, including
/// &lt; &gt; " ' &amp;, because the text is HTML-encoded when displayed, never trusted as markup.
/// Rejected: control characters (NUL, ESC, ...), which break storage, logs and terminals, and
/// Unicode bidirectional overrides (U+202A–U+202E, U+2066–U+2069), which can make displayed text
/// read differently from what it really contains (e.g. "invoice‮fdp.exe").
/// </summary>
public sealed class SafeTextAttribute(bool allowLineBreaks = false) : ValidationAttribute
{
    public bool AllowLineBreaks { get; } = allowLineBreaks;

    public override bool IsValid(object? value) =>
        value is not string text || text.All(c => IsAllowed(c, AllowLineBreaks));

    public override string FormatErrorMessage(string name) =>
        $"{name} contains characters that aren't allowed (control or text-direction characters).";

    private static bool IsAllowed(char c, bool allowLineBreaks) =>
        !(c is >= '‪' and <= '‮' or >= '⁦' and <= '⁩')
        && (!char.IsControl(c) || allowLineBreaks && c is '\r' or '\n' || c == '\t' && allowLineBreaks);
}

/// <summary>
/// A link users may store: an absolute http:// or https:// URL, nothing else.
/// <para>
/// Razor HTML-encodes attribute values, but encoding does not make a URL safe: an encoded
/// <c>href="javascript:alert(1)"</c> still runs when clicked. So the scheme must be checked, and
/// only http/https are allowed (no javascript:, data:, vbscript:, file:, protocol-relative //host,
/// or relative paths). Credentials in the URL are rejected too: "https://bank.example@evil.example"
/// looks like a bank link but actually goes to evil.example.
/// </para>
/// </summary>
public sealed class SafeHttpUrlAttribute : ValidationAttribute
{
    public const int MaxLength = 2000;

    // Characters RFC 3986 never allows unencoded in a URL. .NET's Uri would silently percent-encode
    // them, but a URL that arrives containing raw quotes or angle brackets (e.g.
    // https://ok.example/"><script>...) is an attack attempt, not a link: reject it outright.
    private static readonly HashSet<char> NotAllowedInUrls = ['"', '<', '>', '`', '\\', '^', '{', '}', '|'];

    public override bool IsValid(object? value) => value is null or "" || value is string s && TryParse(s, out _);

    public override string FormatErrorMessage(string name) => $"{name} must be a full http:// or https:// address.";

    public static bool TryParse(string? text, [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out Uri? uri)
    {
        uri = null;
        if (string.IsNullOrEmpty(text) || text.Length > MaxLength
            || text.Any(c => char.IsControl(c) || char.IsWhiteSpace(c) || NotAllowedInUrls.Contains(c)))
            return false;

        return Uri.TryCreate(text, UriKind.Absolute, out uri)
            && (uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeHttp)
            && !string.IsNullOrEmpty(uri.Host)
            && string.IsNullOrEmpty(uri.UserInfo);
    }
}

/// <summary>Makes request-derived text safe to write to logs (OWASP: log injection / forging).</summary>
public static class LogSanitizer
{
    /// <summary>
    /// Replaces control characters (CR, LF, tab, ESC, ...) with '?' and truncates, so a value like
    /// "/api/x%0D%0AINFO: admin logged in" can't start a fake log line or inject terminal escapes.
    /// </summary>
    public static string Clean(string? value, int maxLength = 200)
    {
        if (string.IsNullOrEmpty(value))
            return string.Empty;

        var cleaned = string.Create(Math.Min(value.Length, maxLength), value, (span, source) =>
        {
            for (int i = 0; i < span.Length; i++)
                span[i] = char.IsControl(source[i]) ? '?' : source[i];
        });
        return value.Length > maxLength ? cleaned + "…" : cleaned;
    }
}
