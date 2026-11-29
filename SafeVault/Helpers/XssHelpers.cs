using System.Net;
using System.Text.RegularExpressions;

namespace SafeVault.Helpers;

/// <summary>
/// Detects and removes cross-site scripting (XSS) payloads from free-text input.
/// This is defence in depth: the primary defences remain allow-list validation
/// (<see cref="ValidationHelpers"/>) on the way in and HTML encoding
/// (<see cref="InputSanitizer.EncodeForHtml"/>) on the way out.
/// </summary>
public static partial class XssHelpers
{
    /// <summary>
    /// Returns false if the input contains an HTML tag, an inline event handler (onerror=, onload=…)
    /// or a script URL scheme (javascript:, vbscript:, data:text/html), including when these are
    /// hidden with HTML entities, URL encoding, mixed case or embedded whitespace.
    /// </summary>
    public static bool IsValidXSSInput(string? input)
    {
        if (string.IsNullOrEmpty(input))
            return true;

        try
        {
            if (!TryFullyDecode(input, out string decoded))
                return false; // absurdly deep encoding: only an attacker does that
            string compact = WhitespaceOrControl().Replace(decoded, string.Empty); // "java\tscript:" -> "javascript:"

            return !HtmlTag().IsMatch(decoded)
                && !EventHandler().IsMatch(decoded)
                && !ScriptScheme().IsMatch(compact);
        }
        catch (RegexMatchTimeoutException)
        {
            return false; // input crafted to make the regex hang is treated as malicious (fail closed)
        }
    }

    /// <summary>
    /// Removes XSS payloads and returns plain text: script/style/iframe blocks are dropped with
    /// their contents, all other tags are stripped, and event handlers and script URL schemes are
    /// removed. Repeats until nothing changes, so nested tricks like "&lt;scr&lt;script&gt;ipt&gt;"
    /// can't reassemble a tag.
    /// </summary>
    /// <remarks>
    /// The result is <b>plain text, not HTML</b>: entities are decoded, so it may contain raw
    /// <c>&lt;</c>, <c>&amp;</c> and quotes ("&amp;lt;3" becomes "&lt;3"). It is NOT safe to write into a
    /// page as-is; always output it through Razor's <c>@</c> or <see cref="InputSanitizer.EncodeForHtml"/>.
    /// A blocklist like this can never be complete. It is a second line of defence, never a
    /// replacement for output encoding.
    /// </remarks>
    public static string RemoveXss(string? input)
    {
        if (string.IsNullOrEmpty(input))
            return string.Empty;

        try
        {
            if (!TryFullyDecode(input, out string decoded))
                return string.Empty; // fail closed
            string text = ControlChars().Replace(decoded, string.Empty);
            string previous;
            do
            {
                previous = text;
                text = DangerousBlock().Replace(text, string.Empty);
                text = HtmlTag().Replace(text, string.Empty);
                text = EventHandlerWithValue().Replace(text, string.Empty);
                text = SpacedScriptScheme().Replace(text, string.Empty);
            } while (text != previous);

            return text.Trim();
        }
        catch (RegexMatchTimeoutException)
        {
            return string.Empty; // fail closed: drop input we couldn't safely clean
        }
    }

    private const int MaxDecodeRounds = 10;

    /// <summary>
    /// Undoes HTML-entity and URL encoding until the text stops changing, so payloads hidden
    /// under any number of encoding layers can't slip past. (Previously capped at 3 layers, so
    /// "&amp;amp;amp;amp;lt;script&gt;" survived as "&amp;lt;script&gt;".) Each round can only
    /// shorten the text, so this always ends; input that is still changing after
    /// <see cref="MaxDecodeRounds"/> rounds is treated as hostile and the call fails closed.
    /// </summary>
    private static bool TryFullyDecode(string input, out string decoded)
    {
        decoded = input;
        for (int i = 0; i < MaxDecodeRounds; i++)
        {
            string next = WebUtility.HtmlDecode(Uri.UnescapeDataString(decoded));
            if (next == decoded)
                return true;
            decoded = next;
        }
        return false;
    }

    private const RegexOptions Options = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
    private const int TimeoutMs = 200; // guards against regex denial of service

    // Anything a browser would parse as a tag: <script, </div, <!--, <?xml, or an unclosed "<img src=x".
    [GeneratedRegex(@"</?[a-z!?][^>]*>?", Options, TimeoutMs)]
    private static partial Regex HtmlTag();

    [GeneratedRegex(@"<(script|style|iframe|object|embed|noscript|template)\b[^>]*>.*?</\1\s*>",
        Options | RegexOptions.Singleline, TimeoutMs)]
    private static partial Regex DangerousBlock();

    [GeneratedRegex(@"\bon[a-z]+\s*=", Options, TimeoutMs)]
    private static partial Regex EventHandler();

    [GeneratedRegex(@"\bon[a-z]+\s*=\s*(""[^""]*""|'[^']*'|[^\s>]*)", Options, TimeoutMs)]
    private static partial Regex EventHandlerWithValue();

    [GeneratedRegex(@"javascript:|vbscript:|data:text/html", Options, TimeoutMs)]
    private static partial Regex ScriptScheme();

    [GeneratedRegex(@"j\s*a\s*v\s*a\s*s\s*c\s*r\s*i\s*p\s*t\s*:|v\s*b\s*s\s*c\s*r\s*i\s*p\s*t\s*:|d\s*a\s*t\s*a\s*:\s*t\s*e\s*x\s*t\s*/\s*h\s*t\s*m\s*l",
        Options, TimeoutMs)]
    private static partial Regex SpacedScriptScheme();

    [GeneratedRegex(@"[\s\p{Cc}]+", RegexOptions.None, TimeoutMs)]
    private static partial Regex WhitespaceOrControl();

    // Control characters except tab, newline and carriage return (e.g. the null byte in "<scr\0ipt>").
    [GeneratedRegex(@"[\p{Cc}-[\t\n\r]]", RegexOptions.None, TimeoutMs)]
    private static partial Regex ControlChars();
}
