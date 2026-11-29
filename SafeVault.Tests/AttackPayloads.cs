using System.Text.RegularExpressions;
using AngleSharp.Html.Parser;
using NUnit.Framework;

namespace SafeVault.Tests;

/// <summary>
/// Shared attack corpus for the attack-simulation tests: real-world SQL injection and XSS
/// payloads, including evasion variants (encoding, case, Unicode look-alike quotes, nesting).
/// Every payload is fired at every input the application accepts.
/// </summary>
public static partial class AttackPayloads
{
    public sealed record Payload(string Label, string Value)
    {
        public override string ToString() => Label;
    }

    public static readonly Payload[] SqlInjection =
    [
        new("tautology", "' OR '1'='1"),
        new("tautology-comment", "' OR 1=1 --"),
        new("admin-comment", "admin'--"),
        new("hash-comment", "admin'#"),
        new("block-comment", "admin'/*"),
        new("stacked-drop-users", "'; DROP TABLE AspNetUsers; --"),
        new("stacked-delete-vault", "x'; DELETE FROM VaultItems; --"),
        new("union-dump-hashes", "' UNION SELECT Id, PasswordHash, Email FROM AspNetUsers --"),
        new("blind-boolean", "alice' AND SUBSTR((SELECT PasswordHash FROM AspNetUsers LIMIT 1),1,1)='$' --"),
        new("time-based-sqlite", "' OR randomblob(300000000) --"),
        new("time-based-sqlserver", "'; WAITFOR DELAY '0:0:5' --"),
        new("error-based", "' AND 1=CONVERT(int, (SELECT @@version)) --"),
        new("double-quote", "\" OR \"\"=\""),
        new("numeric", "1 OR 1=1"),
        new("url-encoded", "%27%20OR%20%271%27%3D%271"),
        new("unicode-modifier-quote", "ʼ OR ʼ1ʼ=ʼ1"),
        new("fullwidth-quote", "＇ OR ＇1＇=＇1"),
        new("null-byte", "alice\u0000' OR '1'='1"),
        new("like-wildcard-all", "%"),
        new("like-wildcard-chars", "a_c%"),
    ];

    public static readonly Payload[] Xss =
    [
        new("script-tag", "<script>alert('xss')</script>"),
        new("img-onerror", "<img src=x onerror=alert(1)>"),
        new("svg-onload", "<svg/onload=alert(1)>"),
        new("attribute-breakout", "\"><script>alert(1)</script>"),
        new("single-quote-breakout", "' onmouseover='alert(1)"),
        new("autofocus-onfocus", "\" autofocus onfocus=\"alert(1)"),
        new("iframe-javascript", "<iframe src=\"javascript:alert(1)\"></iframe>"),
        new("body-onload", "<body onload=alert(document.cookie)>"),
        new("uppercase", "<SCRIPT>alert(1)</SCRIPT>"),
        new("nested-tags", "<scr<script>ipt>alert(1)</scr</script>ipt>"),
        new("entity-encoded", "&lt;script&gt;alert(1)&lt;/script&gt;"),
        new("polyglot", "jaVasCript:/*-/*`/*\\`/*'/*\"/**/(/* */oNcliCk=alert() )//</stYle/</titLe/</teXtarEa/</scRipt/--!>\\x3csVg/<sVg/oNloAd=alert()//>\\x3e"),
        new("template-injection", "{{constructor.constructor('alert(1)')()}}"),
        new("css-javascript-url", "<div style=\"background:url(javascript:alert(1))\">"),
        new("data-uri-link", "<a href=\"data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==\">x</a>"),
        new("textarea-breakout", "</textarea><script>alert(1)</script>"),
        new("title-breakout", "</title><script>alert(1)</script>"),
        new("meta-refresh", "<meta http-equiv=\"refresh\" content=\"0;url=javascript:alert(1)\">"),
    ];

    public static readonly Payload[] DangerousUrls =
    [
        new("javascript", "javascript:alert(document.cookie)"),
        new("javascript-mixed-case", "JaVaScRiPt:alert(1)"),
        new("javascript-leading-space", "  javascript:alert(1)"),
        new("javascript-newline", "java\nscript:alert(1)"),
        new("javascript-entity", "javascript&colon;alert(1)"),
        new("data-html", "data:text/html,<script>alert(1)</script>"),
        new("vbscript", "vbscript:msgbox(1)"),
        new("protocol-relative", "//evil.example/phish"),
        new("credentials-spoof", "https://bank.example@evil.example/"),
        new("quote-breakout-in-url", "https://ok.example/\"><script>alert(1)</script>"),
    ];

    public static IEnumerable<TestCaseData> SqlInjectionCases() =>
        SqlInjection.Select(p => new TestCaseData(p.Value).SetArgDisplayNames(p.Label));

    public static IEnumerable<TestCaseData> XssCases() =>
        Xss.Select(p => new TestCaseData(p.Value).SetArgDisplayNames(p.Label));

    public static IEnumerable<TestCaseData> DangerousUrlCases() =>
        DangerousUrls.Select(p => new TestCaseData(p.Value).SetArgDisplayNames(p.Label));

    // ---------- Shared verdicts ----------

    private static readonly HtmlParser Parser = new();

    private static readonly HashSet<string> ActiveElements =
        ["script", "iframe", "frame", "frameset", "object", "embed", "applet", "svg", "math", "img", "base", "style", "link-import"];

    private static readonly HashSet<string> UrlAttributes =
        ["href", "src", "action", "formaction", "data", "xlink:href", "poster", "background"];

    /// <summary>
    /// Parses the response with a real HTML5 parser (the same algorithm browsers use) and fails if
    /// the resulting page contains anything that could run script: script/frame/object/svg/img/style
    /// elements, any on* event-handler attribute, a javascript:/vbscript:/data: URL in a link or
    /// source attribute, a CSS javascript: URL, a meta refresh, or attributes on &lt;body&gt;.
    /// SafeVault's own pages contain none of these, so any hit means an injection got through.
    /// Text that merely looks dangerous inside an attribute value or text node (correctly encoded)
    /// is not flagged, because the parser knows it's inert text.
    /// </summary>
    public static void AssertNoActiveContent(string html, string context) =>
        Assert.That(FindActiveContent(html), Is.Empty, $"active content injected ({context})");

    /// <summary>Everything in the parsed page that could run script (see <see cref="AssertNoActiveContent"/>).</summary>
    public static List<string> FindActiveContent(string html)
    {
        var document = Parser.ParseDocument(html);
        var findings = new List<string>();

        foreach (var element in document.All)
        {
            string tag = element.LocalName;
            if (ActiveElements.Contains(tag))
                findings.Add($"<{tag}> element");
            if (tag == "meta" && element.HasAttribute("http-equiv"))
                findings.Add("<meta http-equiv> (refresh/redirect)");

            foreach (var attribute in element.Attributes)
            {
                if (attribute.Name.StartsWith("on", StringComparison.OrdinalIgnoreCase))
                    findings.Add($"<{tag} {attribute.Name}=...> event handler");
                if (UrlAttributes.Contains(attribute.Name) && IsScriptUrl(attribute.Value))
                    findings.Add($"<{tag} {attribute.Name}=\"{attribute.Value}\"> script URL");
                if (attribute.Name == "style" && attribute.Value.Contains("javascript:", StringComparison.OrdinalIgnoreCase))
                    findings.Add($"<{tag} style> with javascript: URL");
            }
        }

        if (document.Body is { Attributes.Length: > 0 } body)
            findings.Add($"<body> has attributes: {string.Join(", ", body.Attributes.Select(a => a.Name))}");

        return findings;
    }

    /// <summary>Browsers ignore whitespace and control characters inside a URL scheme ("java\tscript:").</summary>
    private static bool IsScriptUrl(string value)
    {
        string compact = new(value.Where(c => !char.IsWhiteSpace(c) && !char.IsControl(c)).ToArray());
        return compact.StartsWith("javascript:", StringComparison.OrdinalIgnoreCase)
            || compact.StartsWith("vbscript:", StringComparison.OrdinalIgnoreCase)
            || compact.StartsWith("data:", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>No server error, and no database or stack-trace details leaked to the attacker.</summary>
    public static void AssertNoErrorLeak(int statusCode, string body, string context)
    {
        Assert.That(statusCode, Is.LessThan(500), $"server error ({context})");
        Assert.That(ErrorLeakPattern().IsMatch(body), Is.False, $"internal error details leaked ({context}): {ErrorLeakPattern().Match(body).Value}");
    }

    [GeneratedRegex(@"SqliteException|SQLite Error|SqlException|syntax error|near ""|unrecognized token|Microsoft\.Data\.|DbUpdateException|\bat SafeVault\.|   at System\.", RegexOptions.IgnoreCase)]
    private static partial Regex ErrorLeakPattern();
}
