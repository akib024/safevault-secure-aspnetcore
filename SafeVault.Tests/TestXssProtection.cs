using NUnit.Framework;
using SafeVault.Helpers;

namespace SafeVault.Tests;

[TestFixture]
public class TestXssProtection
{
    // Real-world XSS payloads, including ones that evade a simple "<script" / "<iframe" check.
    private static readonly string[] XssPayloads =
    [
        "<script>alert('XSS');</script>",
        "<SCRIPT SRC=//evil.example/x.js></SCRIPT>",
        "<iframe src=\"javascript:alert(1)\"></iframe>",
        "<img src=x onerror=alert(1)>",
        "<svg/onload=alert(1)>",
        "<body onload=alert(document.cookie)>",
        "<a href=\"javascript:alert(1)\">click</a>",
        "<a href=\"java\tscript:alert(1)\">click</a>",
        "\"><script>alert(1)</script>",
        "&lt;script&gt;alert(1)&lt;/script&gt;",
        "&#60;img src=x onerror=alert(1)&#62;",
        "%3Cscript%3Ealert(1)%3C%2Fscript%3E",
        "<scr<script>ipt>alert(1)</scr</script>ipt>",
        "<img src=x onerror=alert(1)",
        "\" onmouseover=\"alert(1)",
        "javascript:alert(document.domain)",
        "<object data=\"data:text/html,<script>alert(1)</script>\"></object>",
        "<style>body{background:url(javascript:alert(1))}</style>",
    ];

    private static readonly string[] SafeInputs =
    [
        "Hello, world!",
        "alice@example.com",
        "Price is 5 > 3 and 2 < 4",
        "Tom & Jerry",
        "100% secure",
        "",
    ];

    // NUnit version of the example TestXssInput
    [Test]
    public void TestXssInput()
    {
        string maliciousInput = "<script>alert('XSS');</script>";

        bool isValid = XssHelpers.IsValidXSSInput(maliciousInput);

        Assert.That(isValid, Is.False, "XSS Test Failed: script tag was accepted");
    }

    [TestCaseSource(nameof(XssPayloads))]
    public void IsValidXSSInput_RejectsPayload(string payload)
    {
        Assert.That(XssHelpers.IsValidXSSInput(payload), Is.False);
    }

    [TestCaseSource(nameof(SafeInputs))]
    public void IsValidXSSInput_AcceptsSafeText(string input)
    {
        Assert.That(XssHelpers.IsValidXSSInput(input), Is.True);
    }

    [TestCaseSource(nameof(XssPayloads))]
    public void RemoveXss_OutputIsFreeOfXss(string payload)
    {
        string cleaned = XssHelpers.RemoveXss(payload);

        Assert.That(XssHelpers.IsValidXSSInput(cleaned), Is.True, $"Still dangerous: {cleaned}");
        Assert.That(cleaned, Does.Not.Contain("<").And.Not.Contain("javascript:").IgnoreCase);
    }

    [TestCase("<b>Hello</b> world", "Hello world")]
    [TestCase("Hi <script>alert(1)</script>there", "Hi there")]
    [TestCase("<a href=\"javascript:alert(1)\">click</a>", "click")]
    [TestCase("Tom & Jerry", "Tom & Jerry")]
    public void RemoveXss_KeepsHarmlessText(string input, string expected)
    {
        Assert.That(XssHelpers.RemoveXss(input), Is.EqualTo(expected));
    }

    [TestCaseSource(nameof(XssPayloads))]
    public void EncodeForHtml_NeutralizesEveryPayload(string payload)
    {
        // Output encoding is the last line of defence: no raw '<' or '"' may reach the page.
        string encoded = InputSanitizer.EncodeForHtml(payload);

        Assert.That(encoded, Does.Not.Contain("<").And.Not.Contain("\""));
    }

    [TestCaseSource(nameof(XssPayloads))]
    public void UsernameValidation_RejectsPayload(string payload)
    {
        Assert.That(ValidationHelpers.IsValidInput(payload), Is.False);
    }
}
