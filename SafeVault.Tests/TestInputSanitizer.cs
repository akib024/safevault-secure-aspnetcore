using NUnit.Framework;
using SafeVault.Helpers;

namespace SafeVault.Tests;

[TestFixture]
public class TestInputSanitizer
{
#pragma warning disable CS0618 // these tests pin down the deprecated helper's behaviour, including why it's deprecated

    [TestCase("ad'min")]
    [TestCase("ad min")]
    [TestCase("a<d>min")]
    [TestCase("ad;min--")]
    public void SanitizeUsername_CollapsesDifferentInputsOntoOneName_WhichIsWhyItIsObsolete(string input)
    {
        Assert.That(InputSanitizer.SanitizeUsername(input), Is.EqualTo("admin"));
        Assert.That(ValidationHelpers.IsValidInput(input), Is.False, "the replacement rejects instead of rewriting");
    }

    [TestCase("<script>alert('x')</script>", "scriptalertxscript")]
    [TestCase("admin' OR '1'='1", "adminOR11")]
    [TestCase("  bob#1  ", "bob#1")]
    [TestCase(null, "")]
    public void SanitizeUsername_RemovesMaliciousCharacters(string? input, string expected)
    {
        Assert.That(InputSanitizer.SanitizeUsername(input), Is.EqualTo(expected));
    }

    [Test]
    public void SanitizeUsername_TruncatesToColumnLength()
    {
        Assert.That(InputSanitizer.SanitizeUsername(new string('a', 500)), Has.Length.EqualTo(100));
    }

#pragma warning restore CS0618

    [TestCase("  Alice@Example.COM ", "alice@example.com")]
    [TestCase("first.last+tag@sub.example.org", "first.last+tag@sub.example.org")]
    public void SanitizeEmail_AcceptsAndNormalizesValidAddresses(string input, string expected)
    {
        Assert.That(InputSanitizer.SanitizeEmail(input), Is.EqualTo(expected));
    }

    [TestCase("<script>alert(1)</script>@x.com")]
    [TestCase("a@b.com'; DROP TABLE Users; --")]
    [TestCase("\"><img src=x onerror=alert(1)>@x.com")]
    [TestCase("not-an-email")]
    [TestCase("")]
    public void SanitizeEmail_RejectsMaliciousOrMalformed(string input)
    {
        Assert.That(InputSanitizer.SanitizeEmail(input), Is.Null);
    }

    [Test]
    public void EncodeForHtml_NeutralizesScriptTags()
    {
        Assert.That(InputSanitizer.EncodeForHtml("<script>alert(\"x\")</script>"),
            Is.EqualTo("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;"));
    }
}
