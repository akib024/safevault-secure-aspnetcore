using NUnit.Framework;
using SafeVault.Helpers;

namespace SafeVault.Tests;

[TestFixture]
public class TestInputValidation
{
    [TestCase("alice")]
    [TestCase("Bob123")]
    [TestCase("user@domain")]
    [TestCase("pa$$#word")]
    public void ValidInput_IsAccepted(string input)
    {
        Assert.That(ValidationHelpers.IsValidInput(input), Is.True);
    }

    [TestCase(null)]
    [TestCase("")]
    public void NullOrEmptyInput_IsRejected(string? input)
    {
        Assert.That(ValidationHelpers.IsValidInput(input), Is.False);
    }

    [TestCase("admin' --")]
    [TestCase("' OR '1'='1")]
    [TestCase("1; DROP TABLE Users;")]
    [TestCase("x\" OR \"\"=\"")]
    public void TestForSQLInjection(string maliciousInput)
    {
        Assert.That(ValidationHelpers.IsValidInput(maliciousInput), Is.False);
    }

    [TestCase("<script>alert('xss')</script>")]
    [TestCase("<img src=x onerror=alert(1)>")]
    [TestCase("javascript:alert(1)")]
    [TestCase("\"><svg/onload=alert(1)>")]
    public void TestForXSS(string maliciousInput)
    {
        Assert.That(ValidationHelpers.IsValidInput(maliciousInput), Is.False);
    }

    [Test]
    public void CustomAllowList_OverridesDefault()
    {
        Assert.Multiple(() =>
        {
            Assert.That(ValidationHelpers.IsValidInput("john.doe", "."), Is.True);
            Assert.That(ValidationHelpers.IsValidInput("john@doe", "."), Is.False);
            Assert.That(ValidationHelpers.IsValidInput("john@doe", ""), Is.False);
        });
    }
}
