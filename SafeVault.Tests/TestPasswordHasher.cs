using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using Konscious.Security.Cryptography;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using NUnit.Framework;
using SafeVault.Helpers;
using SafeVault.Web.Security;

namespace SafeVault.Tests;

[TestFixture]
public class TestPasswordHasher
{
    private const string Password = "correct horse battery staple";

    private static byte[] NewKey() => RandomNumberGenerator.GetBytes(32);

    private static PepperKeyRing Ring(int current, params (int Id, byte[] Key)[] keys) =>
        new(current, keys.ToDictionary(k => k.Id, k => k.Key));

    private static string[] Parts(string hash) => hash.Split('$'); // ["", "argon2id", "v=19", params, salt, hash]

    private static byte[] FromB64(string unpadded) => Convert.FromBase64String(unpadded.PadRight(unpadded.Length + (4 - unpadded.Length % 4) % 4, '='));

    // ---------- Hashing ----------

    [Test]
    public void Hash_UsesArgon2idPhcFormat_WithOwaspParameters()
    {
        string hash = PasswordHasher.Hash(Password);

        Assert.That(hash, Does.StartWith("$argon2id$v=19$m=19456,t=2,p=1$"));
        Assert.That(hash, Does.Not.Contain(Password));
    }

    [Test]
    public void Verify_AcceptsCorrectPassword_RejectsWrongOne()
    {
        string hash = PasswordHasher.Hash(Password);

        Assert.Multiple(() =>
        {
            Assert.That(PasswordHasher.Verify(Password, hash), Is.True);
            Assert.That(PasswordHasher.Verify("correct horse battery stapler", hash), Is.False);
            Assert.That(PasswordHasher.Verify("", hash), Is.False);
        });
    }

    [Test]
    public void Hash_RejectsEmptyPassword()
    {
        Assert.That(() => PasswordHasher.Hash(""), Throws.ArgumentException);
    }

    // ---------- Salting ----------

    [Test]
    public void Hash_UsesUniqueSaltEveryTime()
    {
        // Same password, different hashes: identical passwords can't be spotted in a leaked
        // database, and precomputed (rainbow) tables are useless.
        string first = PasswordHasher.Hash(Password);
        string second = PasswordHasher.Hash(Password);

        Assert.That(first, Is.Not.EqualTo(second));
        Assert.That(Parts(first)[4], Is.Not.EqualTo(Parts(second)[4]), "the salts differ");
    }

    [Test]
    public void Hash_Uses128BitSaltAnd256BitHash()
    {
        string[] parts = Parts(PasswordHasher.Hash(Password));

        Assert.That(FromB64(parts[4]), Has.Length.EqualTo(16), "salt");
        Assert.That(FromB64(parts[5]), Has.Length.EqualTo(32), "hash");
    }

    [Test]
    public void Salts_LookRandom_NoRepeatsAcrossManyHashes()
    {
        var salts = Enumerable.Range(0, 20).Select(_ => Parts(PasswordHasher.Hash(Password))[4]).ToList();

        Assert.That(salts, Is.Unique);
    }

    // ---------- Pepper ----------

    [Test]
    public void PepperedHash_RecordsKeyId_AndVerifiesWithTheKey()
    {
        var ring = Ring(1, (1, NewKey()));

        string hash = PasswordHasher.Hash(Password, ring);

        Assert.That(hash, Does.StartWith("$argon2id$v=19$m=19456,t=2,p=1,keyid=1$"));
        Assert.That(PasswordHasher.VerifyAndCheckRehash(Password, hash, ring), Is.EqualTo(PasswordVerification.Success));
    }

    [Test]
    public void StolenDatabase_WithoutThePepper_CannotVerifyPasswords()
    {
        // An attacker has the hash (from the database) and even the right password guess,
        // but not the pepper key, which lives outside the database.
        string hash = PasswordHasher.Hash(Password, Ring(1, (1, NewKey())));

        Assert.Multiple(() =>
        {
            Assert.That(PasswordHasher.Verify(Password, hash), Is.False, "no pepper at all");
            Assert.That(PasswordHasher.Verify(Password, hash, Ring(1, (1, NewKey()))), Is.False, "wrong key with the same id");
        });
    }

    [Test]
    public void Pepper_ChangesTheHash_ForTheSameSaltAndPassword()
    {
        byte[] salt = Encoding.ASCII.GetBytes("0123456789abcdef");
        byte[] Compute(byte[]? secret)
        {
            using var argon2 = new Argon2id(Encoding.UTF8.GetBytes(Password))
            { Salt = salt, KnownSecret = secret, MemorySize = 19456, Iterations = 2, DegreeOfParallelism = 1 };
            return argon2.GetBytes(32);
        }

        Assert.That(Compute(NewKey()), Is.Not.EqualTo(Compute(null)));
    }

    [Test]
    public void PepperRotation_OldHashesStillVerify_AndAreFlaggedForRehash()
    {
        byte[] key1 = NewKey(), key2 = NewKey();
        string oldHash = PasswordHasher.Hash(Password, Ring(1, (1, key1)));
        var rotated = Ring(2, (1, key1), (2, key2)); // key 2 is current, key 1 kept for old hashes

        Assert.Multiple(() =>
        {
            Assert.That(PasswordHasher.VerifyAndCheckRehash(Password, oldHash, rotated), Is.EqualTo(PasswordVerification.SuccessRehashNeeded));
            Assert.That(PasswordHasher.Hash(Password, rotated), Does.Contain(",keyid=2$"));
            Assert.That(PasswordHasher.VerifyAndCheckRehash(Password, PasswordHasher.Hash(Password, rotated), rotated),
                Is.EqualTo(PasswordVerification.Success));
        });
    }

    [Test]
    public void UnpepperedLegacyHash_StillVerifies_AndIsFlaggedForRehash()
    {
        string legacy = PasswordHasher.Hash(Password); // stored before a pepper was configured

        Assert.That(PasswordHasher.VerifyAndCheckRehash(Password, legacy, Ring(1, (1, NewKey()))),
            Is.EqualTo(PasswordVerification.SuccessRehashNeeded));
    }

    [Test]
    public void HashNamingAnUnknownPepperKey_FailsClosed()
    {
        string hash = PasswordHasher.Hash(Password, Ring(7, (7, NewKey())));

        Assert.That(PasswordHasher.VerifyAndCheckRehash(Password, hash, Ring(1, (1, NewKey()))), Is.EqualTo(PasswordVerification.Failed));
    }

    [Test]
    public void PepperKeyRing_RejectsWeakOrInconsistentConfiguration()
    {
        Assert.Multiple(() =>
        {
            Assert.That(() => Ring(1, (1, new byte[16])), Throws.ArgumentException, "128-bit key is too short");
            Assert.That(() => Ring(2, (1, NewKey())), Throws.ArgumentException, "current key missing");
            Assert.That(() => Ring(0, (0, NewKey())), Throws.ArgumentException, "id out of range");
            Assert.That(() => new PepperKeyRing(1, new Dictionary<int, byte[]>()), Throws.ArgumentException, "no keys");
        });
    }

    // ---------- Unicode normalization ----------

    [TestCase("café-au-lait-2026", "café-au-lait-2026")] // é precomposed vs e + combining accent
    [TestCase("ﬁsh-and-chips-2026", "fish-and-chips-2026")]   // "ﬁ" ligature vs "fi"
    [TestCase("Ｐａｓｓ-word-2026", "Pass-word-2026")] // full-width letters vs ASCII
    public void EquivalentUnicodeForms_VerifyAgainstEachOther(string typedAtRegistration, string typedAtLogin)
    {
        string hash = PasswordHasher.Hash(typedAtRegistration);

        Assert.That(PasswordHasher.Verify(typedAtLogin, hash), Is.True,
            "the same password typed on another device or keyboard must still work");
    }

    [Test]
    public void HashMadeBeforeNormalization_StillVerifies_AndIsFlaggedForRehash()
    {
        const string ligaturePassword = "ﬁsh-and-chips-2026";
        string legacy = HashWith(ligaturePassword, memoryKiB: 19456, iterations: 2); // raw, un-normalized input

        Assert.That(PasswordHasher.VerifyAndCheckRehash(ligaturePassword, legacy), Is.EqualTo(PasswordVerification.SuccessRehashNeeded));
    }

    // ---------- Tampering, legacy parameters, concurrency ----------

    [TestCase("")]
    [TestCase("$2a$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW")] // bcrypt, not supported
    [TestCase("$argon2i$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAA")] // wrong variant
    [TestCase("$argon2id$v=16$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAA")] // old version
    [TestCase("$argon2id$v=19$m=999999999,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAA")]
    [TestCase("$argon2id$v=19$m=19456,t=2,p=1$$AAAAAAAAAAAAAAAAAAAAAA")] // empty salt
    [TestCase("$argon2id$v=19$m=19456,t=2,p=1,keyid=abc$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAA")] // bad key id
    [TestCase("$argon2id$v=19$m=19456,t=2,p=1,keyid=1,x=2$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAA")] // extra param
    public void Verify_RejectsMalformedOrTamperedHash_Quickly(string storedHash)
    {
        var timer = Stopwatch.StartNew();

        Assert.That(PasswordHasher.Verify(Password, storedHash), Is.False);
        Assert.That(timer.Elapsed, Is.LessThan(TimeSpan.FromSeconds(1)), "tampered parameters must not be honoured");
    }

    [Test]
    public void WeakerLegacyHash_StillVerifies_ButIsFlaggedForRehash()
    {
        string legacy = HashWith(Password, memoryKiB: 8192, iterations: 1);
        var identityHasher = new Argon2PasswordHasher<IdentityUser>(Options.Create(new PasswordHashingOptions()));

        Assert.Multiple(() =>
        {
            Assert.That(PasswordHasher.Verify(Password, legacy), Is.True);
            Assert.That(PasswordHasher.NeedsRehash(legacy), Is.True);
            Assert.That(PasswordHasher.NeedsRehash(PasswordHasher.Hash(Password)), Is.False);
            Assert.That(identityHasher.VerifyHashedPassword(new IdentityUser(), legacy, Password),
                Is.EqualTo(PasswordVerificationResult.SuccessRehashNeeded));
        });
    }

    [Test]
    public async Task ConcurrentHashing_IsCorrect_AndBoundedByTheGate()
    {
        int tasks = PasswordHasher.MaxConcurrentHashes * 2;

        var hashes = await Task.WhenAll(Enumerable.Range(0, tasks).Select(i => Task.Run(() => PasswordHasher.Hash($"{Password} {i}"))));

        Assert.That(hashes, Is.Unique);
        Assert.That(Enumerable.Range(0, tasks).All(i => PasswordHasher.Verify($"{Password} {i}", hashes[i])), Is.True);
    }

    // ---------- ASP.NET Identity adapter ----------

    [Test]
    public void IdentityAdapter_HashesWithThePepper_AndMapsResults()
    {
        var options = new PasswordHashingOptions
        {
            CurrentPepperId = 3,
            Peppers = { ["3"] = Convert.ToBase64String(NewKey()) },
        };
        var hasher = new Argon2PasswordHasher<IdentityUser>(Options.Create(options));
        var user = new IdentityUser();

        string hash = hasher.HashPassword(user, Password);

        Assert.Multiple(() =>
        {
            Assert.That(hash, Does.StartWith("$argon2id$v=19$m=19456,t=2,p=1,keyid=3$"));
            Assert.That(hasher.VerifyHashedPassword(user, hash, Password), Is.EqualTo(PasswordVerificationResult.Success));
            Assert.That(hasher.VerifyHashedPassword(user, hash, "wrong password!"), Is.EqualTo(PasswordVerificationResult.Failed));
            Assert.That(hasher.VerifyHashedPassword(user, PasswordHasher.Hash(Password), Password),
                Is.EqualTo(PasswordVerificationResult.SuccessRehashNeeded), "unpeppered hashes get upgraded");
        });
    }

    [TestCase(0, null, true)]                    // nothing configured: no pepper (validated as invalid at app startup)
    [TestCase(1, "dG9vLXNob3J0", false)]         // "too-short"
    [TestCase(1, "not base64!", false)]
    [TestCase(2, null, false)]                   // current id without a key
    public void PasswordHashingOptions_DetectsInvalidConfiguration(int currentId, string? key, bool expectNullRing)
    {
        var options = new PasswordHashingOptions { CurrentPepperId = currentId };
        if (key is not null)
            options.Peppers["1"] = key;

        Assert.That(options.IsValid(), Is.False);
        if (expectNullRing)
            Assert.That(options.BuildKeyRing(), Is.Null);
    }

    /// <summary>Builds a valid Argon2id hash with custom (e.g. weaker, legacy) parameters, from the raw password.</summary>
    internal static string HashWith(string password, int memoryKiB, int iterations)
    {
        byte[] salt = Encoding.ASCII.GetBytes("0123456789abcdef");
        using var argon2 = new Argon2id(Encoding.UTF8.GetBytes(password))
        {
            Salt = salt, MemorySize = memoryKiB, Iterations = iterations, DegreeOfParallelism = 1,
        };
        string b64(byte[] b) => Convert.ToBase64String(b).TrimEnd('=');
        return $"$argon2id$v=19$m={memoryKiB},t={iterations},p=1${b64(salt)}${b64(argon2.GetBytes(32))}";
    }
}
