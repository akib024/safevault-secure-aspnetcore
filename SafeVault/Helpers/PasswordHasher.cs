using System.Security.Cryptography;
using System.Text;
using Konscious.Security.Cryptography;

namespace SafeVault.Helpers;

public enum PasswordVerification
{
    Failed,
    Success,

    /// <summary>Correct password, but the stored hash is outdated and should be replaced.</summary>
    SuccessRehashNeeded,
}

/// <summary>
/// Salted and peppered Argon2id password hashing, the first choice in the OWASP Password
/// Storage Cheat Sheet (OWASP A04 Cryptographic Failures).
/// <list type="bullet">
/// <item><b>Argon2id</b> is memory-hard: each guess costs 19 MiB of RAM, which makes GPU/ASIC
///   cracking of a stolen hash database far more expensive than with PBKDF2 or SHA-256.</item>
/// <item><b>Salt</b>: 16 random bytes per password from a cryptographically secure generator, so
///   identical passwords get different hashes and precomputed (rainbow) tables are useless.</item>
/// <item><b>Pepper</b> (optional, <see cref="PepperKeyRing"/>): a secret key kept outside the
///   database, so a stolen database alone can't be attacked offline.</item>
/// <item><b>Unicode normalization (NFKC)</b>, as NIST SP 800-63B recommends, so the same password
///   typed on different devices or keyboards always produces the same hash.</item>
/// </list>
/// Hashes are stored in PHC string format, recording the algorithm, its parameters and the
/// pepper key id, so any of them can be upgraded later without breaking existing hashes:
/// <c>$argon2id$v=19$m=19456,t=2,p=1,keyid=1$&lt;salt&gt;$&lt;hash&gt;</c>
/// </summary>
public static class PasswordHasher
{
    // OWASP recommended minimum for Argon2id: 19 MiB memory, 2 iterations, 1 degree of parallelism.
    private const int MemoryKiB = 19_456;
    private const int Iterations = 2;
    private const int Parallelism = 1;
    private const int SaltSize = 16;
    private const int HashSize = 32;
    private const int Version = 19; // Argon2 v1.3

    // Upper bounds for parameters read back from storage, so a tampered hash can't make the
    // server allocate gigabytes or spin for minutes (OWASP A10: fail closed).
    private const int MaxMemoryKiB = 262_144; // 256 MiB
    private const int MaxIterations = 10;
    private const int MaxParallelism = 8;

    /// <summary>
    /// Caps how many hashes run at once. Each uses 19 MiB, so 1,000 simultaneous login attempts
    /// would otherwise need about 19 GB of memory. Extra requests wait their turn instead.
    /// </summary>
    public static readonly int MaxConcurrentHashes = Math.Max(2, Environment.ProcessorCount * 2);
    private static readonly SemaphoreSlim HashingGate = new(MaxConcurrentHashes, MaxConcurrentHashes);

    public static string Hash(string password, PepperKeyRing? peppers = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(password);

        byte[] salt = RandomNumberGenerator.GetBytes(SaltSize); // CSPRNG, never Random()
        byte[] hash = Compute(Normalize(password), salt, MemoryKiB, Iterations, Parallelism, HashSize, peppers?.CurrentKey);

        string keyId = peppers is null ? string.Empty : $",keyid={peppers.CurrentKeyId}";
        return $"$argon2id$v={Version}$m={MemoryKiB},t={Iterations},p={Parallelism}{keyId}${ToB64(salt)}${ToB64(hash)}";
    }

    /// <summary>True only for a matching password; malformed or tampered hashes return false.</summary>
    public static bool Verify(string password, string storedHash, PepperKeyRing? peppers = null) =>
        VerifyAndCheckRehash(password, storedHash, peppers) != PasswordVerification.Failed;

    /// <summary>
    /// Verifies the password and reports whether the stored hash should be upgraded: weaker
    /// parameters, an old or missing pepper key, or a hash made before Unicode normalization.
    /// </summary>
    public static PasswordVerification VerifyAndCheckRehash(string password, string storedHash, PepperKeyRing? peppers = null)
    {
        if (string.IsNullOrEmpty(password) || !TryParse(storedHash, out var parsed))
            return PasswordVerification.Failed;

        byte[]? pepper = null;
        if (parsed.KeyId is int keyId && (peppers is null || !peppers.TryGetKey(keyId, out pepper)))
            return PasswordVerification.Failed; // hash needs a pepper key we don't have: fail closed

        string normalized = Normalize(password);
        bool matches = Matches(normalized, parsed, pepper);

        // Hashes created before normalization was added were made from the raw string.
        bool legacyUnnormalized = false;
        if (!matches && normalized != password)
            matches = legacyUnnormalized = Matches(password, parsed, pepper);

        if (!matches)
            return PasswordVerification.Failed;

        return legacyUnnormalized || IsOutdated(parsed, peppers)
            ? PasswordVerification.SuccessRehashNeeded
            : PasswordVerification.Success;
    }

    /// <summary>
    /// True when a stored hash uses weaker parameters or a different pepper key than the
    /// current ones, so it should be re-hashed the next time the user logs in successfully.
    /// </summary>
    public static bool NeedsRehash(string storedHash, PepperKeyRing? peppers = null) =>
        !TryParse(storedHash, out var parsed) || IsOutdated(parsed, peppers);

    private static bool IsOutdated(ParsedHash parsed, PepperKeyRing? peppers) =>
        parsed.MemoryKiB < MemoryKiB || parsed.Iterations < Iterations
        || parsed.Salt.Length < SaltSize || parsed.Hash.Length < HashSize
        || parsed.KeyId != peppers?.CurrentKeyId;

    private static bool Matches(string password, ParsedHash parsed, byte[]? pepper)
    {
        byte[] actual = Compute(password, parsed.Salt, parsed.MemoryKiB, parsed.Iterations, parsed.Parallelism, parsed.Hash.Length, pepper);

        // Constant-time comparison so response timing doesn't leak how many bytes matched.
        return CryptographicOperations.FixedTimeEquals(actual, parsed.Hash);
    }

    /// <summary>
    /// NFKC normalization: "é" typed as one character and as "e" + combining accent hash the
    /// same, as do compatibility forms like the "ﬁ" ligature and "fi".
    /// </summary>
    private static string Normalize(string password)
    {
        try
        {
            return password.Normalize(NormalizationForm.FormKC);
        }
        catch (ArgumentException)
        {
            return password; // invalid Unicode (e.g. lone surrogates): hash the raw string
        }
    }

    private static byte[] Compute(string password, byte[] salt, int memoryKiB, int iterations, int parallelism,
        int hashSize, byte[]? pepper)
    {
        HashingGate.Wait();
        try
        {
            using var argon2 = new Argon2id(Encoding.UTF8.GetBytes(password))
            {
                Salt = salt,
                KnownSecret = pepper, // Argon2's built-in secret input (the "K" parameter)
                MemorySize = memoryKiB,
                Iterations = iterations,
                DegreeOfParallelism = parallelism,
            };
            return argon2.GetBytes(hashSize);
        }
        finally
        {
            HashingGate.Release();
        }
    }

    private sealed record ParsedHash(int MemoryKiB, int Iterations, int Parallelism, int? KeyId, byte[] Salt, byte[] Hash);

    private static bool TryParse(string? storedHash, out ParsedHash parsed)
    {
        parsed = null!;

        // ["", "argon2id", "v=19", "m=..,t=..,p=..[,keyid=..]", salt, hash]
        var parts = storedHash?.Split('$');
        if (parts is not { Length: 6 } || parts[0] != "" || parts[1] != "argon2id" || parts[2] != $"v={Version}")
            return false;

        var settings = parts[3].Split(',');
        if (settings.Length is not (3 or 4)
            || !TryReadSetting(settings[0], "m=", 8, MaxMemoryKiB, out int memory)
            || !TryReadSetting(settings[1], "t=", 1, MaxIterations, out int iterations)
            || !TryReadSetting(settings[2], "p=", 1, MaxParallelism, out int parallelism)
            || memory < 8 * parallelism)
            return false;

        int? keyId = null;
        if (settings.Length == 4)
        {
            if (!TryReadSetting(settings[3], "keyid=", 1, PepperKeyRing.MaxKeyId, out int id))
                return false;
            keyId = id;
        }

        if (!TryFromB64(parts[4], out byte[] salt) || salt.Length < 8
            || !TryFromB64(parts[5], out byte[] hash) || hash.Length is < 16 or > 64)
            return false;

        parsed = new ParsedHash(memory, iterations, parallelism, keyId, salt, hash);
        return true;
    }

    private static bool TryReadSetting(string setting, string prefix, int min, int max, out int value)
    {
        value = 0;
        return setting.StartsWith(prefix, StringComparison.Ordinal)
            && int.TryParse(setting.AsSpan(prefix.Length), out value)
            && value >= min && value <= max;
    }

    // PHC strings use base64 without '=' padding.
    private static string ToB64(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=');

    private static bool TryFromB64(string text, out byte[] bytes)
    {
        bytes = [];
        if (text.Length == 0 || text.Length % 4 == 1)
            return false;
        try
        {
            bytes = Convert.FromBase64String(text.PadRight(text.Length + (4 - text.Length % 4) % 4, '='));
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }
}
