namespace SafeVault.Helpers;

/// <summary>
/// Secret "pepper" keys mixed into every password hash (Argon2's secret input).
/// <para>
/// Salts are stored next to the hash, so a stolen database contains everything an attacker
/// needs to start guessing passwords offline. The pepper is kept outside the database (user
/// secrets, environment variable or key vault), so a database dump on its own is useless.
/// </para>
/// <para>
/// Several keys can be loaded at once for rotation: new hashes use <see cref="CurrentKeyId"/>,
/// older hashes still verify with the key they name, and are re-hashed with the current key
/// on the user's next successful login.
/// </para>
/// </summary>
public sealed class PepperKeyRing
{
    public const int MinKeyBytes = 32;
    public const int MaxKeyId = 9999;

    private readonly Dictionary<int, byte[]> _keys;

    public PepperKeyRing(int currentKeyId, IReadOnlyDictionary<int, byte[]> keys)
    {
        if (keys.Count == 0)
            throw new ArgumentException("At least one pepper key is required.", nameof(keys));

        foreach (var (id, key) in keys)
        {
            if (id is < 1 or > MaxKeyId)
                throw new ArgumentException($"Pepper key id {id} must be between 1 and {MaxKeyId}.", nameof(keys));
            if (key.Length < MinKeyBytes)
                throw new ArgumentException($"Pepper key {id} must be at least {MinKeyBytes} bytes (256 bits).", nameof(keys));
        }

        if (!keys.ContainsKey(currentKeyId))
            throw new ArgumentException($"The current pepper key id {currentKeyId} is not among the configured keys.", nameof(currentKeyId));

        CurrentKeyId = currentKeyId;
        _keys = keys.ToDictionary(k => k.Key, k => k.Value.ToArray()); // defensive copy
    }

    public int CurrentKeyId { get; }

    internal byte[] CurrentKey => _keys[CurrentKeyId];

    internal bool TryGetKey(int keyId, out byte[] key) => _keys.TryGetValue(keyId, out key!);
}
