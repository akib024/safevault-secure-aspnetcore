using SafeVault.Helpers;

namespace SafeVault.Web.Security;

/// <summary>
/// Pepper configuration, bound from the "PasswordHashing" section:
/// <code>
/// "PasswordHashing": {
///   "CurrentPepperId": 2,
///   "Peppers": { "1": "&lt;base64 key&gt;", "2": "&lt;base64 key&gt;" }
/// }
/// </code>
/// Keys are secrets: keep them in user-secrets (development) or environment variables / a key
/// vault (production), never in appsettings.json or the database. To rotate, add a new key,
/// point CurrentPepperId at it, and keep the old key until every user has logged in again
/// (their hashes are upgraded automatically).
/// </summary>
public sealed class PasswordHashingOptions
{
    public const string SectionName = "PasswordHashing";

    public int CurrentPepperId { get; set; }

    public Dictionary<string, string> Peppers { get; set; } = [];

    /// <summary>Builds the key ring; null when no pepper is configured. Throws if the configuration is invalid.</summary>
    public PepperKeyRing? BuildKeyRing()
    {
        if (CurrentPepperId == 0 && Peppers.Count == 0)
            return null;

        var keys = new Dictionary<int, byte[]>();
        foreach (var (id, base64) in Peppers)
        {
            if (!int.TryParse(id, out int keyId))
                throw new FormatException($"Pepper id '{id}' is not a number.");
            keys[keyId] = Convert.FromBase64String(base64);
        }
        return new PepperKeyRing(CurrentPepperId, keys);
    }

    /// <summary>True when a valid pepper is configured.</summary>
    public bool IsValid()
    {
        try
        {
            return BuildKeyRing() is not null;
        }
        catch (Exception ex) when (ex is FormatException or ArgumentException)
        {
            return false;
        }
    }
}
