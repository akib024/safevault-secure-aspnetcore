namespace SafeVault.Web.Data;

/// <summary>
/// A user's vault entry. Text is stored exactly as the user typed it (after validation), never
/// HTML-encoded in the database: encoding belongs to the output, where the context (HTML body,
/// attribute, JSON) is known. Encoding on input leads to double-encoded text and to code that
/// wrongly trusts database content as "already safe".
/// </summary>
public class VaultItem
{
    public const int MaxTitleLength = 100;
    public const int MaxNotesLength = 2000;
    public const int MaxItemsPerUser = 500;

    public Guid Id { get; set; }

    public required string OwnerId { get; set; }

    public required string Title { get; set; }

    public string? Notes { get; set; }

    public string? Url { get; set; }

    public DateTime CreatedAtUtc { get; set; }
}
