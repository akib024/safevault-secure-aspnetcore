using Microsoft.EntityFrameworkCore;
using SafeVault.Web.Data;
using SafeVault.Web.Validation;

namespace SafeVault.Web.Security;

/// <summary>Display-ready vault item. <see cref="Link"/> is set only for a URL that passes the http/https check.</summary>
public sealed record VaultItemView(Guid Id, string Title, string? Notes, Uri? Link, DateTime CreatedAtUtc);

/// <summary>
/// Reads and writes vault items. Every query is filtered by the owner's ID (no other user's items
/// can be read or deleted, whatever ID is sent), and EF Core parameterizes all SQL.
/// </summary>
public sealed class VaultService(ApplicationDbContext db, TimeProvider time)
{
    public async Task<IReadOnlyList<VaultItemView>> ListAsync(string ownerId) =>
        (await db.VaultItems.AsNoTracking()
            .Where(i => i.OwnerId == ownerId)
            .OrderByDescending(i => i.CreatedAtUtc)
            .ToListAsync())
        .Select(ToView)
        .ToList();

    /// <summary>Adds an item. Inputs must already have passed model validation.</summary>
    public async Task<bool> AddAsync(string ownerId, string title, string? notes, string? url)
    {
        if (await db.VaultItems.CountAsync(i => i.OwnerId == ownerId) >= VaultItem.MaxItemsPerUser)
            return false;

        db.VaultItems.Add(new VaultItem
        {
            Id = Guid.NewGuid(),
            OwnerId = ownerId,
            Title = title.Trim(),                                            // stored as typed, not encoded
            Notes = string.IsNullOrWhiteSpace(notes) ? null : notes.Trim(),
            Url = string.IsNullOrWhiteSpace(url) ? null : url.Trim(),
            CreatedAtUtc = time.GetUtcNow().UtcDateTime,
        });
        await db.SaveChangesAsync();
        return true;
    }

    /// <summary>Deletes the item only if it belongs to <paramref name="ownerId"/>; otherwise does nothing.</summary>
    public Task<int> DeleteAsync(string ownerId, Guid itemId) =>
        db.VaultItems.Where(i => i.Id == itemId && i.OwnerId == ownerId).ExecuteDeleteAsync();

    // Defence in depth: the URL is checked again on the way out, so a bad value that somehow got
    // into the database (old data, a manual edit, a future bug) is never rendered as a link.
    private static VaultItemView ToView(VaultItem item) =>
        new(item.Id, item.Title, item.Notes, SafeHttpUrlAttribute.TryParse(item.Url, out var uri) ? uri : null, item.CreatedAtUtc);
}
