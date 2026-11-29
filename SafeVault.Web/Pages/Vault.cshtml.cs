using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using SafeVault.Web.Data;
using SafeVault.Web.Security;
using SafeVault.Web.Validation;

namespace SafeVault.Web.Pages;

/// <summary>
/// The user's vault: add, list and delete items. Requires the Admin or User role. Anonymous
/// visitors are sent to the login page; Guests (or users with no role) get Access Denied.
/// </summary>
[Authorize(Policy = Policies.VaultAccess)]
public class VaultModel(VaultService vault, UserManager<IdentityUser> userManager) : PageModel
{
    public IReadOnlyList<VaultItemView> Items { get; private set; } = [];

    [BindProperty]
    public NewItemInput NewItem { get; set; } = new();

    [TempData]
    public string? StatusMessage { get; set; }

    private string OwnerId => userManager.GetUserId(User)!;

    public async Task OnGetAsync() => Items = await vault.ListAsync(OwnerId);

    public async Task<IActionResult> OnPostAddAsync()
    {
        if (!ModelState.IsValid)
        {
            Items = await vault.ListAsync(OwnerId);
            return Page(); // errors and the typed values are re-shown, HTML-encoded by Razor
        }

        StatusMessage = await vault.AddAsync(OwnerId, NewItem.Title, NewItem.Notes, NewItem.Url)
            ? "Item saved."
            : $"Your vault is full ({VaultItem.MaxItemsPerUser} items).";
        return RedirectToPage(); // Post/Redirect/Get
    }

    public async Task<IActionResult> OnPostDeleteAsync(Guid id)
    {
        // Filtered by owner: posting another user's item ID deletes nothing, and the answer is the same.
        await vault.DeleteAsync(OwnerId, id);
        StatusMessage = "Item deleted.";
        return RedirectToPage();
    }

    public sealed class NewItemInput
    {
        [Required, StringLength(VaultItem.MaxTitleLength), SafeText]
        public string Title { get; set; } = string.Empty;

        [StringLength(VaultItem.MaxNotesLength), SafeText(allowLineBreaks: true)]
        public string? Notes { get; set; }

        [Display(Name = "Link"), StringLength(SafeHttpUrlAttribute.MaxLength), SafeHttpUrl]
        public string? Url { get; set; }
    }
}
