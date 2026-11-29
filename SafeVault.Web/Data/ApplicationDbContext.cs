using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;

namespace SafeVault.Web.Data;

/// <summary>
/// EF Core context for ASP.NET Identity: users, roles, claims, logins and tokens
/// (the AspNetUsers / AspNetRoles / ... tables), plus refresh tokens. EF Core always sends
/// parameterized SQL.
/// </summary>
public class ApplicationDbContext(DbContextOptions<ApplicationDbContext> options)
    : IdentityDbContext<IdentityUser, IdentityRole, string>(options)
{
    public DbSet<RefreshToken> RefreshTokens => Set<RefreshToken>();

    public DbSet<VaultItem> VaultItems => Set<VaultItem>();

    protected override void OnModelCreating(ModelBuilder builder)
    {
        base.OnModelCreating(builder);

        builder.Entity<RefreshToken>(token =>
        {
            token.HasKey(t => t.Id);
            token.Property(t => t.TokenHash).HasMaxLength(64).IsRequired();
            token.HasIndex(t => t.TokenHash).IsUnique();
            token.HasIndex(t => t.FamilyId);
            token.Property(t => t.SecurityStampHash).HasMaxLength(64).IsRequired();
            token.Property(t => t.RevokedReason).HasMaxLength(100);

            // Deleting a user deletes their refresh tokens.
            token.HasOne<IdentityUser>().WithMany().HasForeignKey(t => t.UserId).OnDelete(DeleteBehavior.Cascade);
        });

        builder.Entity<VaultItem>(item =>
        {
            item.HasKey(i => i.Id);
            item.Property(i => i.Title).HasMaxLength(VaultItem.MaxTitleLength).IsRequired();
            item.Property(i => i.Notes).HasMaxLength(VaultItem.MaxNotesLength);
            item.Property(i => i.Url).HasMaxLength(Validation.SafeHttpUrlAttribute.MaxLength);
            item.HasIndex(i => new { i.OwnerId, i.CreatedAtUtc });
            item.HasOne<IdentityUser>().WithMany().HasForeignKey(i => i.OwnerId).OnDelete(DeleteBehavior.Cascade);
        });
    }
}
