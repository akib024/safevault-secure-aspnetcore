namespace SafeVault.Helpers;

/// <summary>
/// Safe use of user input inside a SQL <c>LIKE</c> pattern.
/// <para>
/// A parameter stops input from changing the SQL statement, but inside a LIKE pattern the
/// characters % (any text), _ (any one character) and, on SQL Server, [ ] (character sets) still
/// have special meaning. Without escaping, searching for "%" returns every row ("LIKE injection").
/// </para>
/// Use together with <see cref="EscapeClause"/>:
/// <code>WHERE Username LIKE @Pattern ESCAPE '\'</code> with @Pattern = Contains(userInput).
/// </summary>
public static class SqlLikeHelper
{
    public const char EscapeCharacter = '\\';

    /// <summary>The SQL fragment declaring the escape character, to put right after the LIKE pattern.</summary>
    public const string EscapeClause = @"ESCAPE '\'";

    /// <summary>Escapes \ % _ [ so each matches itself literally.</summary>
    public static string Escape(string input) =>
        input
            .Replace(@"\", @"\\") // first, so the escapes added below aren't doubled
            .Replace("%", @"\%")
            .Replace("_", @"\_")
            .Replace("[", @"\[");

    /// <summary>A "contains" pattern for the input, with its wildcards escaped.</summary>
    public static string Contains(string input) => $"%{Escape(input)}%";
}
