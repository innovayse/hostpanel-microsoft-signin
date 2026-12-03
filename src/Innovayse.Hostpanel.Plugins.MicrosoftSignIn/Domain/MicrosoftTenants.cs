namespace Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Domain;

/// <summary>The fixed names and ids of the Microsoft identity platform's tenants.</summary>
public static class MicrosoftTenants
{
    /// <summary>The tenant every personal Microsoft account signs in to; the <c>tid</c> of a personal account's token.</summary>
    public static readonly Guid PersonalAccounts = new("9188040d-6c67-4c5b-b112-36a304b66dad");

    /// <summary>The multi-tenant name for work, school and personal accounts.</summary>
    public const string Common = "common";

    /// <summary>The multi-tenant name for work and school accounts only.</summary>
    public const string Organizations = "organizations";

    /// <summary>The name for personal Microsoft accounts only.</summary>
    public const string Consumers = "consumers";

    /// <summary>
    /// The start of every v2.0 issuer. The issuer is a fixed identifier written into the token, not an address the plugin
    /// calls, so it does not follow a test authority.
    /// </summary>
    public const string IssuerPrefix = "https://login.microsoftonline.com/";

    /// <summary>The end of every v2.0 issuer.</summary>
    public const string IssuerSuffix = "/v2.0";

    /// <summary>Builds the v2.0 issuer of one tenant.</summary>
    /// <param name="tenantId">The tenant id.</param>
    /// <returns>The issuer, <c>https://login.microsoftonline.com/{tenant id}/v2.0</c>, with the id in lower case.</returns>
    public static string IssuerOf(Guid tenantId)
    {
        return IssuerPrefix + Canonical(tenantId) + IssuerSuffix;
    }

    /// <summary>Writes a tenant or object id the way Microsoft writes it in a token: lower case, with hyphens.</summary>
    /// <param name="id">The id.</param>
    /// <returns>The text.</returns>
    public static string Canonical(Guid id)
    {
        return id.ToString("D");
    }

    /// <summary>Reads an id written exactly in the canonical form; any other spelling is refused.</summary>
    /// <param name="text">The text, possibly <see langword="null"/>.</param>
    /// <param name="id">The id when the text is canonical.</param>
    /// <returns><see langword="true"/> when the text is a lower case GUID with hyphens.</returns>
    public static bool TryParseCanonical(string? text, out Guid id)
    {
        // An exact spelling is required: the issuer is compared as text, so two spellings of one id must not both pass.
        if (text is not null && Guid.TryParseExact(text, "D", out id) && Canonical(id) == text)
        {
            return true;
        }

        id = Guid.Empty;
        return false;
    }
}
