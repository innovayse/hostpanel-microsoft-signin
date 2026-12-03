namespace Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Infrastructure.Configuration;

/// <summary>The keys of the settings declared in <c>plugin.json</c>, read as <c>integration:microsoft-signin:{key}</c>.</summary>
public static class MicrosoftConfigKeys
{
    /// <summary>The tenant: a tenant id, a verified domain, <c>common</c>, <c>organizations</c> or <c>consumers</c>.</summary>
    public const string Tenant = "tenant";

    /// <summary>The application (client) id of the app registration, a GUID.</summary>
    public const string ClientId = "client_id";

    /// <summary>The client secret of the app registration, a secret setting.</summary>
    public const string ClientSecret = "client_secret";

    /// <summary>Optional tenant ids allowed to sign in, separated by commas; blank allows every tenant the tenant setting allows.</summary>
    public const string AllowedTenants = "allowed_tenants";

    /// <summary>Gets every key the code reads.</summary>
    public static IReadOnlyList<string> All { get; } = [Tenant, ClientId, ClientSecret, AllowedTenants];
}
