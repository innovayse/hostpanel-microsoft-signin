using Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Domain.Enums;

namespace Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Domain;

/// <summary>
/// Decides whether a token's issuer and tenant are accepted. Every v2.0 issuer is
/// <c>https://login.microsoftonline.com/{tenant id}/v2.0</c>; the multi-tenant metadata writes it with a
/// <c>{tenantid}</c> placeholder, which is filled with the token's own <c>tid</c> and then compared exactly, so a token
/// whose issuer names another tenant than its <c>tid</c> is refused.
/// </summary>
public static class IssuerPolicy
{
    /// <summary>Tells whether the token's issuer and tenant are accepted.</summary>
    /// <param name="settings">The operator's settings.</param>
    /// <param name="singleTenantId">
    /// The tenant id of a single-directory setting (read from the setting or resolved from the domain's metadata);
    /// <see langword="null"/> for a multi-tenant setting.
    /// </param>
    /// <param name="issuer">The token's <c>iss</c>.</param>
    /// <param name="tenantIdText">The token's <c>tid</c>.</param>
    /// <returns><see langword="true"/> when accepted.</returns>
    public static bool IsAccepted(SignInSettings settings, Guid? singleTenantId, string? issuer, string? tenantIdText)
    {
        ArgumentNullException.ThrowIfNull(settings);

        if (!MicrosoftTenants.TryParseCanonical(tenantIdText, out var tenantId))
        {
            return false;
        }

        if (!string.Equals(issuer, MicrosoftTenants.IssuerOf(tenantId), StringComparison.Ordinal))
        {
            return false;
        }

        var allowedByKind = settings.Tenant.Kind switch
        {
            TenantKind.TenantId or TenantKind.Domain => singleTenantId is { } expected && tenantId == expected,
            TenantKind.Common => true,
            TenantKind.Organizations => tenantId != MicrosoftTenants.PersonalAccounts,
            TenantKind.Consumers => tenantId == MicrosoftTenants.PersonalAccounts,
            _ => false,
        };
        if (!allowedByKind)
        {
            return false;
        }

        return settings.AllowedTenants.Count == 0 || settings.AllowedTenants.Contains(tenantId);
    }
}
