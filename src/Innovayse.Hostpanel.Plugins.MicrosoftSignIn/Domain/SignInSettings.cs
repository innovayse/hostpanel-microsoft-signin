namespace Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Domain;

/// <summary>The settings that decide which tokens are accepted. It holds no secret.</summary>
/// <param name="Tenant">The operator's tenant setting.</param>
/// <param name="ClientId">The application (client) id of the app registration, in canonical form; the only accepted <c>aud</c>.</param>
/// <param name="AllowedTenants">The tenant ids allowed to sign in; empty allows every tenant the tenant setting allows.</param>
public sealed record SignInSettings(TenantSetting Tenant, string ClientId, IReadOnlyList<Guid> AllowedTenants);
