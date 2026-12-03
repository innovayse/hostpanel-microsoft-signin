using Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Domain;

namespace Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Infrastructure.Configuration;

/// <summary>Where the Microsoft identity platform's v2.0 endpoints live and the limits of a call to them.</summary>
public static class MicrosoftEndpoint
{
    /// <summary>The authority every endpoint lives under. Tests pass another one only through the internal constructor.</summary>
    public static readonly Uri DefaultAuthority = new("https://login.microsoftonline.com/");

    /// <summary>How long one call may take.</summary>
    public static readonly TimeSpan Timeout = TimeSpan.FromSeconds(15);

    /// <summary>The largest answer read, in bytes.</summary>
    public const int MaxAnswerBytes = 128 * 1024;

    /// <summary>Gives the authorize endpoint of a tenant.</summary>
    /// <param name="authority">The authority.</param>
    /// <param name="tenant">The tenant setting.</param>
    /// <returns>The absolute address.</returns>
    public static Uri Authorize(Uri authority, TenantSetting tenant)
    {
        return new Uri(authority, tenant.Segment + "/oauth2/v2.0/authorize");
    }

    /// <summary>Gives the token endpoint of a tenant.</summary>
    /// <param name="authority">The authority.</param>
    /// <param name="tenant">The tenant setting.</param>
    /// <returns>The absolute address.</returns>
    public static Uri Token(Uri authority, TenantSetting tenant)
    {
        return new Uri(authority, tenant.Segment + "/oauth2/v2.0/token");
    }

    /// <summary>Gives the signing key set of a tenant.</summary>
    /// <param name="authority">The authority.</param>
    /// <param name="tenant">The tenant setting.</param>
    /// <returns>The absolute address.</returns>
    public static Uri Keys(Uri authority, TenantSetting tenant)
    {
        return new Uri(authority, tenant.Segment + "/discovery/v2.0/keys");
    }

    /// <summary>Gives the OpenID Connect metadata of a tenant.</summary>
    /// <param name="authority">The authority.</param>
    /// <param name="tenant">The tenant setting.</param>
    /// <returns>The absolute address.</returns>
    public static Uri Metadata(Uri authority, TenantSetting tenant)
    {
        return new Uri(authority, tenant.Segment + "/v2.0/.well-known/openid-configuration");
    }
}
