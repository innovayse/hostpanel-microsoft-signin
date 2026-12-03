using System.Text.Json.Serialization;

namespace Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Infrastructure.Dtos;

/// <summary>The OpenID Connect metadata of a tenant; only the issuer is read.</summary>
internal sealed class OpenIdConfigurationWire
{
    /// <summary>Gets or sets the issuer.</summary>
    [JsonPropertyName("issuer")]
    public string? Issuer { get; set; }
}
