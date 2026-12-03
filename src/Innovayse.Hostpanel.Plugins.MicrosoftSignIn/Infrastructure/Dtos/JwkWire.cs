using System.Text.Json.Serialization;

namespace Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Infrastructure.Dtos;

/// <summary>One key of the published key set (RFC 7517).</summary>
internal sealed class JwkWire
{
    /// <summary>Gets or sets the key type; <c>RSA</c> for a signing key.</summary>
    [JsonPropertyName("kty")]
    public string? KeyType { get; set; }

    /// <summary>Gets or sets the intended use; <c>sig</c> for a signing key.</summary>
    [JsonPropertyName("use")]
    public string? Use { get; set; }

    /// <summary>Gets or sets the key id.</summary>
    [JsonPropertyName("kid")]
    public string? KeyId { get; set; }

    /// <summary>Gets or sets the base64url RSA modulus.</summary>
    [JsonPropertyName("n")]
    public string? Modulus { get; set; }

    /// <summary>Gets or sets the base64url RSA exponent.</summary>
    [JsonPropertyName("e")]
    public string? Exponent { get; set; }
}
