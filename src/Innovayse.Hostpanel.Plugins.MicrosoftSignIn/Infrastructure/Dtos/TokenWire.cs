using System.Text.Json.Serialization;

namespace Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Infrastructure.Dtos;

/// <summary>The success answer of the v2.0 token endpoint; only the id_token is read. A class, so no generated <c>ToString</c> prints it.</summary>
internal sealed class TokenWire
{
    /// <summary>Gets or sets the id_token.</summary>
    [JsonPropertyName("id_token")]
    public string? IdToken { get; set; }
}
