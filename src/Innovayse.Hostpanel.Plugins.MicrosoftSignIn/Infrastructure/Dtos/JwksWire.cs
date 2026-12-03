using System.Text.Json.Serialization;

namespace Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Infrastructure.Dtos;

/// <summary>The published key set.</summary>
internal sealed class JwksWire
{
    /// <summary>Gets or sets the keys.</summary>
    [JsonPropertyName("keys")]
    public List<JwkWire>? Keys { get; set; }
}
