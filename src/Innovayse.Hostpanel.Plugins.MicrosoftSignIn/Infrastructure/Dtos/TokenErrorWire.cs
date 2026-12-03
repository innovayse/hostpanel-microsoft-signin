using System.Text.Json.Serialization;

namespace Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Infrastructure.Dtos;

/// <summary>The error answer of the v2.0 token endpoint; only the OAuth error code is read, never the description.</summary>
internal sealed class TokenErrorWire
{
    /// <summary>Gets or sets the OAuth error code, for example <c>invalid_grant</c>.</summary>
    [JsonPropertyName("error")]
    public string? Error { get; set; }
}
