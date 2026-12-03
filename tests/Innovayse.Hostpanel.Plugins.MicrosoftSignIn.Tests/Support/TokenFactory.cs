using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Domain;

namespace Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Tests.Support;

/// <summary>
/// Builds signed id_tokens shaped like the v2.0 id_token of Microsoft's claims reference. A test starts from
/// <see cref="Claims"/> and changes or removes the claims it is about.
/// </summary>
internal static class TokenFactory
{
    /// <summary>Builds the claims of a valid work account token for the sample tenant, issued at the harness clock.</summary>
    /// <param name="now">The time the token is issued.</param>
    /// <returns>The claims, editable.</returns>
    public static Dictionary<string, object?> Claims(DateTimeOffset now)
    {
        var issuedAt = now.ToUnixTimeSeconds();
        return new Dictionary<string, object?>
        {
            ["aud"] = MicrosoftSamples.ClientId,
            ["iss"] = "https://login.microsoftonline.com/" + MicrosoftSamples.TenantId + "/v2.0",
            ["iat"] = issuedAt,
            ["nbf"] = issuedAt,
            ["exp"] = issuedAt + 3600,
            ["aio"] = "Df2UVXL1ix!lMCWMSOJBcFatzcGfvFGhjKv8q5g0x732dR5MB5BisvGQO7YWByjd8iQDLq!eGbIDakyp5mnOrcdqHeYSnltepQmRp6AIZ8jY",
            ["email"] = MicrosoftSamples.Email,
            ["xms_edov"] = true,
            ["family_name"] = "Doe",
            ["given_name"] = "Abe",
            ["name"] = "Abe Doe",
            ["nonce"] = MicrosoftSamples.Nonce,
            ["oid"] = MicrosoftSamples.ObjectId,
            ["preferred_username"] = MicrosoftSamples.Email,
            ["rh"] = "I",
            ["sub"] = "AAAAAAAAAAAAAAAAAAAAAIkzqFVrSaSaFHy782bbtaQ",
            ["tid"] = MicrosoftSamples.TenantId,
            ["uti"] = "AbCdEf123456",
            ["ver"] = "2.0",
        };
    }

    /// <summary>Signs claims with RS256 under a key id.</summary>
    /// <param name="claims">The claims.</param>
    /// <param name="key">The signing key.</param>
    /// <param name="keyId">The key id written in the header.</param>
    /// <param name="algorithm">The algorithm written in the header.</param>
    /// <returns>The compact token.</returns>
    public static string Sign(
        IDictionary<string, object?> claims, RSA? key = null, string keyId = TestKeys.KeyId, string algorithm = "RS256")
    {
        var header = new Dictionary<string, object> { ["typ"] = "JWT", ["alg"] = algorithm, ["kid"] = keyId };
        var signedPart = Part(header) + "." + Part(claims);
        var signature = (key ?? TestKeys.Signing).SignData(
            Encoding.ASCII.GetBytes(signedPart), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return signedPart + "." + Base64Url.Encode(signature);
    }

    /// <summary>Builds the token endpoint's success answer around an id_token, as in the v2.0 code flow reference.</summary>
    /// <param name="idToken">The id_token.</param>
    /// <returns>The JSON document.</returns>
    public static string TokenAnswer(string idToken)
    {
        return JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["token_type"] = "Bearer",
            ["scope"] = "openid email profile",
            ["expires_in"] = 3599,
            ["ext_expires_in"] = 3599,
            ["access_token"] = MicrosoftSamples.AccessToken,
            ["id_token"] = idToken,
        });
    }

    /// <summary>Encodes one part of a token.</summary>
    /// <param name="value">The JSON object.</param>
    /// <returns>The base64url text.</returns>
    private static string Part(object value)
    {
        return Base64Url.Encode(JsonSerializer.SerializeToUtf8Bytes(value));
    }
}
