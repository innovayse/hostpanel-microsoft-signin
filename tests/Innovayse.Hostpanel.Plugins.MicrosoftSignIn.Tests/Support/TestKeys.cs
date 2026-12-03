using System.Security.Cryptography;
using System.Text.Json;
using Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Domain;

namespace Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Tests.Support;

/// <summary>
/// RSA keys generated for the tests, standing for Microsoft's signing key and for a forger's key, and the key set
/// document in the shape of Microsoft's <c>discovery/v2.0/keys</c> answer. No key here belongs to anyone.
/// </summary>
internal static class TestKeys
{
    /// <summary>The key id of the signing key the stub publishes.</summary>
    public const string KeyId = "test-key-1";

    /// <summary>The key id of a second published key, standing for the key after a rollover.</summary>
    public const string RolledKeyId = "test-key-2";

    /// <summary>Gets the signing key the stub publishes.</summary>
    public static RSA Signing { get; } = RSA.Create(2048);

    /// <summary>Gets the key published after a rollover.</summary>
    public static RSA Rolled { get; } = RSA.Create(2048);

    /// <summary>Gets a key Microsoft never published, for forged tokens.</summary>
    public static RSA Forger { get; } = RSA.Create(2048);

    /// <summary>Builds the key set answer with the signing key, as Microsoft publishes it (<c>kty</c>, <c>use</c>, <c>kid</c>, <c>x5t</c>, <c>n</c>, <c>e</c>, <c>x5c</c>, <c>issuer</c>).</summary>
    /// <returns>The JSON document.</returns>
    public static string Jwks()
    {
        return JwksOf((KeyId, Signing));
    }

    /// <summary>Builds the key set answer after a rollover, publishing both keys.</summary>
    /// <returns>The JSON document.</returns>
    public static string RolledJwks()
    {
        return JwksOf((KeyId, Signing), (RolledKeyId, Rolled));
    }

    /// <summary>Builds a key set document.</summary>
    /// <param name="keys">The key ids and keys.</param>
    /// <returns>The JSON document.</returns>
    private static string JwksOf(params (string Id, RSA Key)[] keys)
    {
        var entries = keys.Select(k =>
        {
            var parameters = k.Key.ExportParameters(false);
            return new Dictionary<string, object>
            {
                ["kty"] = "RSA",
                ["use"] = "sig",
                ["kid"] = k.Id,
                ["x5t"] = k.Id,
                ["n"] = Base64Url.Encode(parameters.Modulus!),
                ["e"] = Base64Url.Encode(parameters.Exponent!),
                ["x5c"] = new[] { "MIIC" },
                ["issuer"] = "https://login.microsoftonline.com/{tenantid}/v2.0",
            };
        });
        return JsonSerializer.Serialize(new Dictionary<string, object> { ["keys"] = entries.ToArray() });
    }
}
