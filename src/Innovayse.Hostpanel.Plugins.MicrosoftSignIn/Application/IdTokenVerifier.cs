using System.Security.Cryptography;
using Hostpanel.Sdk.Plugins.SignIn;
using Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Application.Interfaces;
using Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Domain;
using Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Domain.Exceptions;

namespace Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Application;

/// <summary>
/// Verifies an id_token: the RS256 signature against Microsoft's published keys, then the version, audience, lifetime
/// and nonce (<see cref="IdTokenRules"/>). The issuer and tenant are checked afterwards by <see cref="IssuerPolicy"/>.
/// </summary>
public sealed class IdTokenVerifier
{
    /// <summary>The smallest RSA key accepted, in bits.</summary>
    private const int MinKeyBits = 2048;

    /// <summary>Finds the signing key a token names.</summary>
    private readonly ISigningKeySource _keys;

    /// <summary>The clock the lifetime is checked against.</summary>
    private readonly TimeProvider _time;

    /// <summary>Initializes a new instance of the <see cref="IdTokenVerifier"/> class.</summary>
    /// <param name="keys">Finds the signing key a token names.</param>
    /// <param name="time">The clock the lifetime is checked against.</param>
    public IdTokenVerifier(ISigningKeySource keys, TimeProvider time)
    {
        ArgumentNullException.ThrowIfNull(keys);
        ArgumentNullException.ThrowIfNull(time);
        _keys = keys;
        _time = time;
    }

    /// <summary>Verifies a token.</summary>
    /// <param name="idToken">The compact id_token.</param>
    /// <param name="clientId">The app's client id, the only accepted audience.</param>
    /// <param name="nonce">The attempt's nonce.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The verified claims.</returns>
    /// <exception cref="SignInFailedException">The token does not verify, or the key set could not be read.</exception>
    public async Task<IdTokenClaims> VerifyAsync(string idToken, string clientId, string nonce, CancellationToken ct)
    {
        var parsed = IdTokenReader.Read(idToken) ?? throw Invalid("The id_token is not a well-formed signed token.");
        if (parsed.Algorithm != IdTokenRules.Algorithm)
        {
            throw Invalid("The id_token is not signed with RS256.");
        }

        var key = await _keys.FindAsync(parsed.KeyId, ct) ?? throw Invalid("The id_token names a key Microsoft does not publish.");
        if (!SignatureIsValid(parsed, key))
        {
            throw Invalid("The id_token signature does not verify.");
        }

        if (!IdTokenRules.AreValid(parsed.Claims, clientId, nonce, _time.GetUtcNow()))
        {
            throw Invalid("The id_token is for another app, outside its lifetime or of another attempt.");
        }

        return parsed.Claims;
    }

    /// <summary>Checks the RS256 signature.</summary>
    /// <param name="parsed">The token.</param>
    /// <param name="key">The key it names.</param>
    /// <returns><see langword="true"/> when the signature verifies with a key of at least <see cref="MinKeyBits"/> bits.</returns>
    private static bool SignatureIsValid(ParsedIdToken parsed, SigningKey key)
    {
        try
        {
            using var rsa = RSA.Create();
            rsa.ImportParameters(new RSAParameters { Modulus = key.Modulus, Exponent = key.Exponent });
            if (rsa.KeySize < MinKeyBits)
            {
                return false;
            }

            return rsa.VerifyData(parsed.SignedPart, parsed.Signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    /// <summary>Builds the failure of a token that does not verify.</summary>
    /// <param name="message">A fixed sentence.</param>
    /// <returns>The exception.</returns>
    private static SignInFailedException Invalid(string message)
    {
        return new SignInFailedException(SignInFailureReason.InvalidToken, message);
    }
}
