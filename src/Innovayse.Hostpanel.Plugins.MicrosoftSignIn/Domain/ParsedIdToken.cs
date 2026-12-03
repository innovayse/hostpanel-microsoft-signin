namespace Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Domain;

/// <summary>A compact JSON web token taken apart, before its signature is checked.</summary>
public sealed class ParsedIdToken
{
    /// <summary>Initializes a new instance of the <see cref="ParsedIdToken"/> class.</summary>
    /// <param name="algorithm">The header's <c>alg</c>.</param>
    /// <param name="keyId">The header's <c>kid</c>.</param>
    /// <param name="signedPart">The ASCII bytes of <c>header.payload</c>, the input of the signature.</param>
    /// <param name="signature">The decoded signature.</param>
    /// <param name="claims">The payload's claims.</param>
    public ParsedIdToken(string algorithm, string keyId, byte[] signedPart, byte[] signature, IdTokenClaims claims)
    {
        Algorithm = algorithm;
        KeyId = keyId;
        SignedPart = signedPart;
        Signature = signature;
        Claims = claims;
    }

    /// <summary>Gets the signature algorithm.</summary>
    public string Algorithm { get; }

    /// <summary>Gets the id of the key that signed the token.</summary>
    public string KeyId { get; }

    /// <summary>Gets the signed bytes.</summary>
    public byte[] SignedPart { get; }

    /// <summary>Gets the signature.</summary>
    public byte[] Signature { get; }

    /// <summary>Gets the claims; trusted only after the signature verified.</summary>
    public IdTokenClaims Claims { get; }
}
