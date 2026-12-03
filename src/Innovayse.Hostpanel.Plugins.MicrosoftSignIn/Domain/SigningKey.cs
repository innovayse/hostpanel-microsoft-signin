namespace Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Domain;

/// <summary>One RSA public key Microsoft signs tokens with, as published in its key set.</summary>
public sealed class SigningKey
{
    /// <summary>Initializes a new instance of the <see cref="SigningKey"/> class.</summary>
    /// <param name="keyId">The key id (<c>kid</c>) a token header names.</param>
    /// <param name="modulus">The RSA modulus, big-endian bytes.</param>
    /// <param name="exponent">The RSA public exponent, big-endian bytes.</param>
    public SigningKey(string keyId, byte[] modulus, byte[] exponent)
    {
        KeyId = keyId;
        Modulus = modulus;
        Exponent = exponent;
    }

    /// <summary>Gets the key id.</summary>
    public string KeyId { get; }

    /// <summary>Gets the RSA modulus, big-endian bytes.</summary>
    public byte[] Modulus { get; }

    /// <summary>Gets the RSA public exponent, big-endian bytes.</summary>
    public byte[] Exponent { get; }
}
