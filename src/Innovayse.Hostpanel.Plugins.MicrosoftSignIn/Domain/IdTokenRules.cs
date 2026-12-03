using System.Security.Cryptography;
using System.Text;

namespace Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Domain;

/// <summary>The checks of an id_token's claims that do not depend on the tenant: version, audience, lifetime and nonce.</summary>
public static class IdTokenRules
{
    /// <summary>The only signature algorithm accepted; Microsoft signs id_tokens with RS256.</summary>
    public const string Algorithm = "RS256";

    /// <summary>The token version of the v2.0 endpoint.</summary>
    public const string Version = "2.0";

    /// <summary>How far the clocks of Microsoft and this server may disagree.</summary>
    public static readonly TimeSpan ClockSkew = TimeSpan.FromMinutes(2);

    /// <summary>Tells whether the claims are for this app, valid now and of this attempt.</summary>
    /// <param name="claims">The claims of a token whose signature verified.</param>
    /// <param name="clientId">The app's client id, the only accepted audience.</param>
    /// <param name="nonce">The nonce of the attempt.</param>
    /// <param name="now">The current time.</param>
    /// <returns><see langword="true"/> when every check passes.</returns>
    public static bool AreValid(IdTokenClaims claims, string clientId, string nonce, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(claims);

        if (claims.Version != Version)
        {
            return false;
        }

        // A v2.0 id_token has exactly one audience, the client id; an array naming others is refused.
        if (claims.Audiences.Count != 1 || claims.Audiences[0] != clientId)
        {
            return false;
        }

        var seconds = now.ToUnixTimeSeconds();
        var skew = (long)ClockSkew.TotalSeconds;
        if (claims.ExpiresAt is not { } expires || seconds >= expires + skew)
        {
            return false;
        }

        if (claims.NotBefore is { } notBefore && seconds + skew < notBefore)
        {
            return false;
        }

        return claims.Nonce is { } tokenNonce && FixedTimeEquals(tokenNonce, nonce);
    }

    /// <summary>Compares two texts in time that does not depend on where they differ.</summary>
    /// <param name="left">The first text.</param>
    /// <param name="right">The second text.</param>
    /// <returns><see langword="true"/> when equal.</returns>
    private static bool FixedTimeEquals(string left, string right)
    {
        return CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(left), Encoding.UTF8.GetBytes(right));
    }
}
