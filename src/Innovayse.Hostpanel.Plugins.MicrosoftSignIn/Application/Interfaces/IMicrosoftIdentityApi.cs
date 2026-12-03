using Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Domain;
using Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Domain.Exceptions;

namespace Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Application.Interfaces;

/// <summary>The calls the plugin makes to the Microsoft identity platform. Every failure is a <see cref="SignInFailedException"/>.</summary>
public interface IMicrosoftIdentityApi
{
    /// <summary>Redeems an authorization code at the token endpoint.</summary>
    /// <param name="code">The authorization code from the callback.</param>
    /// <param name="codeVerifier">The attempt's PKCE verifier.</param>
    /// <param name="redirectUri">The callback address the authorization request used.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The id_token, not yet verified.</returns>
    /// <exception cref="SignInFailedException">The code was refused, the settings are wrong, or Microsoft could not be reached.</exception>
    Task<string> RedeemCodeAsync(string code, string codeVerifier, Uri redirectUri, CancellationToken ct);

    /// <summary>Reads the tenant's published signing keys.</summary>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The usable RSA signing keys.</returns>
    /// <exception cref="SignInFailedException">Microsoft could not be reached or answered something unreadable.</exception>
    Task<IReadOnlyList<SigningKey>> FetchSigningKeysAsync(CancellationToken ct);

    /// <summary>Resolves the tenant id of a verified domain from its OpenID Connect metadata.</summary>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The tenant id.</returns>
    /// <exception cref="SignInFailedException">The domain is unknown, or Microsoft could not be reached.</exception>
    Task<Guid> ResolveTenantIdAsync(CancellationToken ct);
}
