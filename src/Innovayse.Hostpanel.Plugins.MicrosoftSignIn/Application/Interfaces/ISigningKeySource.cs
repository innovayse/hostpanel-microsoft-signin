using Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Domain;
using Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Domain.Exceptions;

namespace Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Application.Interfaces;

/// <summary>Finds the key a token names among Microsoft's published signing keys.</summary>
public interface ISigningKeySource
{
    /// <summary>Finds a key by its id, reading the key set again when the id is unknown (a key rollover).</summary>
    /// <param name="keyId">The <c>kid</c> of the token header.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The key, or <see langword="null"/> when Microsoft does not publish it.</returns>
    /// <exception cref="SignInFailedException">The key set could not be read.</exception>
    Task<SigningKey?> FindAsync(string keyId, CancellationToken ct);
}
