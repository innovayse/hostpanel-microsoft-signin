using Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Application.Interfaces;
using Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Domain;

namespace Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Infrastructure;

/// <summary>Finds signing keys through the shared <see cref="SigningKeyCache"/>, reading them from Microsoft when needed.</summary>
internal sealed class CachedSigningKeySource : ISigningKeySource
{
    /// <summary>The shared key cache.</summary>
    private readonly SigningKeyCache _cache;

    /// <summary>Reads the key set from Microsoft.</summary>
    private readonly MicrosoftIdentityClient _client;

    /// <summary>Initializes a new instance of the <see cref="CachedSigningKeySource"/> class.</summary>
    /// <param name="cache">The shared key cache.</param>
    /// <param name="client">Reads the key set from Microsoft.</param>
    public CachedSigningKeySource(SigningKeyCache cache, MicrosoftIdentityClient client)
    {
        _cache = cache;
        _client = client;
    }

    /// <inheritdoc/>
    public Task<SigningKey?> FindAsync(string keyId, CancellationToken ct)
    {
        return _cache.FindAsync(_client.KeysAddress, keyId, _client.FetchSigningKeysAsync, ct);
    }
}
