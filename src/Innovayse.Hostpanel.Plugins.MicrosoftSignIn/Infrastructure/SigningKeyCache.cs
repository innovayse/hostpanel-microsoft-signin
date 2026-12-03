using Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Domain;

namespace Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Infrastructure;

/// <summary>
/// Keeps the last key set read from Microsoft, so a sign-in does not read it every time. An unknown key id reads the set
/// again (Microsoft rolls its keys over), but at most once per <see cref="MinRefreshInterval"/>, so tokens naming made-up
/// key ids cannot make the plugin hammer Microsoft. A set older than <see cref="Lifetime"/> is read again. Safe for
/// concurrent sign-ins; one refresh runs at a time.
/// </summary>
internal sealed class SigningKeyCache
{
    /// <summary>How long a key set is used before it is read again.</summary>
    public static readonly TimeSpan Lifetime = TimeSpan.FromHours(24);

    /// <summary>The shortest time between two reads of the same key set.</summary>
    public static readonly TimeSpan MinRefreshInterval = TimeSpan.FromMinutes(5);

    /// <summary>Lets one refresh run at a time. It lives as long as the plugin and its wait handle is never used, so it is not disposed.</summary>
    private readonly SemaphoreSlim _refresh = new(1, 1);

    /// <summary>The clock the ages are measured on.</summary>
    private readonly TimeProvider _time;

    /// <summary>The last key set read, or <see langword="null"/> before the first read.</summary>
    private volatile CachedKeySet? _current;

    /// <summary>Initializes a new instance of the <see cref="SigningKeyCache"/> class.</summary>
    /// <param name="time">The clock the ages are measured on.</param>
    public SigningKeyCache(TimeProvider time)
    {
        ArgumentNullException.ThrowIfNull(time);
        _time = time;
    }

    /// <summary>Finds a key, reading the key set when it is missing, stale, or does not hold the key id.</summary>
    /// <param name="address">The key set address; a change of tenant setting changes it and drops the old set.</param>
    /// <param name="keyId">The key id.</param>
    /// <param name="fetch">Reads the key set from Microsoft.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The key, or <see langword="null"/> when Microsoft does not publish it.</returns>
    public async Task<SigningKey?> FindAsync(
        Uri address, string keyId, Func<CancellationToken, Task<IReadOnlyList<SigningKey>>> fetch, CancellationToken ct)
    {
        if (Lookup(_current, address, keyId, requireFresh: true) is { } cached)
        {
            return cached;
        }

        await _refresh.WaitAsync(ct);
        try
        {
            // Another sign-in may have refreshed while this one waited.
            var current = _current;
            if (Lookup(current, address, keyId, requireFresh: true) is { } refreshed)
            {
                return refreshed;
            }

            var now = _time.GetUtcNow();
            if (current is not null && current.Address == address && now - current.FetchedAt < MinRefreshInterval)
            {
                return null;
            }

            var keys = await fetch(ct);
            var byId = new Dictionary<string, SigningKey>(StringComparer.Ordinal);
            foreach (var key in keys)
            {
                byId.TryAdd(key.KeyId, key);
            }

            var set = new CachedKeySet(address, byId, now);
            _current = set;
            return Lookup(set, address, keyId, requireFresh: false);
        }
        finally
        {
            _refresh.Release();
        }
    }

    /// <summary>Looks a key up in a key set.</summary>
    /// <param name="set">The set, possibly <see langword="null"/>.</param>
    /// <param name="address">The address the key must come from.</param>
    /// <param name="keyId">The key id.</param>
    /// <param name="requireFresh">Whether a set older than <see cref="Lifetime"/> is ignored.</param>
    /// <returns>The key, or <see langword="null"/>.</returns>
    private SigningKey? Lookup(CachedKeySet? set, Uri address, string keyId, bool requireFresh)
    {
        if (set is null || set.Address != address)
        {
            return null;
        }

        if (requireFresh && _time.GetUtcNow() - set.FetchedAt >= Lifetime)
        {
            return null;
        }

        return set.Keys.TryGetValue(keyId, out var key) ? key : null;
    }
}
