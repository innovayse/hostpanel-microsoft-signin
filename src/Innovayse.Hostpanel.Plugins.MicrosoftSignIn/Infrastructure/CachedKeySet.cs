using Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Domain;

namespace Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Infrastructure;

/// <summary>One key set read from Microsoft, immutable, with where and when it was read.</summary>
internal sealed class CachedKeySet
{
    /// <summary>Initializes a new instance of the <see cref="CachedKeySet"/> class.</summary>
    /// <param name="address">The key set address it was read from.</param>
    /// <param name="keys">The keys by key id.</param>
    /// <param name="fetchedAt">When it was read.</param>
    public CachedKeySet(Uri address, IReadOnlyDictionary<string, SigningKey> keys, DateTimeOffset fetchedAt)
    {
        Address = address;
        Keys = keys;
        FetchedAt = fetchedAt;
    }

    /// <summary>Gets the key set address it was read from.</summary>
    public Uri Address { get; }

    /// <summary>Gets the keys by key id.</summary>
    public IReadOnlyDictionary<string, SigningKey> Keys { get; }

    /// <summary>Gets when it was read.</summary>
    public DateTimeOffset FetchedAt { get; }
}
