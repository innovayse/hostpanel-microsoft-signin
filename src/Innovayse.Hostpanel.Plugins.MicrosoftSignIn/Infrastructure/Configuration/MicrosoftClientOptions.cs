using Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Domain;

namespace Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Infrastructure.Configuration;

/// <summary>
/// The checked settings and the client secret. A class and not a record, so no generated <c>ToString</c> can ever print
/// the secret.
/// </summary>
public sealed class MicrosoftClientOptions
{
    /// <summary>Initializes a new instance of the <see cref="MicrosoftClientOptions"/> class.</summary>
    /// <param name="settings">The settings that decide which tokens are accepted.</param>
    /// <param name="clientSecret">The client secret.</param>
    public MicrosoftClientOptions(SignInSettings settings, string clientSecret)
    {
        Settings = settings;
        ClientSecret = clientSecret;
    }

    /// <summary>Gets the settings that decide which tokens are accepted.</summary>
    public SignInSettings Settings { get; }

    /// <summary>Gets the client secret. Sent only in the body of the token request; never logged, thrown or returned.</summary>
    public string ClientSecret { get; }

    /// <inheritdoc/>
    public override string ToString()
    {
        return nameof(MicrosoftClientOptions);
    }
}
