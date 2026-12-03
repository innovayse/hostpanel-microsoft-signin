using System.Net;
using Hostpanel.Sdk.Plugins.SignIn;
using Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Application;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Time.Testing;

namespace Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Tests.Support;

/// <summary>
/// The plugin wired to the stub Microsoft identity platform, a capturing logger and a clock the test moves. The
/// settings name the sample tenant by default; a test overrides one with <see cref="With"/>.
/// </summary>
internal sealed class PluginHarness
{
    /// <summary>The settings, by key without the <c>integration:microsoft-signin:</c> prefix.</summary>
    private readonly Dictionary<string, string?> _settings = new()
    {
        ["tenant"] = MicrosoftSamples.TenantId,
        ["client_id"] = MicrosoftSamples.ClientId,
        ["client_secret"] = MicrosoftSamples.ClientSecret,
    };

    /// <summary>The plugin, built once so its key cache lives across calls like in the host.</summary>
    private MicrosoftSignInPlugin? _plugin;

    /// <summary>Gets the stub Microsoft identity platform.</summary>
    public StubHttpServer Server { get; } = new();

    /// <summary>Gets the logger the plugin writes to.</summary>
    public CapturingLogger<MicrosoftSignInPlugin> Logger { get; } = new();

    /// <summary>Gets the clock.</summary>
    public FakeTimeProvider Time { get; } = new(new DateTimeOffset(2026, 12, 1, 12, 0, 0, TimeSpan.Zero));

    /// <summary>Changes one setting; call before the plugin is first used.</summary>
    /// <param name="key">The setting key.</param>
    /// <param name="value">The value, or <see langword="null"/> to remove it.</param>
    /// <returns>This harness.</returns>
    public PluginHarness With(string key, string? value)
    {
        _settings[key] = value;
        _plugin = null;
        return this;
    }

    /// <summary>Gets the plugin on the current settings.</summary>
    /// <returns>The plugin.</returns>
    public MicrosoftSignInPlugin Plugin()
    {
        if (_plugin is null)
        {
            var configuration = new ConfigurationBuilder()
                .AddInMemoryCollection(_settings.Select(s => new KeyValuePair<string, string?>("integration:microsoft-signin:" + s.Key, s.Value)))
                .Build();
            _plugin = new MicrosoftSignInPlugin(
                configuration, Logger, new HttpClient(Server), Time, new Uri("https://login.microsoftonline.com/"));
        }

        return _plugin;
    }

    /// <summary>Sets up the token endpoint of a tenant segment to answer an id_token, and the key set to publish the signing key.</summary>
    /// <param name="idToken">The id_token the token endpoint answers.</param>
    /// <param name="segment">The tenant path segment.</param>
    public void AnswerToken(string idToken, string segment = MicrosoftSamples.TenantId)
    {
        Server.Reply(HttpMethod.Post, "/" + segment + "/oauth2/v2.0/token", HttpStatusCode.OK, TokenFactory.TokenAnswer(idToken));
        Server.Reply(HttpMethod.Get, "/" + segment + "/discovery/v2.0/keys", HttpStatusCode.OK, TestKeys.Jwks());
    }

    /// <summary>Builds the callback context of the sample attempt.</summary>
    /// <param name="parameters">Extra callback parameters, or <see langword="null"/> for none.</param>
    /// <returns>The context.</returns>
    public static SignInCallbackContext Callback(IReadOnlyDictionary<string, string>? parameters = null)
    {
        return new SignInCallbackContext(
            new Uri(MicrosoftSamples.RedirectUri),
            MicrosoftSamples.Code,
            MicrosoftSamples.CodeVerifier,
            MicrosoftSamples.Nonce,
            parameters ?? new Dictionary<string, string>());
    }

    /// <summary>Completes the sample attempt.</summary>
    /// <returns>The result.</returns>
    public Task<SignInResult> CompleteAsync()
    {
        return Plugin().CompleteAsync(Callback(), CancellationToken.None);
    }
}
