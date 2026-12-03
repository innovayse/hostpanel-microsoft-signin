using Hostpanel.Sdk.Plugins.Http;
using Hostpanel.Sdk.Plugins.SignIn;
using Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Domain;
using Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Infrastructure;
using Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Infrastructure.Configuration;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;

namespace Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Application;

/// <summary>
/// Sign in with Microsoft: work and school accounts of Microsoft Entra ID and personal Microsoft accounts, through the
/// v2.0 OpenID Connect authorization code flow with PKCE. The host owns the state, the nonce, the PKCE verifier and
/// every account decision; this plugin builds the authorization address and, on the callback, redeems the code and
/// verifies the id_token (RS256 against the tenant's published keys, issuer with the tenant, audience, lifetime and
/// nonce). Configured from the admin Integrations page through the <c>integration:microsoft-signin:*</c> settings; the
/// client secret is a secret setting, stored encrypted by the host.
/// </summary>
public sealed class MicrosoftSignInPlugin : ISignInPlugin
{
    /// <summary>The plugin id as declared in plugin.json.</summary>
    public const string PluginId = "microsoft-signin";

    /// <summary>The provider key the host stores with every linked identity and puts in the callback address.</summary>
    public const string Provider = "microsoft";

    /// <summary>Reads the settings.</summary>
    private readonly MicrosoftSettingsReader _settings;

    /// <summary>Structured logger; it never receives a code, a token, a secret or an email.</summary>
    private readonly ILogger<MicrosoftSignInPlugin> _logger;

    /// <summary>HTTP client used for every call to Microsoft.</summary>
    private readonly HttpClient _http;

    /// <summary>The clock the token lifetime and the key cache run on.</summary>
    private readonly TimeProvider _time;

    /// <summary>The authority the endpoints live under; Microsoft's own except in tests.</summary>
    private readonly Uri _authority;

    /// <summary>The signing keys read from Microsoft, kept for as long as the plugin lives.</summary>
    private readonly SigningKeyCache _keys;

    /// <summary>Initializes the plugin; called by the plugin activator through its public constructor.</summary>
    /// <param name="configuration">Composed configuration carrying the integration settings.</param>
    /// <param name="logger">Structured logger.</param>
    /// <param name="httpClientFactory">Factory for the outbound HTTP client.</param>
    public MicrosoftSignInPlugin(
        IConfiguration configuration,
        ILogger<MicrosoftSignInPlugin> logger,
        IHttpClientFactory httpClientFactory)
        : this(configuration, logger, httpClientFactory.CreateClient(PluginId), TimeProvider.System, MicrosoftEndpoint.DefaultAuthority)
    {
    }

    /// <summary>
    /// Test seam: initializes the plugin with an explicit HTTP client, clock and authority. Internal, so the activator
    /// only ever sees the factory constructor and an operator can never point the plugin elsewhere.
    /// </summary>
    /// <param name="configuration">Composed configuration carrying the integration settings.</param>
    /// <param name="logger">Structured logger.</param>
    /// <param name="httpClient">HTTP client used for Microsoft calls.</param>
    /// <param name="time">The clock the token lifetime and the key cache run on.</param>
    /// <param name="authority">The authority the endpoints live under.</param>
    internal MicrosoftSignInPlugin(
        IConfiguration configuration,
        ILogger<MicrosoftSignInPlugin> logger,
        HttpClient httpClient,
        TimeProvider time,
        Uri authority)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(logger);
        ArgumentNullException.ThrowIfNull(httpClient);
        ArgumentNullException.ThrowIfNull(time);
        ArgumentNullException.ThrowIfNull(authority);

        _settings = new MicrosoftSettingsReader(configuration);
        _logger = logger;
        _http = httpClient;
        _time = time;
        _authority = authority;
        _keys = new SigningKeyCache(time);
    }

    /// <inheritdoc/>
    public string ProviderKey => Provider;

    /// <inheritdoc/>
    public bool IsConfigured
    {
        get
        {
            try
            {
                _settings.Read();
                return true;
            }
            catch (InvalidOperationException)
            {
                return false;
            }
        }
    }

    /// <inheritdoc/>
    /// <exception cref="InvalidOperationException">A setting is missing or malformed, or the callback address is not https.</exception>
    public Task<SignInChallenge> CreateChallengeAsync(SignInChallengeContext context, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(context);

        var options = _settings.Read();
        if (!IsAcceptedRedirect(context.RedirectUri))
        {
            throw new InvalidOperationException("Microsoft sign-in: the callback address must be an absolute https address.");
        }

        var url = AuthorizationRequest.Build(
            MicrosoftEndpoint.Authorize(_authority, options.Settings.Tenant), options.Settings.ClientId, context);
        return Task.FromResult(new SignInChallenge(url, SignInResponseMode.Query));
    }

    /// <inheritdoc/>
    public async Task<SignInResult> CompleteAsync(SignInCallbackContext context, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(context);

        MicrosoftClientOptions options;
        try
        {
            options = _settings.Read();
        }
        catch (InvalidOperationException ex)
        {
            _logger.LogWarning("Microsoft sign-in is not configured: {Problem}", ex.Message);
            return SignInResult.Failed(SignInFailureReason.NotConfigured);
        }

        var client = new MicrosoftIdentityClient(_http, new PluginHttp(_time), options, _authority);
        var verifier = new IdTokenVerifier(new CachedSigningKeySource(_keys, client), _time);
        var result = await new MicrosoftSignInFlow(client, verifier, options.Settings).CompleteAsync(context, ct);
        if (result.Failure is { } reason)
        {
            _logger.LogWarning("Microsoft sign-in failed: {Reason}", reason);
        }

        return result;
    }

    /// <summary>Tells whether a callback address may be sent to Microsoft.</summary>
    /// <param name="redirectUri">The host's callback address.</param>
    /// <returns><see langword="true"/> for an absolute https address without user info or fragment.</returns>
    private static bool IsAcceptedRedirect(Uri redirectUri)
    {
        return redirectUri.IsAbsoluteUri
            && redirectUri.Scheme == Uri.UriSchemeHttps
            && redirectUri.UserInfo.Length == 0
            && redirectUri.Fragment.Length == 0;
    }
}
