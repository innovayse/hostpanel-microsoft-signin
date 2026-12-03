using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using Hostpanel.Sdk.Plugins.Http;
using Hostpanel.Sdk.Plugins.SignIn;
using Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Application.Interfaces;
using Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Domain;
using Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Domain.Exceptions;
using Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Infrastructure.Configuration;
using Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Infrastructure.Dtos;

namespace Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Infrastructure;

/// <summary>
/// Calls the Microsoft identity platform's v2.0 endpoints of the configured tenant. Every call goes only to the
/// authority, is bounded in time and size through <see cref="PluginHttp"/>, and fails with a
/// <see cref="SignInFailedException"/> whose message holds no code, token, secret, address or answer body.
/// </summary>
internal sealed class MicrosoftIdentityClient : IMicrosoftIdentityApi
{
    /// <summary>The OAuth error of a refused, expired or already used code, or a PKCE verifier that does not match.</summary>
    private const string InvalidGrant = "invalid_grant";

    /// <summary>The OAuth error of a wrong client id or client secret.</summary>
    private const string InvalidClient = "invalid_client";

    /// <summary>The OAuth error of an app not allowed to use this grant.</summary>
    private const string UnauthorizedClient = "unauthorized_client";

    /// <summary>The grant type of the code redemption.</summary>
    private const string AuthorizationCodeGrant = "authorization_code";

    /// <summary>The key type of an RSA key.</summary>
    private const string RsaKeyType = "RSA";

    /// <summary>The use of a signing key.</summary>
    private const string SignatureUse = "sig";

    /// <summary>The most keys taken from one key set; Microsoft publishes a handful.</summary>
    private const int MaxKeys = 64;

    /// <summary>HTTP client every call is sent on.</summary>
    private readonly HttpClient _http;

    /// <summary>The SDK helper every call is sent and read through.</summary>
    private readonly PluginHttp _pluginHttp;

    /// <summary>The settings and the client secret.</summary>
    private readonly MicrosoftClientOptions _options;

    /// <summary>The authority the endpoints live under.</summary>
    private readonly Uri _authority;

    /// <summary>Initializes a new instance of the <see cref="MicrosoftIdentityClient"/> class.</summary>
    /// <param name="http">HTTP client every call is sent on.</param>
    /// <param name="pluginHttp">The SDK helper every call is sent and read through.</param>
    /// <param name="options">The settings and the client secret.</param>
    /// <param name="authority">The authority the endpoints live under.</param>
    public MicrosoftIdentityClient(HttpClient http, PluginHttp pluginHttp, MicrosoftClientOptions options, Uri authority)
    {
        _http = http;
        _pluginHttp = pluginHttp;
        _options = options;
        _authority = authority;
    }

    /// <summary>Gets the address of the tenant's key set, which identifies the key cache entry.</summary>
    public Uri KeysAddress => MicrosoftEndpoint.Keys(_authority, _options.Settings.Tenant);

    /// <inheritdoc/>
    public async Task<string> RedeemCodeAsync(string code, string codeVerifier, Uri redirectUri, CancellationToken ct)
    {
        var form = new List<KeyValuePair<string, string>>
        {
            new("client_id", _options.Settings.ClientId),
            new("scope", AuthorizationRequest.Scope),
            new("code", code),
            new("redirect_uri", redirectUri.AbsoluteUri),
            new("grant_type", AuthorizationCodeGrant),
            new("code_verifier", codeVerifier),
            new("client_secret", _options.ClientSecret),
        };
        var address = MicrosoftEndpoint.Token(_authority, _options.Settings.Tenant);
        using var request = new HttpRequestMessage(HttpMethod.Post, address) { Content = new FormUrlEncodedContent(form) };
        var (status, body) = await SendAsync(request, address, ct);
        if (status is >= HttpStatusCode.OK and < HttpStatusCode.MultipleChoices)
        {
            var token = Parse<TokenWire>(body)?.IdToken;
            if (string.IsNullOrEmpty(token))
            {
                throw new SignInFailedException(SignInFailureReason.InvalidToken, "Microsoft answered the code without an id_token.");
            }

            return token;
        }

        throw TokenFailure(status, Parse<TokenErrorWire>(body)?.Error);
    }

    /// <inheritdoc/>
    public async Task<IReadOnlyList<SigningKey>> FetchSigningKeysAsync(CancellationToken ct)
    {
        var address = KeysAddress;
        using var request = new HttpRequestMessage(HttpMethod.Get, address);
        var (status, body) = await SendAsync(request, address, ct);
        var set = status == HttpStatusCode.OK ? Parse<JwksWire>(body) : null;
        if (set?.Keys is null)
        {
            throw Unavailable("Microsoft's signing keys could not be read.");
        }

        var keys = new List<SigningKey>();
        foreach (var key in set.Keys.Take(MaxKeys))
        {
            if (key.KeyType == RsaKeyType
                && (key.Use is null || key.Use == SignatureUse)
                && !string.IsNullOrEmpty(key.KeyId)
                && Base64Url.TryDecode(key.Modulus, out var modulus)
                && Base64Url.TryDecode(key.Exponent, out var exponent))
            {
                keys.Add(new SigningKey(key.KeyId, modulus, exponent));
            }
        }

        return keys;
    }

    /// <inheritdoc/>
    public async Task<Guid> ResolveTenantIdAsync(CancellationToken ct)
    {
        var address = MicrosoftEndpoint.Metadata(_authority, _options.Settings.Tenant);
        using var request = new HttpRequestMessage(HttpMethod.Get, address);
        var (status, body) = await SendAsync(request, address, ct);
        if (status is >= HttpStatusCode.BadRequest and < HttpStatusCode.InternalServerError and not HttpStatusCode.TooManyRequests)
        {
            throw new SignInFailedException(SignInFailureReason.NotConfigured, "Microsoft does not know the configured tenant domain.");
        }

        var issuer = status == HttpStatusCode.OK ? Parse<OpenIdConfigurationWire>(body)?.Issuer : null;
        if (issuer is null)
        {
            throw Unavailable("The tenant metadata could not be read.");
        }

        if (!issuer.StartsWith(MicrosoftTenants.IssuerPrefix, StringComparison.Ordinal)
            || !issuer.EndsWith(MicrosoftTenants.IssuerSuffix, StringComparison.Ordinal)
            || !MicrosoftTenants.TryParseCanonical(
                issuer[MicrosoftTenants.IssuerPrefix.Length..^MicrosoftTenants.IssuerSuffix.Length], out var tenantId))
        {
            throw new SignInFailedException(SignInFailureReason.NotConfigured, "The tenant metadata names no single tenant.");
        }

        return tenantId;
    }

    /// <summary>Maps a failed token answer to a reason.</summary>
    /// <param name="status">The HTTP status.</param>
    /// <param name="error">The OAuth error code, or <see langword="null"/>.</param>
    /// <returns>The exception.</returns>
    private static SignInFailedException TokenFailure(HttpStatusCode status, string? error)
    {
        if (status >= HttpStatusCode.InternalServerError || status == HttpStatusCode.TooManyRequests)
        {
            return Unavailable("The Microsoft token endpoint is unavailable.");
        }

        return error switch
        {
            InvalidGrant => new SignInFailedException(SignInFailureReason.InvalidToken, "Microsoft refused the authorization code."),
            InvalidClient or UnauthorizedClient => new SignInFailedException(
                SignInFailureReason.NotConfigured, "Microsoft refused the client id or client secret."),
            _ => new SignInFailedException(SignInFailureReason.InvalidToken, "Microsoft refused the token request."),
        };
    }

    /// <summary>Builds the failure of a provider that cannot be used now.</summary>
    /// <param name="message">A fixed sentence.</param>
    /// <returns>The exception.</returns>
    private static SignInFailedException Unavailable(string message)
    {
        return new SignInFailedException(SignInFailureReason.ProviderUnavailable, message);
    }

    /// <summary>Parses a JSON answer.</summary>
    /// <typeparam name="T">The wire type.</typeparam>
    /// <param name="body">The answer body.</param>
    /// <returns>The document, or <see langword="null"/> when the body is not that JSON document.</returns>
    private static T? Parse<T>(byte[] body)
        where T : class
    {
        if (body.Length == 0)
        {
            return null;
        }

        try
        {
            return JsonSerializer.Deserialize<T>(body);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    /// <summary>Sends a request and reads the answer, whatever its status.</summary>
    /// <param name="request">The request.</param>
    /// <param name="address">The address the request was built for.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The status and the body.</returns>
    /// <exception cref="SignInFailedException">The call timed out, did not complete, was redirected or answered too much.</exception>
    private async Task<(HttpStatusCode Status, byte[] Body)> SendAsync(HttpRequestMessage request, Uri address, CancellationToken ct)
    {
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        try
        {
            using var response = await _pluginHttp.SendAsync(_http, request, MicrosoftEndpoint.Timeout, ct);
            PluginHttp.EnsureFinalHost(response, address);
            var body = await _pluginHttp.ReadBoundedAsync(response, MicrosoftEndpoint.MaxAnswerBytes, MicrosoftEndpoint.Timeout, ct);
            return (response.StatusCode, body);
        }
        catch (PluginHttpException)
        {
            throw Unavailable("Microsoft could not be reached.");
        }
    }
}
