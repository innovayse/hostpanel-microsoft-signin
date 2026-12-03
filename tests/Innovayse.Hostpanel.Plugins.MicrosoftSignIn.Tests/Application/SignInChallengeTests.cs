using System.Web;
using Hostpanel.Sdk.Plugins.SignIn;
using Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Tests.Support;

namespace Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Tests.Application;

/// <summary>The authorization address and the configured switch, through the plugin's public surface.</summary>
public sealed class SignInChallengeTests
{
    /// <summary>Builds the challenge context of the sample attempt.</summary>
    /// <param name="loginHint">The login hint, or <see langword="null"/>.</param>
    /// <param name="redirect">The callback address.</param>
    /// <returns>The context.</returns>
    private static SignInChallengeContext Context(string? loginHint = null, string redirect = MicrosoftSamples.RedirectUri)
    {
        return new SignInChallengeContext(
            new Uri(redirect), MicrosoftSamples.State, MicrosoftSamples.Nonce, MicrosoftSamples.CodeChallenge, loginHint);
    }

    /// <summary>The address is the tenant's v2.0 authorize endpoint with the code flow, PKCE S256, state, nonce and query response mode.</summary>
    [Fact]
    public async Task CreateChallengeAsync_BuildsTheAuthorizeAddress()
    {
        var harness = new PluginHarness();

        var challenge = await harness.Plugin().CreateChallengeAsync(Context(), CancellationToken.None);

        var url = challenge.AuthorizationUrl;
        Assert.Equal(SignInResponseMode.Query, challenge.ResponseMode);
        Assert.Equal("https", url.Scheme);
        Assert.Equal("login.microsoftonline.com", url.Host);
        Assert.Equal("/" + MicrosoftSamples.TenantId + "/oauth2/v2.0/authorize", url.AbsolutePath);
        var query = HttpUtility.ParseQueryString(url.Query);
        Assert.Equal(MicrosoftSamples.ClientId, query["client_id"]);
        Assert.Equal("code", query["response_type"]);
        Assert.Equal(MicrosoftSamples.RedirectUri, query["redirect_uri"]);
        Assert.Equal("query", query["response_mode"]);
        Assert.Equal("openid email profile", query["scope"]);
        Assert.Equal(MicrosoftSamples.State, query["state"]);
        Assert.Equal(MicrosoftSamples.Nonce, query["nonce"]);
        Assert.Equal(MicrosoftSamples.CodeChallenge, query["code_challenge"]);
        Assert.Equal("S256", query["code_challenge_method"]);
        Assert.Null(query["login_hint"]);
        Assert.DoesNotContain(MicrosoftSamples.ClientSecret, url.AbsoluteUri);
        Assert.Empty(harness.Server.Requests);
    }

    /// <summary>A login hint is passed on.</summary>
    [Fact]
    public async Task CreateChallengeAsync_LoginHint_IsPassedOn()
    {
        var harness = new PluginHarness();

        var challenge = await harness.Plugin().CreateChallengeAsync(Context(MicrosoftSamples.Email), CancellationToken.None);

        Assert.Equal(MicrosoftSamples.Email, HttpUtility.ParseQueryString(challenge.AuthorizationUrl.Query)["login_hint"]);
    }

    /// <summary>The multi-tenant names are the path segment of the authorize endpoint.</summary>
    /// <param name="tenant">The tenant setting.</param>
    [Theory]
    [InlineData("common")]
    [InlineData("organizations")]
    [InlineData("consumers")]
    [InlineData("contoso.example")]
    public async Task CreateChallengeAsync_TenantSetting_IsThePathSegment(string tenant)
    {
        var harness = new PluginHarness().With("tenant", tenant);

        var challenge = await harness.Plugin().CreateChallengeAsync(Context(), CancellationToken.None);

        Assert.Equal("/" + tenant + "/oauth2/v2.0/authorize", challenge.AuthorizationUrl.AbsolutePath);
    }

    /// <summary>A callback address that is not https is refused.</summary>
    [Fact]
    public async Task CreateChallengeAsync_PlainHttpRedirect_Throws()
    {
        var harness = new PluginHarness();

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => harness.Plugin().CreateChallengeAsync(Context(redirect: "http://panel.example.com/cb"), CancellationToken.None));
    }

    /// <summary>The plugin is configured with a tenant, a client id and a secret, and not without one of them.</summary>
    /// <param name="key">The setting removed, or an empty text to remove none.</param>
    /// <param name="expected">Whether the plugin is configured.</param>
    [Theory]
    [InlineData("", true)]
    [InlineData("tenant", false)]
    [InlineData("client_id", false)]
    [InlineData("client_secret", false)]
    public void IsConfigured_RequiresTheThreeSettings(string key, bool expected)
    {
        var harness = new PluginHarness();
        if (key.Length > 0)
        {
            harness.With(key, null);
        }

        Assert.Equal(expected, harness.Plugin().IsConfigured);
        Assert.Empty(harness.Server.Requests);
    }

    /// <summary>The provider key is the stable <c>microsoft</c> of the callback address.</summary>
    [Fact]
    public void ProviderKey_IsMicrosoft()
    {
        Assert.Equal("microsoft", new PluginHarness().Plugin().ProviderKey);
    }
}
