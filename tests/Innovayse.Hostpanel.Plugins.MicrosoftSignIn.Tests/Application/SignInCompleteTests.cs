using System.Net;
using Hostpanel.Sdk.Plugins.SignIn;
using Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Tests.Support;

namespace Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Tests.Application;

/// <summary>The callback through the plugin's public surface, against the stub Microsoft identity platform.</summary>
public sealed class SignInCompleteTests
{
    /// <summary>A first sign-in redeems the code with PKCE and the secret, verifies the token and answers the identity.</summary>
    [Fact]
    public async Task CompleteAsync_FirstSignIn_ReturnsVerifiedIdentity()
    {
        var harness = new PluginHarness();
        harness.AnswerToken(TokenFactory.Sign(TokenFactory.Claims(harness.Time.GetUtcNow())));

        var result = await harness.CompleteAsync();

        Assert.Null(result.Failure);
        var identity = Assert.IsType<ExternalIdentity>(result.Identity);
        Assert.Equal(MicrosoftSamples.TenantId + ":" + MicrosoftSamples.ObjectId, identity.Subject);
        Assert.Equal(MicrosoftSamples.Email, identity.Email);
        Assert.True(identity.EmailVerified);
        Assert.Equal("Abe", identity.GivenName);
        Assert.Equal("Doe", identity.FamilyName);

        var token = Assert.Single(harness.Server.Requests, r => r.Path == MicrosoftSamples.TokenPath);
        Assert.Equal("login.microsoftonline.com", token.Host);
        Assert.Contains("grant_type=authorization_code", token.Body);
        Assert.Contains("code=" + Uri.EscapeDataString(MicrosoftSamples.Code), token.Body);
        Assert.Contains("code_verifier=" + Uri.EscapeDataString(MicrosoftSamples.CodeVerifier), token.Body);
        Assert.Contains("client_id=" + MicrosoftSamples.ClientId, token.Body);
        Assert.Contains("redirect_uri=" + Uri.EscapeDataString(MicrosoftSamples.RedirectUri), token.Body);
        Assert.Contains("client_secret=", token.Body);
    }

    /// <summary>A returning sign-in of the same person answers the same subject and reuses the cached signing keys.</summary>
    [Fact]
    public async Task CompleteAsync_ReturningSignIn_SameSubjectAndKeysReadOnce()
    {
        var harness = new PluginHarness();
        harness.AnswerToken(TokenFactory.Sign(TokenFactory.Claims(harness.Time.GetUtcNow())));

        var first = await harness.CompleteAsync();
        harness.Time.Advance(TimeSpan.FromMinutes(10));
        var second = await harness.CompleteAsync();

        Assert.NotNull(first.Identity);
        Assert.NotNull(second.Identity);
        Assert.Equal(first.Identity!.Subject, second.Identity!.Subject);
        Assert.Equal(1, harness.Server.Count(HttpMethod.Get, MicrosoftSamples.KeysPath));
    }

    /// <summary>A token signed with a key that appeared after the cache was filled reads the key set again and verifies.</summary>
    [Fact]
    public async Task CompleteAsync_KeyRollover_ReadsTheKeySetAgain()
    {
        var harness = new PluginHarness();
        var now = harness.Time.GetUtcNow();
        harness.Server.Reply(HttpMethod.Post, MicrosoftSamples.TokenPath, HttpStatusCode.OK, TokenFactory.TokenAnswer(TokenFactory.Sign(TokenFactory.Claims(now))));
        harness.Server.Reply(
            HttpMethod.Post,
            MicrosoftSamples.TokenPath,
            HttpStatusCode.OK,
            TokenFactory.TokenAnswer(TokenFactory.Sign(TokenFactory.Claims(now), TestKeys.Rolled, TestKeys.RolledKeyId)));
        harness.Server.Reply(HttpMethod.Get, MicrosoftSamples.KeysPath, HttpStatusCode.OK, TestKeys.Jwks());
        harness.Server.Reply(HttpMethod.Get, MicrosoftSamples.KeysPath, HttpStatusCode.OK, TestKeys.RolledJwks());
        Assert.NotNull((await harness.CompleteAsync()).Identity);
        harness.Time.Advance(TimeSpan.FromMinutes(10));

        var result = await harness.CompleteAsync();

        Assert.NotNull(result.Identity);
        Assert.Equal(2, harness.Server.Count(HttpMethod.Get, MicrosoftSamples.KeysPath));
    }

    /// <summary>A token whose nonce is not the attempt's is refused.</summary>
    [Fact]
    public async Task CompleteAsync_WrongNonce_InvalidToken()
    {
        await AssertRefusedAsync(claims => claims["nonce"] = "another-nonce", SignInFailureReason.InvalidToken);
    }

    /// <summary>A token without a nonce is refused.</summary>
    [Fact]
    public async Task CompleteAsync_MissingNonce_InvalidToken()
    {
        await AssertRefusedAsync(claims => claims.Remove("nonce"), SignInFailureReason.InvalidToken);
    }

    /// <summary>A token that expired more than the allowed clock skew ago is refused.</summary>
    [Fact]
    public async Task CompleteAsync_ExpiredToken_InvalidToken()
    {
        var harness = new PluginHarness();
        var claims = TokenFactory.Claims(harness.Time.GetUtcNow().AddHours(-2));
        harness.AnswerToken(TokenFactory.Sign(claims));

        var result = await harness.CompleteAsync();

        Assert.Equal(SignInFailureReason.InvalidToken, result.Failure);
    }

    /// <summary>A token not valid yet (its <c>nbf</c> beyond the clock skew) is refused.</summary>
    [Fact]
    public async Task CompleteAsync_NotYetValid_InvalidToken()
    {
        var harness = new PluginHarness();
        harness.AnswerToken(TokenFactory.Sign(TokenFactory.Claims(harness.Time.GetUtcNow().AddMinutes(10))));

        var result = await harness.CompleteAsync();

        Assert.Equal(SignInFailureReason.InvalidToken, result.Failure);
    }

    /// <summary>A token signed with a key Microsoft never published, under a published key id, is refused.</summary>
    [Fact]
    public async Task CompleteAsync_BadSignature_InvalidToken()
    {
        var harness = new PluginHarness();
        harness.AnswerToken(TokenFactory.Sign(TokenFactory.Claims(harness.Time.GetUtcNow()), TestKeys.Forger));

        var result = await harness.CompleteAsync();

        Assert.Equal(SignInFailureReason.InvalidToken, result.Failure);
    }

    /// <summary>A token whose payload was changed after signing is refused.</summary>
    [Fact]
    public async Task CompleteAsync_TamperedPayload_InvalidToken()
    {
        var harness = new PluginHarness();
        var token = TokenFactory.Sign(TokenFactory.Claims(harness.Time.GetUtcNow()));
        var other = TokenFactory.Claims(harness.Time.GetUtcNow());
        other["oid"] = "00000000-0000-0000-0000-00000000beef";
        var forged = TokenFactory.Sign(other).Split('.');
        var parts = token.Split('.');
        harness.AnswerToken(parts[0] + "." + forged[1] + "." + parts[2]);

        var result = await harness.CompleteAsync();

        Assert.Equal(SignInFailureReason.InvalidToken, result.Failure);
    }

    /// <summary>A token that is not RS256 (here HS256, or none) is refused before any key is used.</summary>
    /// <param name="algorithm">The algorithm written in the header.</param>
    [Theory]
    [InlineData("HS256")]
    [InlineData("none")]
    public async Task CompleteAsync_OtherAlgorithm_InvalidToken(string algorithm)
    {
        var harness = new PluginHarness();
        harness.AnswerToken(TokenFactory.Sign(TokenFactory.Claims(harness.Time.GetUtcNow()), algorithm: algorithm));

        var result = await harness.CompleteAsync();

        Assert.Equal(SignInFailureReason.InvalidToken, result.Failure);
    }

    /// <summary>A token naming a key id Microsoft does not publish is refused.</summary>
    [Fact]
    public async Task CompleteAsync_UnknownKeyId_InvalidToken()
    {
        var harness = new PluginHarness();
        harness.AnswerToken(TokenFactory.Sign(TokenFactory.Claims(harness.Time.GetUtcNow()), TestKeys.Forger, "forged-kid"));

        var result = await harness.CompleteAsync();

        Assert.Equal(SignInFailureReason.InvalidToken, result.Failure);
    }

    /// <summary>A token issued to another app is refused.</summary>
    [Fact]
    public async Task CompleteAsync_WrongAudience_InvalidToken()
    {
        await AssertRefusedAsync(claims => claims["aud"] = "11112222-bbbb-3333-cccc-4444dddd5555", SignInFailureReason.InvalidToken);
    }

    /// <summary>A token whose audience is an array naming this app and another is refused.</summary>
    [Fact]
    public async Task CompleteAsync_SeveralAudiences_InvalidToken()
    {
        await AssertRefusedAsync(
            claims => claims["aud"] = new[] { MicrosoftSamples.ClientId, "11112222-bbbb-3333-cccc-4444dddd5555" },
            SignInFailureReason.InvalidToken);
    }

    /// <summary>A v1.0 token is refused.</summary>
    [Fact]
    public async Task CompleteAsync_VersionOne_InvalidToken()
    {
        await AssertRefusedAsync(claims => claims["ver"] = "1.0", SignInFailureReason.InvalidToken);
    }

    /// <summary>With a specific tenant, a token of another tenant (issuer and tid both of that tenant) is refused.</summary>
    [Fact]
    public async Task CompleteAsync_SpecificTenant_RefusesOtherTenant()
    {
        await AssertRefusedAsync(
            claims =>
            {
                claims["tid"] = MicrosoftSamples.OtherTenantId;
                claims["iss"] = "https://login.microsoftonline.com/" + MicrosoftSamples.OtherTenantId + "/v2.0";
            },
            SignInFailureReason.InvalidToken);
    }

    /// <summary>With a specific tenant, a token whose issuer is not exactly the tenant's v2.0 issuer is refused.</summary>
    /// <param name="issuer">The issuer written in the token.</param>
    [Theory]
    [InlineData("https://login.microsoftonline.com/aaaabbbb-0000-cccc-1111-dddd2222eeee/")]
    [InlineData("https://sts.windows.net/aaaabbbb-0000-cccc-1111-dddd2222eeee/")]
    [InlineData("https://login.microsoftonline.com/{tenantid}/v2.0")]
    [InlineData("https://login.microsoftonline.com/AAAABBBB-0000-CCCC-1111-DDDD2222EEEE/v2.0")]
    public async Task CompleteAsync_SpecificTenant_RefusesOtherIssuer(string issuer)
    {
        await AssertRefusedAsync(claims => claims["iss"] = issuer, SignInFailureReason.InvalidToken);
    }

    /// <summary>
    /// With <c>common</c>, a token of a forged tenant is refused: its issuer names the operator's tenant while its
    /// <c>tid</c> names another, so the issuer filled with the <c>tid</c> does not match.
    /// </summary>
    [Fact]
    public async Task CompleteAsync_Common_IssuerNotMatchingTid_InvalidToken()
    {
        var harness = new PluginHarness().With("tenant", "common");
        var claims = TokenFactory.Claims(harness.Time.GetUtcNow());
        claims["tid"] = MicrosoftSamples.OtherTenantId;
        harness.AnswerToken(TokenFactory.Sign(claims), "common");

        var result = await harness.CompleteAsync();

        Assert.Equal(SignInFailureReason.InvalidToken, result.Failure);
    }

    /// <summary>With <c>common</c>, a token of any tenant whose issuer matches its <c>tid</c> is accepted.</summary>
    [Fact]
    public async Task CompleteAsync_Common_AcceptsAnyTenant()
    {
        var harness = new PluginHarness().With("tenant", "common");
        var claims = TokenFactory.Claims(harness.Time.GetUtcNow());
        claims["tid"] = MicrosoftSamples.OtherTenantId;
        claims["iss"] = "https://login.microsoftonline.com/" + MicrosoftSamples.OtherTenantId + "/v2.0";
        harness.AnswerToken(TokenFactory.Sign(claims), "common");

        var result = await harness.CompleteAsync();

        Assert.Equal(MicrosoftSamples.OtherTenantId + ":" + MicrosoftSamples.ObjectId, result.Identity?.Subject);
    }

    /// <summary>With <c>organizations</c>, a personal Microsoft account (the personal account tenant) is refused.</summary>
    [Fact]
    public async Task CompleteAsync_Organizations_RefusesPersonalAccount()
    {
        var harness = new PluginHarness().With("tenant", "organizations");
        harness.AnswerToken(TokenFactory.Sign(PersonalClaims(harness)), "organizations");

        var result = await harness.CompleteAsync();

        Assert.Equal(SignInFailureReason.InvalidToken, result.Failure);
    }

    /// <summary>With <c>consumers</c>, a personal Microsoft account is accepted.</summary>
    [Fact]
    public async Task CompleteAsync_Consumers_AcceptsPersonalAccount()
    {
        var harness = new PluginHarness().With("tenant", "consumers");
        harness.AnswerToken(TokenFactory.Sign(PersonalClaims(harness)), "consumers");

        var result = await harness.CompleteAsync();

        Assert.Equal(MicrosoftSamples.PersonalTenantId + ":" + MicrosoftSamples.ObjectId, result.Identity?.Subject);
    }

    /// <summary>With <c>consumers</c>, a work account is refused.</summary>
    [Fact]
    public async Task CompleteAsync_Consumers_RefusesWorkAccount()
    {
        var harness = new PluginHarness().With("tenant", "consumers");
        harness.AnswerToken(TokenFactory.Sign(TokenFactory.Claims(harness.Time.GetUtcNow())), "consumers");

        var result = await harness.CompleteAsync();

        Assert.Equal(SignInFailureReason.InvalidToken, result.Failure);
    }

    /// <summary>With an allow-list, a tenant not on it is refused even when the tenant setting allows it.</summary>
    [Fact]
    public async Task CompleteAsync_AllowedTenants_RefusesTenantNotListed()
    {
        var harness = new PluginHarness().With("tenant", "organizations").With("allowed_tenants", MicrosoftSamples.OtherTenantId);
        harness.AnswerToken(TokenFactory.Sign(TokenFactory.Claims(harness.Time.GetUtcNow())), "organizations");

        var result = await harness.CompleteAsync();

        Assert.Equal(SignInFailureReason.InvalidToken, result.Failure);
    }

    /// <summary>A domain tenant setting resolves the tenant id from the domain's metadata and accepts that tenant's token.</summary>
    [Fact]
    public async Task CompleteAsync_DomainTenant_ResolvesTenantIdFromMetadata()
    {
        var harness = new PluginHarness().With("tenant", "contoso.example");
        harness.AnswerToken(TokenFactory.Sign(TokenFactory.Claims(harness.Time.GetUtcNow())), "contoso.example");
        harness.Server.Reply(
            HttpMethod.Get, "/contoso.example/v2.0/.well-known/openid-configuration", HttpStatusCode.OK, MicrosoftSamples.TenantMetadata);

        var result = await harness.CompleteAsync();

        Assert.NotNull(result.Identity);
    }

    /// <summary>A token without the <c>email</c> optional claim's verification (<c>xms_edov</c>) answers the email as unverified.</summary>
    [Fact]
    public async Task CompleteAsync_EmailWithoutDomainOwnerVerification_EmailNotVerified()
    {
        var harness = new PluginHarness();
        var claims = TokenFactory.Claims(harness.Time.GetUtcNow());
        claims.Remove("xms_edov");
        harness.AnswerToken(TokenFactory.Sign(claims));

        var result = await harness.CompleteAsync();

        Assert.NotNull(result.Identity);
        Assert.Equal(MicrosoftSamples.Email, result.Identity!.Email);
        Assert.False(result.Identity.EmailVerified);
    }

    /// <summary>A token with <c>xms_edov</c> false answers the email as unverified.</summary>
    [Fact]
    public async Task CompleteAsync_DomainOwnerNotVerified_EmailNotVerified()
    {
        var harness = new PluginHarness();
        var claims = TokenFactory.Claims(harness.Time.GetUtcNow());
        claims["xms_edov"] = false;
        harness.AnswerToken(TokenFactory.Sign(claims));

        var result = await harness.CompleteAsync();

        Assert.False(result.Identity?.EmailVerified);
    }

    /// <summary>A token without an email answers no email, never verified.</summary>
    [Fact]
    public async Task CompleteAsync_NoEmail_NoEmailAndNotVerified()
    {
        var harness = new PluginHarness();
        var claims = TokenFactory.Claims(harness.Time.GetUtcNow());
        claims.Remove("email");
        harness.AnswerToken(TokenFactory.Sign(claims));

        var result = await harness.CompleteAsync();

        Assert.Null(result.Identity?.Email);
        Assert.False(result.Identity?.EmailVerified);
    }

    /// <summary>A token without an object id gives no stable subject, so the identity is incomplete.</summary>
    [Fact]
    public async Task CompleteAsync_NoObjectId_IdentityIncomplete()
    {
        await AssertRefusedAsync(claims => claims.Remove("oid"), SignInFailureReason.IdentityIncomplete);
    }

    /// <summary>A code Microsoft refuses (<c>invalid_grant</c>, for example a code already redeemed) is an invalid token.</summary>
    [Fact]
    public async Task CompleteAsync_InvalidGrant_InvalidToken()
    {
        var harness = new PluginHarness();
        harness.Server.Reply(HttpMethod.Post, MicrosoftSamples.TokenPath, HttpStatusCode.BadRequest, MicrosoftSamples.InvalidGrant);

        var result = await harness.CompleteAsync();

        Assert.Equal(SignInFailureReason.InvalidToken, result.Failure);
        Assert.DoesNotContain("AADSTS", harness.Logger.AllText);
    }

    /// <summary>A wrong client secret (<c>invalid_client</c>) is a configuration problem.</summary>
    [Fact]
    public async Task CompleteAsync_InvalidClient_NotConfigured()
    {
        var harness = new PluginHarness();
        harness.Server.Reply(HttpMethod.Post, MicrosoftSamples.TokenPath, HttpStatusCode.Unauthorized, MicrosoftSamples.InvalidClient);

        var result = await harness.CompleteAsync();

        Assert.Equal(SignInFailureReason.NotConfigured, result.Failure);
    }

    /// <summary>A token endpoint answering a server error or a rate limit leaves the provider unavailable.</summary>
    /// <param name="status">The HTTP status.</param>
    [Theory]
    [InlineData(HttpStatusCode.InternalServerError)]
    [InlineData(HttpStatusCode.ServiceUnavailable)]
    [InlineData(HttpStatusCode.TooManyRequests)]
    public async Task CompleteAsync_TokenEndpointServerError_ProviderUnavailable(HttpStatusCode status)
    {
        var harness = new PluginHarness();
        harness.Server.Reply(HttpMethod.Post, MicrosoftSamples.TokenPath, status, MicrosoftSamples.TemporarilyUnavailable);

        var result = await harness.CompleteAsync();

        Assert.Equal(SignInFailureReason.ProviderUnavailable, result.Failure);
    }

    /// <summary>A token endpoint that cannot be reached leaves the provider unavailable.</summary>
    [Fact]
    public async Task CompleteAsync_TokenEndpointUnreachable_ProviderUnavailable()
    {
        var harness = new PluginHarness();
        harness.Server.Drop(HttpMethod.Post, MicrosoftSamples.TokenPath);

        var result = await harness.CompleteAsync();

        Assert.Equal(SignInFailureReason.ProviderUnavailable, result.Failure);
    }

    /// <summary>A key set that cannot be read leaves the provider unavailable.</summary>
    [Fact]
    public async Task CompleteAsync_KeySetServerError_ProviderUnavailable()
    {
        var harness = new PluginHarness();
        harness.Server.Reply(
            HttpMethod.Post,
            MicrosoftSamples.TokenPath,
            HttpStatusCode.OK,
            TokenFactory.TokenAnswer(TokenFactory.Sign(TokenFactory.Claims(harness.Time.GetUtcNow()))));
        harness.Server.Reply(HttpMethod.Get, MicrosoftSamples.KeysPath, HttpStatusCode.InternalServerError, "{}");

        var result = await harness.CompleteAsync();

        Assert.Equal(SignInFailureReason.ProviderUnavailable, result.Failure);
    }

    /// <summary>A callback carrying an <c>error</c> is access denied, and Microsoft is not called.</summary>
    [Fact]
    public async Task CompleteAsync_CallbackError_AccessDeniedWithoutCalls()
    {
        var harness = new PluginHarness();

        var result = await harness.Plugin().CompleteAsync(
            PluginHarness.Callback(new Dictionary<string, string> { ["error"] = "access_denied" }), CancellationToken.None);

        Assert.Equal(SignInFailureReason.AccessDenied, result.Failure);
        Assert.Empty(harness.Server.Requests);
    }

    /// <summary>Without a client secret the plugin is not configured and calls nothing.</summary>
    [Fact]
    public async Task CompleteAsync_MissingSecret_NotConfigured()
    {
        var harness = new PluginHarness().With("client_secret", null);

        var result = await harness.CompleteAsync();

        Assert.Equal(SignInFailureReason.NotConfigured, result.Failure);
        Assert.Empty(harness.Server.Requests);
    }

    /// <summary>Signs the sample claims after a change and asserts the sign-in fails for the reason.</summary>
    /// <param name="change">The change to the claims.</param>
    /// <param name="reason">The expected reason.</param>
    /// <returns>A task.</returns>
    private static async Task AssertRefusedAsync(Action<Dictionary<string, object?>> change, SignInFailureReason reason)
    {
        var harness = new PluginHarness();
        var claims = TokenFactory.Claims(harness.Time.GetUtcNow());
        change(claims);
        harness.AnswerToken(TokenFactory.Sign(claims));

        var result = await harness.CompleteAsync();

        Assert.Null(result.Identity);
        Assert.Equal(reason, result.Failure);
    }

    /// <summary>Builds the claims of a personal Microsoft account token.</summary>
    /// <param name="harness">The harness whose clock issues the token.</param>
    /// <returns>The claims.</returns>
    private static Dictionary<string, object?> PersonalClaims(PluginHarness harness)
    {
        var claims = TokenFactory.Claims(harness.Time.GetUtcNow());
        claims["tid"] = MicrosoftSamples.PersonalTenantId;
        claims["iss"] = "https://login.microsoftonline.com/" + MicrosoftSamples.PersonalTenantId + "/v2.0";
        return claims;
    }
}
