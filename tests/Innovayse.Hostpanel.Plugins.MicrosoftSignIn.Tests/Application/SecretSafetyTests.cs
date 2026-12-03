using System.Net;
using Hostpanel.Sdk.Plugins.SignIn;
using Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Domain.Exceptions;
using Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Infrastructure.Configuration;
using Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Tests.Support;
using Microsoft.Extensions.Configuration;

namespace Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Tests.Application;

/// <summary>The client secret, the code, the verifier and the tokens never reach a log, an exception or a <c>ToString</c>.</summary>
public sealed class SecretSafetyTests
{
    /// <summary>The values that must never appear.</summary>
    private static readonly string[] Secrets =
    [
        MicrosoftSamples.ClientSecret, MicrosoftSamples.Code, MicrosoftSamples.CodeVerifier, MicrosoftSamples.Nonce,
        MicrosoftSamples.AccessToken,
    ];

    /// <summary>Every failure path writes logs without a secret, a token or Microsoft's error text.</summary>
    /// <param name="status">The token endpoint's status.</param>
    [Theory]
    [InlineData(HttpStatusCode.BadRequest)]
    [InlineData(HttpStatusCode.Unauthorized)]
    [InlineData(HttpStatusCode.InternalServerError)]
    public async Task CompleteAsync_Failure_LogsNoSecret(HttpStatusCode status)
    {
        var harness = new PluginHarness();
        harness.Server.Reply(
            HttpMethod.Post,
            MicrosoftSamples.TokenPath,
            status,
            status == HttpStatusCode.Unauthorized ? MicrosoftSamples.InvalidClient : MicrosoftSamples.InvalidGrant);

        var result = await harness.CompleteAsync();

        Assert.NotNull(result.Failure);
        Assert.NotEmpty(harness.Logger.Entries);
        AssertClean(harness.Logger.AllText);
        Assert.DoesNotContain("AADSTS", harness.Logger.AllText);
    }

    /// <summary>A successful sign-in logs nothing that holds a token, the email or a secret.</summary>
    [Fact]
    public async Task CompleteAsync_Success_LogsNoSecretOrEmail()
    {
        var harness = new PluginHarness();
        var idToken = TokenFactory.Sign(TokenFactory.Claims(harness.Time.GetUtcNow()));
        harness.AnswerToken(idToken);

        var result = await harness.CompleteAsync();

        Assert.NotNull(result.Identity);
        AssertClean(harness.Logger.AllText);
        Assert.DoesNotContain(idToken, harness.Logger.AllText);
        Assert.DoesNotContain(MicrosoftSamples.Email, harness.Logger.AllText);
    }

    /// <summary>The identity, the callback context and the client options print no secret, email or name.</summary>
    [Fact]
    public async Task ToString_PrintsNoSecret()
    {
        var harness = new PluginHarness();
        harness.AnswerToken(TokenFactory.Sign(TokenFactory.Claims(harness.Time.GetUtcNow())));
        var result = await harness.CompleteAsync();
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["integration:microsoft-signin:tenant"] = "common",
                ["integration:microsoft-signin:client_id"] = MicrosoftSamples.ClientId,
                ["integration:microsoft-signin:client_secret"] = MicrosoftSamples.ClientSecret,
            })
            .Build();
        var options = new MicrosoftSettingsReader(configuration).Read();

        var text = string.Join("\n", result.ToString(), result.Identity?.ToString(), PluginHarness.Callback().ToString(), options.ToString());

        AssertClean(text);
        Assert.DoesNotContain(MicrosoftSamples.Email, text);
    }

    /// <summary>The failures the client throws carry fixed sentences only.</summary>
    [Fact]
    public async Task Exceptions_CarryNoSecret()
    {
        var harness = new PluginHarness();
        harness.Server.Drop(HttpMethod.Post, MicrosoftSamples.TokenPath);

        var result = await harness.CompleteAsync();
        var exception = new SignInFailedException(SignInFailureReason.ProviderUnavailable, "Microsoft could not be reached.");

        Assert.NotNull(result.Failure);
        AssertClean(exception.ToString());
        AssertClean(harness.Logger.AllText);
    }

    /// <summary>A configuration error names the setting, never its value.</summary>
    [Fact]
    public void SettingsReader_BadSetting_MessageHoldsNoValue()
    {
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["integration:microsoft-signin:tenant"] = MicrosoftSamples.ClientSecret,
                ["integration:microsoft-signin:client_id"] = MicrosoftSamples.ClientId,
                ["integration:microsoft-signin:client_secret"] = MicrosoftSamples.ClientSecret,
            })
            .Build();

        var exception = Assert.Throws<InvalidOperationException>(() => new MicrosoftSettingsReader(configuration).Read());

        AssertClean(exception.ToString());
    }

    /// <summary>Asserts a text holds none of the secrets.</summary>
    /// <param name="text">The text.</param>
    private static void AssertClean(string text)
    {
        foreach (var secret in Secrets)
        {
            Assert.DoesNotContain(secret, text);
        }
    }
}
