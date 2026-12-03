using System.Text;
using Hostpanel.Sdk.Plugins.SignIn;

namespace Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Domain;

/// <summary>Builds the v2.0 authorization address of one sign-in attempt (OpenID Connect code flow with PKCE).</summary>
public static class AuthorizationRequest
{
    /// <summary>The scopes asked for: an id_token with the email and the profile claims (<c>oid</c>, names).</summary>
    public const string Scope = "openid email profile";

    /// <summary>The response type of the code flow.</summary>
    public const string ResponseType = "code";

    /// <summary>How Microsoft returns: a GET with the values in the query.</summary>
    public const string ResponseMode = "query";

    /// <summary>Lets a person with several accounts pick one instead of being signed in silently with the last one.</summary>
    public const string Prompt = "select_account";

    /// <summary>Builds the address.</summary>
    /// <param name="authorizeEndpoint">The absolute authorize endpoint of the tenant.</param>
    /// <param name="clientId">The application (client) id.</param>
    /// <param name="context">The values the host generated for this attempt.</param>
    /// <returns>The address with every parameter in its query.</returns>
    public static Uri Build(Uri authorizeEndpoint, string clientId, SignInChallengeContext context)
    {
        ArgumentNullException.ThrowIfNull(authorizeEndpoint);
        ArgumentNullException.ThrowIfNull(context);

        var parameters = new List<KeyValuePair<string, string>>
        {
            new("client_id", clientId),
            new("response_type", ResponseType),
            new("redirect_uri", context.RedirectUri.AbsoluteUri),
            new("response_mode", ResponseMode),
            new("scope", Scope),
            new("state", context.State),
            new("nonce", context.Nonce),
            new("code_challenge", context.CodeChallenge),
            new("code_challenge_method", SignInChallengeContext.CodeChallengeMethod),
            new("prompt", Prompt),
        };
        if (!string.IsNullOrWhiteSpace(context.LoginHint))
        {
            parameters.Add(new("login_hint", context.LoginHint.Trim()));
        }

        var query = new StringBuilder();
        foreach (var (name, value) in parameters)
        {
            if (query.Length > 0)
            {
                query.Append('&');
            }

            query.Append(name).Append('=').Append(Uri.EscapeDataString(value));
        }

        return new UriBuilder(authorizeEndpoint) { Query = query.ToString() }.Uri;
    }
}
