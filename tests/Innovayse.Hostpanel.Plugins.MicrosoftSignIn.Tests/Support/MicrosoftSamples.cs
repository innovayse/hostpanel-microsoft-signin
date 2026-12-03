namespace Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Tests.Support;

/// <summary>
/// Synthetic settings, callback values and the answers of Microsoft's v2.0 endpoints, with the placeholder ids of the
/// documentation. No value here belongs to a real tenant, app or person.
/// </summary>
internal static class MicrosoftSamples
{
    /// <summary>The operator's tenant id.</summary>
    public const string TenantId = "aaaabbbb-0000-cccc-1111-dddd2222eeee";

    /// <summary>Another directory's tenant id.</summary>
    public const string OtherTenantId = "bbbbcccc-1111-dddd-2222-eeee3333ffff";

    /// <summary>The tenant of personal Microsoft accounts.</summary>
    public const string PersonalTenantId = "9188040d-6c67-4c5b-b112-36a304b66dad";

    /// <summary>The application (client) id.</summary>
    public const string ClientId = "00001111-aaaa-2222-bbbb-3333cccc4444";

    /// <summary>A synthetic client secret, long enough to be looked for in every message and log.</summary>
    public const string ClientSecret = "Cl1entS3cretVALUEforTESTSonly~0001";

    /// <summary>The user's object id.</summary>
    public const string ObjectId = "00000000-0000-0000-66f3-3332eca7ea81";

    /// <summary>The user's email.</summary>
    public const string Email = "abe.doe@contoso.example";

    /// <summary>The attempt's nonce.</summary>
    public const string Nonce = "n0nce-ABCDEFGHIJKLMNOPQRSTUVWXYZ012345";

    /// <summary>The attempt's state.</summary>
    public const string State = "st4te-ABCDEFGHIJKLMNOPQRSTUVWXYZ012345";

    /// <summary>The authorization code.</summary>
    public const string Code = "OAAABAAAAiL9Kn2Z27UubvWFPbm0gLWQJVzCTE9UkP3pSx1aXxUjq3n8b2JRLk4OxVXr";

    /// <summary>The attempt's PKCE verifier.</summary>
    public const string CodeVerifier = "v3rifier-ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefgh";

    /// <summary>The PKCE challenge of the verifier.</summary>
    public const string CodeChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    /// <summary>An access token Microsoft returns beside the id_token; the plugin never uses it.</summary>
    public const string AccessToken = "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiIsIng1dCI6Ik5HVEZ2ZEstZnl0aEV1Q.ACCESS";

    /// <summary>The host's callback address.</summary>
    public const string RedirectUri = "https://panel.example.com/api/portal/auth/external/microsoft/callback";

    /// <summary>The token path of the sample tenant.</summary>
    public const string TokenPath = "/" + TenantId + "/oauth2/v2.0/token";

    /// <summary>The key set path of the sample tenant.</summary>
    public const string KeysPath = "/" + TenantId + "/discovery/v2.0/keys";

    /// <summary>The 400 answer of the token endpoint to a code that was already redeemed, as in the v2.0 code flow reference.</summary>
    public const string InvalidGrant = """
        {
          "error": "invalid_grant",
          "error_description": "AADSTS54005: OAuth2 Authorization code was already redeemed, please retry with a new valid code or use an existing refresh token.\r\nTrace ID: 0000aaaa-11bb-cccc-dd22-eeeeee333333\r\nCorrelation ID: aaaa0000-bb11-2222-33cc-444444dddddd\r\nTimestamp: 2026-12-01 12:00:00Z",
          "error_codes": [54005],
          "timestamp": "2026-12-01 12:00:00Z",
          "trace_id": "0000aaaa-11bb-cccc-dd22-eeeeee333333",
          "correlation_id": "aaaa0000-bb11-2222-33cc-444444dddddd"
        }
        """;

    /// <summary>The 401 answer of the token endpoint to a wrong client secret.</summary>
    public const string InvalidClient = """
        {
          "error": "invalid_client",
          "error_description": "AADSTS7000215: Invalid client secret provided. Ensure the secret being sent in the request is the client secret value, not the client secret ID.",
          "error_codes": [7000215]
        }
        """;

    /// <summary>The 503 answer of a temporarily unavailable token endpoint.</summary>
    public const string TemporarilyUnavailable = """
        {
          "error": "temporarily_unavailable",
          "error_description": "AADSTS90033: A transient error has occurred. Please try again.",
          "error_codes": [90033]
        }
        """;

    /// <summary>The OpenID Connect metadata of the sample tenant, read for a domain tenant setting.</summary>
    public const string TenantMetadata = """
        {
          "token_endpoint": "https://login.microsoftonline.com/aaaabbbb-0000-cccc-1111-dddd2222eeee/oauth2/v2.0/token",
          "jwks_uri": "https://login.microsoftonline.com/aaaabbbb-0000-cccc-1111-dddd2222eeee/discovery/v2.0/keys",
          "response_modes_supported": ["query", "fragment", "form_post"],
          "issuer": "https://login.microsoftonline.com/aaaabbbb-0000-cccc-1111-dddd2222eeee/v2.0",
          "authorization_endpoint": "https://login.microsoftonline.com/aaaabbbb-0000-cccc-1111-dddd2222eeee/oauth2/v2.0/authorize"
        }
        """;
}
