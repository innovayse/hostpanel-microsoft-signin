using Hostpanel.Sdk.Plugins.SignIn;
using Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Application.Interfaces;
using Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Domain;
using Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Domain.Enums;
using Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Domain.Exceptions;

namespace Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Application;

/// <summary>
/// Completes one sign-in: redeems the code, verifies the id_token, checks the issuer and tenant, and builds the
/// identity. It decides nothing about accounts; the host does.
/// </summary>
public sealed class MicrosoftSignInFlow
{
    /// <summary>The callback parameter Microsoft sets when the person declined or the request failed.</summary>
    public const string ErrorParameter = "error";

    /// <summary>The Microsoft identity platform.</summary>
    private readonly IMicrosoftIdentityApi _api;

    /// <summary>Verifies the id_token.</summary>
    private readonly IdTokenVerifier _verifier;

    /// <summary>The operator's settings.</summary>
    private readonly SignInSettings _settings;

    /// <summary>Initializes a new instance of the <see cref="MicrosoftSignInFlow"/> class.</summary>
    /// <param name="api">The Microsoft identity platform.</param>
    /// <param name="verifier">Verifies the id_token.</param>
    /// <param name="settings">The operator's settings.</param>
    public MicrosoftSignInFlow(IMicrosoftIdentityApi api, IdTokenVerifier verifier, SignInSettings settings)
    {
        ArgumentNullException.ThrowIfNull(api);
        ArgumentNullException.ThrowIfNull(verifier);
        ArgumentNullException.ThrowIfNull(settings);
        _api = api;
        _verifier = verifier;
        _settings = settings;
    }

    /// <summary>Completes the sign-in.</summary>
    /// <param name="context">The callback values and the attempt's secrets.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The verified identity or the reason it could not be verified.</returns>
    public async Task<SignInResult> CompleteAsync(SignInCallbackContext context, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(context);

        if (context.Parameters.ContainsKey(ErrorParameter))
        {
            return SignInResult.Failed(SignInFailureReason.AccessDenied);
        }

        try
        {
            var idToken = await _api.RedeemCodeAsync(context.Code, context.CodeVerifier, context.RedirectUri, ct);
            var claims = await _verifier.VerifyAsync(idToken, _settings.ClientId, context.Nonce, ct);
            var singleTenantId = await SingleTenantIdAsync(ct);
            if (!IssuerPolicy.IsAccepted(_settings, singleTenantId, claims.Issuer, claims.TenantId))
            {
                return SignInResult.Failed(SignInFailureReason.InvalidToken);
            }

            var identity = IdentityRules.IdentityOf(claims);
            return identity is null
                ? SignInResult.Failed(SignInFailureReason.IdentityIncomplete)
                : SignInResult.Succeeded(identity);
        }
        catch (SignInFailedException ex)
        {
            return SignInResult.Failed(ex.Reason);
        }
    }

    /// <summary>Finds the tenant id of a single-directory setting.</summary>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The tenant id, or <see langword="null"/> for a multi-tenant setting.</returns>
    /// <exception cref="SignInFailedException">A domain could not be resolved.</exception>
    private async Task<Guid?> SingleTenantIdAsync(CancellationToken ct)
    {
        return _settings.Tenant.Kind switch
        {
            TenantKind.TenantId => _settings.Tenant.TenantId,
            TenantKind.Domain => await _api.ResolveTenantIdAsync(ct),
            _ => null,
        };
    }
}
