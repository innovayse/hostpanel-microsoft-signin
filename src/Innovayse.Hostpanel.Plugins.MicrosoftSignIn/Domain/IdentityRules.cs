using Hostpanel.Sdk.Plugins.SignIn;

namespace Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Domain;

/// <summary>Turns verified claims into the identity the host links: the stable subject and the email verification rule.</summary>
public static class IdentityRules
{
    /// <summary>
    /// Builds the subject: <c>{tid}:{oid}</c>. The object id is immutable, never reused, and the same for every app the
    /// user signs in to within the tenant; combined with the tenant id it is unique. Unlike <c>sub</c>, which is pairwise
    /// per application id, it survives a new app registration.
    /// </summary>
    /// <param name="claims">The verified claims.</param>
    /// <returns>The subject, or <see langword="null"/> when <c>tid</c> or <c>oid</c> is missing or not a canonical GUID.</returns>
    public static string? SubjectOf(IdTokenClaims claims)
    {
        ArgumentNullException.ThrowIfNull(claims);

        if (!MicrosoftTenants.TryParseCanonical(claims.TenantId, out var tenantId)
            || !MicrosoftTenants.TryParseCanonical(claims.ObjectId, out var objectId))
        {
            return null;
        }

        return MicrosoftTenants.Canonical(tenantId) + ":" + MicrosoftTenants.Canonical(objectId);
    }

    /// <summary>
    /// Tells whether the email may be reported as verified. Microsoft documents the <c>email</c> claim as mutable and not
    /// guaranteed correct; only the <c>xms_edov</c> optional claim asserts that the email's domain owner is verified.
    /// </summary>
    /// <param name="claims">The verified claims.</param>
    /// <returns><see langword="true"/> only for a usable email with <c>xms_edov</c> true.</returns>
    public static bool IsEmailVerified(IdTokenClaims claims)
    {
        ArgumentNullException.ThrowIfNull(claims);
        return EmailOf(claims) is not null && claims.EmailDomainOwnerVerified;
    }

    /// <summary>Reads the email when it is usable: present, with an <c>@</c>, and short enough for the host.</summary>
    /// <param name="claims">The verified claims.</param>
    /// <returns>The email, or <see langword="null"/>.</returns>
    public static string? EmailOf(IdTokenClaims claims)
    {
        ArgumentNullException.ThrowIfNull(claims);

        var email = claims.Email?.Trim();
        if (string.IsNullOrEmpty(email) || email.Length > SignInLimits.MaxEmailLength || email.IndexOf('@', StringComparison.Ordinal) <= 0)
        {
            return null;
        }

        return email;
    }

    /// <summary>Builds the identity.</summary>
    /// <param name="claims">The verified, accepted claims.</param>
    /// <returns>The identity, or <see langword="null"/> when no subject can be built.</returns>
    public static ExternalIdentity? IdentityOf(IdTokenClaims claims)
    {
        var subject = SubjectOf(claims);
        if (subject is null)
        {
            return null;
        }

        return new ExternalIdentity(subject, EmailOf(claims), IsEmailVerified(claims), Blank(claims.GivenName), Blank(claims.FamilyName));
    }

    /// <summary>Turns a blank name into <see langword="null"/>.</summary>
    /// <param name="value">The name.</param>
    /// <returns>The trimmed name, or <see langword="null"/>.</returns>
    private static string? Blank(string? value)
    {
        return string.IsNullOrWhiteSpace(value) ? null : value.Trim();
    }
}
