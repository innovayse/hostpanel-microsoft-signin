namespace Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Domain;

/// <summary>
/// The claims of a Microsoft v2.0 id_token the plugin reads. A class and not a record, so no generated <c>ToString</c>
/// can print the email or the names.
/// </summary>
public sealed class IdTokenClaims
{
    /// <summary>Initializes a new instance of the <see cref="IdTokenClaims"/> class.</summary>
    /// <param name="issuer">The <c>iss</c> claim, or <see langword="null"/> when absent.</param>
    /// <param name="audiences">The <c>aud</c> claim; one entry for a text, every entry for an array.</param>
    /// <param name="expiresAt">The <c>exp</c> claim in Unix seconds, or <see langword="null"/> when absent.</param>
    /// <param name="notBefore">The <c>nbf</c> claim in Unix seconds, or <see langword="null"/> when absent.</param>
    /// <param name="nonce">The <c>nonce</c> claim, or <see langword="null"/> when absent.</param>
    /// <param name="version">The <c>ver</c> claim, or <see langword="null"/> when absent.</param>
    /// <param name="tenantId">The <c>tid</c> claim, or <see langword="null"/> when absent.</param>
    /// <param name="objectId">The <c>oid</c> claim, or <see langword="null"/> when absent.</param>
    /// <param name="email">The <c>email</c> claim, or <see langword="null"/> when absent.</param>
    /// <param name="emailDomainOwnerVerified">Whether the <c>xms_edov</c> optional claim is present and <see langword="true"/>.</param>
    /// <param name="givenName">The <c>given_name</c> claim, or <see langword="null"/> when absent.</param>
    /// <param name="familyName">The <c>family_name</c> claim, or <see langword="null"/> when absent.</param>
    public IdTokenClaims(
        string? issuer,
        IReadOnlyList<string> audiences,
        long? expiresAt,
        long? notBefore,
        string? nonce,
        string? version,
        string? tenantId,
        string? objectId,
        string? email,
        bool emailDomainOwnerVerified,
        string? givenName,
        string? familyName)
    {
        Issuer = issuer;
        Audiences = audiences;
        ExpiresAt = expiresAt;
        NotBefore = notBefore;
        Nonce = nonce;
        Version = version;
        TenantId = tenantId;
        ObjectId = objectId;
        Email = email;
        EmailDomainOwnerVerified = emailDomainOwnerVerified;
        GivenName = givenName;
        FamilyName = familyName;
    }

    /// <summary>Gets the issuer.</summary>
    public string? Issuer { get; }

    /// <summary>Gets the audiences.</summary>
    public IReadOnlyList<string> Audiences { get; }

    /// <summary>Gets the expiry in Unix seconds.</summary>
    public long? ExpiresAt { get; }

    /// <summary>Gets the start of validity in Unix seconds.</summary>
    public long? NotBefore { get; }

    /// <summary>Gets the nonce.</summary>
    public string? Nonce { get; }

    /// <summary>Gets the token version, <c>2.0</c> for the v2.0 endpoint.</summary>
    public string? Version { get; }

    /// <summary>Gets the tenant id text.</summary>
    public string? TenantId { get; }

    /// <summary>Gets the object id text of the user in the tenant.</summary>
    public string? ObjectId { get; }

    /// <summary>Gets the email; mutable and, alone, not verified.</summary>
    public string? Email { get; }

    /// <summary>Gets whether Microsoft asserted the email's domain owner is verified (<c>xms_edov</c>).</summary>
    public bool EmailDomainOwnerVerified { get; }

    /// <summary>Gets the given name.</summary>
    public string? GivenName { get; }

    /// <summary>Gets the family name.</summary>
    public string? FamilyName { get; }
}
