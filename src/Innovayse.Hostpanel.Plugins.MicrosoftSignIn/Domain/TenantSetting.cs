using System.Text.RegularExpressions;
using Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Domain.Enums;

namespace Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Domain;

/// <summary>The operator's <c>tenant</c> setting, parsed: a tenant id, a verified domain, or one of the multi-tenant names.</summary>
public sealed class TenantSetting
{
    /// <summary>A DNS name of at least two labels, lower case, as a verified domain of a directory is written.</summary>
    private static readonly Regex DomainName = new(
        "^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,63}$",
        RegexOptions.CultureInvariant,
        TimeSpan.FromMilliseconds(100));

    /// <summary>Initializes a new instance of the <see cref="TenantSetting"/> class.</summary>
    /// <param name="kind">What the setting names.</param>
    /// <param name="segment">The path segment the endpoints use: the id, the domain or the multi-tenant name.</param>
    /// <param name="tenantId">The tenant id of a <see cref="TenantKind.TenantId"/> setting; otherwise <see langword="null"/>.</param>
    private TenantSetting(TenantKind kind, string segment, Guid? tenantId)
    {
        Kind = kind;
        Segment = segment;
        TenantId = tenantId;
    }

    /// <summary>Gets what the setting names.</summary>
    public TenantKind Kind { get; }

    /// <summary>Gets the path segment of the authorize, token and keys endpoints.</summary>
    public string Segment { get; }

    /// <summary>Gets the tenant id when the setting names one; <see langword="null"/> for a domain or a multi-tenant name.</summary>
    public Guid? TenantId { get; }

    /// <summary>Gets whether the setting names one directory (an id or a domain).</summary>
    public bool IsSingleTenant => Kind is TenantKind.TenantId or TenantKind.Domain;

    /// <summary>Parses the setting.</summary>
    /// <param name="text">The setting, trimmed; compared without case.</param>
    /// <param name="setting">The parsed setting, or <see langword="null"/> when the text is not usable.</param>
    /// <returns><see langword="true"/> when the text is a tenant id, a domain name, <c>common</c>, <c>organizations</c> or <c>consumers</c>.</returns>
    public static bool TryParse(string? text, out TenantSetting? setting)
    {
        setting = null;
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        var value = text.Trim().ToLowerInvariant();
        setting = value switch
        {
            MicrosoftTenants.Common => new TenantSetting(TenantKind.Common, value, null),
            MicrosoftTenants.Organizations => new TenantSetting(TenantKind.Organizations, value, null),
            MicrosoftTenants.Consumers => new TenantSetting(TenantKind.Consumers, value, null),
            _ => ParseSingle(value),
        };
        return setting is not null;
    }

    /// <summary>Parses a single-directory setting: a tenant id or a verified domain.</summary>
    /// <param name="value">The lower case setting.</param>
    /// <returns>The setting, or <see langword="null"/> when it is neither.</returns>
    private static TenantSetting? ParseSingle(string value)
    {
        if (Guid.TryParseExact(value, "D", out var id))
        {
            // The personal account tenant is not a directory an operator can own; consumers names it.
            if (id == MicrosoftTenants.PersonalAccounts)
            {
                return new TenantSetting(TenantKind.Consumers, MicrosoftTenants.Consumers, null);
            }

            return new TenantSetting(TenantKind.TenantId, MicrosoftTenants.Canonical(id), id);
        }

        return DomainName.IsMatch(value) ? new TenantSetting(TenantKind.Domain, value, null) : null;
    }
}
