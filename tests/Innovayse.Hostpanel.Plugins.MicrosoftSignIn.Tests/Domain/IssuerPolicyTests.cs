using Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Domain;

namespace Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Tests.Domain;

/// <summary>The issuer and tenant rules for each tenant setting.</summary>
public sealed class IssuerPolicyTests
{
    /// <summary>A work tenant id.</summary>
    private const string Work = "aaaabbbb-0000-cccc-1111-dddd2222eeee";

    /// <summary>The personal account tenant id.</summary>
    private const string Personal = "9188040d-6c67-4c5b-b112-36a304b66dad";

    /// <summary>Builds settings for a tenant setting text.</summary>
    /// <param name="tenant">The tenant setting.</param>
    /// <param name="allowed">The allow-list.</param>
    /// <returns>The settings.</returns>
    private static SignInSettings Settings(string tenant, params Guid[] allowed)
    {
        Assert.True(TenantSetting.TryParse(tenant, out var setting));
        return new SignInSettings(setting!, "00001111-aaaa-2222-bbbb-3333cccc4444", allowed);
    }

    /// <summary>Builds the issuer of a tenant.</summary>
    /// <param name="tid">The tenant id text.</param>
    /// <returns>The issuer.</returns>
    private static string Issuer(string tid)
    {
        return "https://login.microsoftonline.com/" + tid + "/v2.0";
    }

    /// <summary>Each tenant setting accepts and refuses the expected tenants when issuer and tid agree.</summary>
    /// <param name="tenant">The tenant setting.</param>
    /// <param name="tid">The token's tenant.</param>
    /// <param name="expected">Whether accepted.</param>
    [Theory]
    [InlineData("common", Work, true)]
    [InlineData("common", Personal, true)]
    [InlineData("organizations", Work, true)]
    [InlineData("organizations", Personal, false)]
    [InlineData("consumers", Personal, true)]
    [InlineData("consumers", Work, false)]
    [InlineData(Work, Work, true)]
    [InlineData(Work, "bbbbcccc-1111-dddd-2222-eeee3333ffff", false)]
    public void IsAccepted_ByTenantSetting(string tenant, string tid, bool expected)
    {
        var settings = Settings(tenant);

        Assert.Equal(expected, IssuerPolicy.IsAccepted(settings, settings.Tenant.TenantId, Issuer(tid), tid));
    }

    /// <summary>An issuer naming another tenant than <c>tid</c>, or a malformed <c>tid</c>, is refused.</summary>
    /// <param name="issuer">The issuer.</param>
    /// <param name="tid">The tid.</param>
    [Theory]
    [InlineData("https://login.microsoftonline.com/bbbbcccc-1111-dddd-2222-eeee3333ffff/v2.0", Work)]
    [InlineData("https://login.microsoftonline.com/{tenantid}/v2.0", "{tenantid}")]
    [InlineData("https://login.microsoftonline.com/AAAABBBB-0000-CCCC-1111-DDDD2222EEEE/v2.0", "AAAABBBB-0000-CCCC-1111-DDDD2222EEEE")]
    [InlineData(null, Work)]
    [InlineData("https://login.microsoftonline.com/aaaabbbb-0000-cccc-1111-dddd2222eeee/v2.0", null)]
    public void IsAccepted_IssuerNotOfTid_Refused(string? issuer, string? tid)
    {
        Assert.False(IssuerPolicy.IsAccepted(Settings("common"), null, issuer, tid));
    }

    /// <summary>A domain setting whose tenant id could not be resolved accepts nothing.</summary>
    [Fact]
    public void IsAccepted_DomainWithoutResolvedId_Refused()
    {
        Assert.False(IssuerPolicy.IsAccepted(Settings("contoso.example"), null, Issuer(Work), Work));
    }

    /// <summary>An allow-list narrows a multi-tenant setting.</summary>
    [Fact]
    public void IsAccepted_AllowList_Narrows()
    {
        var settings = Settings("organizations", new Guid(Work));

        Assert.True(IssuerPolicy.IsAccepted(settings, null, Issuer(Work), Work));
        Assert.False(IssuerPolicy.IsAccepted(settings, null, Issuer("bbbbcccc-1111-dddd-2222-eeee3333ffff"), "bbbbcccc-1111-dddd-2222-eeee3333ffff"));
    }
}
