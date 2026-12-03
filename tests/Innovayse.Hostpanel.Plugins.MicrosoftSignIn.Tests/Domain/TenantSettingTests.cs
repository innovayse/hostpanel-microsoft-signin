using Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Domain;
using Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Domain.Enums;

namespace Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Tests.Domain;

/// <summary>The tenant setting parser.</summary>
public sealed class TenantSettingTests
{
    /// <summary>Each accepted spelling gives its kind and path segment.</summary>
    /// <param name="text">The setting.</param>
    /// <param name="kind">The expected kind.</param>
    /// <param name="segment">The expected path segment.</param>
    [Theory]
    [InlineData("common", TenantKind.Common, "common")]
    [InlineData(" Organizations ", TenantKind.Organizations, "organizations")]
    [InlineData("consumers", TenantKind.Consumers, "consumers")]
    [InlineData("AAAABBBB-0000-CCCC-1111-DDDD2222EEEE", TenantKind.TenantId, "aaaabbbb-0000-cccc-1111-dddd2222eeee")]
    [InlineData("contoso.onmicrosoft.com", TenantKind.Domain, "contoso.onmicrosoft.com")]
    [InlineData("9188040d-6c67-4c5b-b112-36a304b66dad", TenantKind.Consumers, "consumers")]
    public void TryParse_AcceptedSpelling_GivesKindAndSegment(string text, TenantKind kind, string segment)
    {
        Assert.True(TenantSetting.TryParse(text, out var setting));
        Assert.Equal(kind, setting?.Kind);
        Assert.Equal(segment, setting?.Segment);
    }

    /// <summary>Anything else is refused, including a path or query injection.</summary>
    /// <param name="text">The setting.</param>
    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("contoso")]
    [InlineData("common/../evil")]
    [InlineData("evil.example/x?y=1")]
    [InlineData("a b.example")]
    public void TryParse_OtherText_Refused(string text)
    {
        Assert.False(TenantSetting.TryParse(text, out _));
    }
}
