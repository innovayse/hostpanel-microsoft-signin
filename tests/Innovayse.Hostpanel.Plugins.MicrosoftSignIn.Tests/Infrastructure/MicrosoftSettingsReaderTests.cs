using Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Domain.Enums;
using Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Infrastructure.Configuration;
using Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Tests.Support;
using Microsoft.Extensions.Configuration;

namespace Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Tests.Infrastructure;

/// <summary>Reading and checking the settings.</summary>
public sealed class MicrosoftSettingsReaderTests
{
    /// <summary>Builds a reader over settings.</summary>
    /// <param name="settings">The settings by key.</param>
    /// <returns>The reader.</returns>
    private static MicrosoftSettingsReader Reader(Dictionary<string, string?> settings)
    {
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(settings.Select(s => new KeyValuePair<string, string?>("integration:microsoft-signin:" + s.Key, s.Value)))
            .Build();
        return new MicrosoftSettingsReader(configuration);
    }

    /// <summary>Builds valid settings with one change.</summary>
    /// <param name="key">The key to change.</param>
    /// <param name="value">The value.</param>
    /// <returns>The settings.</returns>
    private static Dictionary<string, string?> Valid(string? key = null, string? value = null)
    {
        var settings = new Dictionary<string, string?>
        {
            [MicrosoftConfigKeys.Tenant] = "organizations",
            [MicrosoftConfigKeys.ClientId] = MicrosoftSamples.ClientId.ToUpperInvariant(),
            [MicrosoftConfigKeys.ClientSecret] = MicrosoftSamples.ClientSecret,
        };
        if (key is not null)
        {
            settings[key] = value;
        }

        return settings;
    }

    /// <summary>Valid settings are read, the client id in canonical form.</summary>
    [Fact]
    public void Read_ValidSettings_ReadsThem()
    {
        var options = Reader(Valid(MicrosoftConfigKeys.AllowedTenants, MicrosoftSamples.TenantId + ", " + MicrosoftSamples.OtherTenantId)).Read();

        Assert.Equal(TenantKind.Organizations, options.Settings.Tenant.Kind);
        Assert.Equal(MicrosoftSamples.ClientId, options.Settings.ClientId);
        Assert.Equal(MicrosoftSamples.ClientSecret, options.ClientSecret);
        Assert.Equal(2, options.Settings.AllowedTenants.Count);
    }

    /// <summary>A missing or malformed setting is refused.</summary>
    /// <param name="key">The key.</param>
    /// <param name="value">The bad value.</param>
    [Theory]
    [InlineData(MicrosoftConfigKeys.Tenant, null)]
    [InlineData(MicrosoftConfigKeys.Tenant, "not a tenant")]
    [InlineData(MicrosoftConfigKeys.ClientId, "my-app")]
    [InlineData(MicrosoftConfigKeys.ClientId, "00000000-0000-0000-0000-000000000000")]
    [InlineData(MicrosoftConfigKeys.ClientSecret, " ")]
    [InlineData(MicrosoftConfigKeys.AllowedTenants, "contoso.example")]
    public void Read_BadSetting_Throws(string key, string? value)
    {
        Assert.Throws<InvalidOperationException>(() => Reader(Valid(key, value)).Read());
    }
}
