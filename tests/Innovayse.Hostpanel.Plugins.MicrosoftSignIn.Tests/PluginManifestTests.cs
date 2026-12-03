using System.Text.Json;
using System.Text.Json.Serialization;
using Hostpanel.Sdk.Plugins.Enums;
using Hostpanel.Sdk.Plugins.Manifest;
using Hostpanel.Sdk.Plugins.SignIn;
using Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Application;
using Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Infrastructure.Configuration;
using Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Tests.Support;

namespace Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Tests;

/// <summary>The shipped <c>plugin.json</c>: it must read as the SDK's manifest and agree with the code.</summary>
public sealed class PluginManifestTests
{
    /// <summary>Reads the manifest the way the SDK types describe it: camelCase names, enum names in any case.</summary>
    private static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.CamelCase) },
    };

    /// <summary>Loads the manifest as written in the repository.</summary>
    /// <returns>The manifest.</returns>
    private static PluginManifest Load()
    {
        return JsonSerializer.Deserialize<PluginManifest>(PluginFiles.ReadManifestText(), Options)!;
    }

    /// <summary>The manifest declares version 2, an App plugin, and the id the code reads its settings under.</summary>
    [Fact]
    public void Manifest_DeclaresAV2AppPlugin()
    {
        var manifest = Load();

        Assert.Equal(2, manifest.ManifestVersion);
        Assert.Equal(PluginType.App, manifest.Type);
        Assert.Equal(MicrosoftSignInPlugin.PluginId, manifest.Id);
        Assert.Equal("1.0", manifest.SdkVersion);
        Assert.True(manifest.ShowInIntegrations);
    }

    /// <summary>The plugin declares the sign-in capability alone, implements its contract and declares no route.</summary>
    [Fact]
    public void Manifest_DeclaresTheSignInCapability()
    {
        var manifest = Load();

        Assert.Equal(new[] { PluginCapabilities.SignIn }, manifest.Capabilities.ToArray());
        Assert.True(typeof(ISignInPlugin).IsAssignableFrom(typeof(MicrosoftSignInPlugin)));
        Assert.Empty(manifest.Api.Admin);
        Assert.Empty(manifest.Api.Client);
        Assert.Empty(manifest.Api.Callbacks);
    }

    /// <summary>The provider key is short, lower case and fits the host's limit.</summary>
    [Fact]
    public void ProviderKey_FitsTheContract()
    {
        Assert.Matches("^[a-z0-9-]+$", MicrosoftSignInPlugin.Provider);
        Assert.True(MicrosoftSignInPlugin.Provider.Length <= SignInLimits.MaxProviderKeyLength);
    }

    /// <summary>The plugin has one public constructor, the factory one the activator calls.</summary>
    [Fact]
    public void Plugin_ExposesOnlyTheFactoryConstructorToTheActivator()
    {
        var constructor = Assert.Single(typeof(MicrosoftSignInPlugin).GetConstructors());

        Assert.DoesNotContain(constructor.GetParameters(), parameter => parameter.ParameterType == typeof(TimeProvider));
        Assert.DoesNotContain(constructor.GetParameters(), parameter => parameter.ParameterType == typeof(Uri));
        Assert.Contains(constructor.GetParameters(), parameter => parameter.ParameterType == typeof(IHttpClientFactory));
    }

    /// <summary>The plugin compiles against the SDK major the host requires.</summary>
    [Fact]
    public void Plugin_IsBuiltAgainstSdkThree()
    {
        var sdk = typeof(MicrosoftSignInPlugin).Assembly.GetReferencedAssemblies().Single(name => name.Name == "Hostpanel.Sdk");

        Assert.Equal(3, sdk.Version!.Major);
    }

    /// <summary>The entry point names the plugin class.</summary>
    [Fact]
    public void Manifest_EntryPointIsThePlugin()
    {
        var type = typeof(MicrosoftSignInPlugin).Assembly.GetType(Load().EntryPoint);

        Assert.Equal(typeof(MicrosoftSignInPlugin), type);
    }

    /// <summary>The manifest version equals the assembly version, so a release cannot ship a stale manifest.</summary>
    [Fact]
    public void Manifest_VersionMatchesTheAssembly()
    {
        var assemblyVersion = typeof(MicrosoftSignInPlugin).Assembly.GetName().Version!;

        Assert.Equal(Version.Parse(Load().Version), new Version(assemblyVersion.Major, assemblyVersion.Minor, assemblyVersion.Build));
    }

    /// <summary>The client secret is the one secret setting, and the tenant, client id and secret are required.</summary>
    [Fact]
    public void Manifest_DeclaresTypedSettings()
    {
        var settings = Load().GetSettings().ToDictionary(s => s.Key);

        Assert.Equal(PluginSettingType.Secret, settings[MicrosoftConfigKeys.ClientSecret].Type);
        Assert.Single(settings.Values, s => s.Type == PluginSettingType.Secret);
        Assert.True(settings[MicrosoftConfigKeys.Tenant].Required);
        Assert.True(settings[MicrosoftConfigKeys.ClientId].Required);
        Assert.True(settings[MicrosoftConfigKeys.ClientSecret].Required);
        Assert.False(settings[MicrosoftConfigKeys.AllowedTenants].Required);
    }

    /// <summary>Every setting key the code reads is declared, and nothing is declared that the code ignores.</summary>
    [Fact]
    public void Manifest_DeclaresExactlyTheKeysTheCodeReads()
    {
        var declared = Load().GetSettings().Select(s => s.Key).OrderBy(k => k, StringComparer.Ordinal).ToArray();
        var read = MicrosoftConfigKeys.All.OrderBy(k => k, StringComparer.Ordinal).ToArray();

        Assert.Equal(read, declared);
    }

    /// <summary>English, Russian and Armenian define the same keys, none of them empty.</summary>
    [Fact]
    public void Manifest_DefinesTheSameTextKeysInEveryLanguage()
    {
        var locales = Load().Locales;

        Assert.Equal(new[] { "en", "hy", "ru" }, locales.Keys.OrderBy(k => k, StringComparer.Ordinal).ToArray());
        foreach (var (name, texts) in locales)
        {
            Assert.Equal(
                locales["en"].Keys.OrderBy(k => k, StringComparer.Ordinal).ToArray(),
                texts.Keys.OrderBy(k => k, StringComparer.Ordinal).ToArray());
            Assert.All(texts.Values, text => Assert.False(string.IsNullOrWhiteSpace(text), $"A text of locale {name} is empty."));
        }
    }

    /// <summary>Every label and description of a setting is a text key that exists in the English locale.</summary>
    [Fact]
    public void Manifest_SettingTextsAreKeysOfTheEnglishLocale()
    {
        var manifest = Load();

        foreach (var setting in manifest.GetSettings())
        {
            Assert.Contains(setting.Label, manifest.Locales["en"].Keys);
            Assert.NotNull(setting.Description);
            Assert.Contains(setting.Description, manifest.Locales["en"].Keys);
        }
    }

    /// <summary>The icon the manifest names ships beside it and is a square PNG of at least 32 pixels.</summary>
    [Fact]
    public void Manifest_IconIsASquarePngInsideThePackage()
    {
        using var manifest = PluginFiles.ReadManifest();
        var icon = manifest.RootElement.GetProperty("icon").GetString();

        Assert.Equal("assets/icon.png", icon);
        Assert.Matches("^#[0-9a-fA-F]{6}$", manifest.RootElement.GetProperty("color").GetString());

        var bytes = File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, icon!));
        byte[] signature = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
        Assert.Equal(signature, bytes[..signature.Length]);
        var width = System.Buffers.Binary.BinaryPrimitives.ReadInt32BigEndian(bytes.AsSpan(16, 4));
        var height = System.Buffers.Binary.BinaryPrimitives.ReadInt32BigEndian(bytes.AsSpan(20, 4));
        Assert.Equal(width, height);
        Assert.True(width >= 32);
    }
}
