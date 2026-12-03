using Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Domain;
using Microsoft.Extensions.Configuration;

namespace Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Infrastructure.Configuration;

/// <summary>
/// Reads and checks the plugin settings. A setting that is missing or malformed is an
/// <see cref="InvalidOperationException"/> whose message names the setting and never its value.
/// </summary>
public sealed class MicrosoftSettingsReader
{
    /// <summary>The plugin id, the middle segment of every key.</summary>
    private const string PluginId = "microsoft-signin";

    /// <summary>The most tenant ids the allow-list holds.</summary>
    private const int MaxAllowedTenants = 100;

    /// <summary>The configuration the host gave the plugin.</summary>
    private readonly IConfiguration _configuration;

    /// <summary>Initializes a new instance of the <see cref="MicrosoftSettingsReader"/> class.</summary>
    /// <param name="configuration">The configuration the host gave the plugin.</param>
    public MicrosoftSettingsReader(IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        _configuration = configuration;
    }

    /// <summary>Reads every setting.</summary>
    /// <returns>The checked options.</returns>
    /// <exception cref="InvalidOperationException">A setting is missing or malformed.</exception>
    public MicrosoftClientOptions Read()
    {
        if (!TenantSetting.TryParse(Read(MicrosoftConfigKeys.Tenant), out var tenant) || tenant is null)
        {
            throw Invalid("The tenant is missing or is not a tenant id, a domain name, common, organizations or consumers.");
        }

        if (!Guid.TryParse(Read(MicrosoftConfigKeys.ClientId), out var clientId) || clientId == Guid.Empty)
        {
            throw Invalid("The application (client) id is missing or is not a GUID.");
        }

        var secret = Read(MicrosoftConfigKeys.ClientSecret);
        if (secret is null)
        {
            throw Invalid("The client secret is missing.");
        }

        var settings = new SignInSettings(tenant, MicrosoftTenants.Canonical(clientId), ReadAllowedTenants());
        return new MicrosoftClientOptions(settings, secret);
    }

    /// <summary>Builds the failure of a setting.</summary>
    /// <param name="message">What is wrong, without the value.</param>
    /// <returns>The exception.</returns>
    private static InvalidOperationException Invalid(string message)
    {
        return new InvalidOperationException("Microsoft sign-in: " + message);
    }

    /// <summary>Reads the allow-list of tenant ids.</summary>
    /// <returns>The ids; empty when the setting is blank.</returns>
    /// <exception cref="InvalidOperationException">An entry is not a GUID, or the list is too long.</exception>
    private IReadOnlyList<Guid> ReadAllowedTenants()
    {
        var text = Read(MicrosoftConfigKeys.AllowedTenants);
        if (text is null)
        {
            return [];
        }

        var ids = new List<Guid>();
        foreach (var entry in text.Split([',', ';', ' ', '\n', '\r', '\t'], StringSplitOptions.RemoveEmptyEntries))
        {
            if (!Guid.TryParse(entry, out var id) || id == Guid.Empty)
            {
                throw Invalid("An allowed tenant is not a tenant id (a GUID).");
            }

            if (!ids.Contains(id))
            {
                ids.Add(id);
            }
        }

        if (ids.Count > MaxAllowedTenants)
        {
            throw Invalid("The allowed tenants list is too long.");
        }

        return ids;
    }

    /// <summary>Reads a setting, trimmed.</summary>
    /// <param name="key">The key.</param>
    /// <returns>The value, or <see langword="null"/> when it is not set or blank.</returns>
    private string? Read(string key)
    {
        var value = _configuration[$"integration:{PluginId}:{key}"];
        return string.IsNullOrWhiteSpace(value) ? null : value.Trim();
    }
}
