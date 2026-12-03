using System.Text;
using System.Text.Json;
using Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Domain;

namespace Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Application;

/// <summary>Takes a compact JSON web token apart (RFC 7519) without trusting anything in it yet.</summary>
public static class IdTokenReader
{
    /// <summary>The longest token read, in characters; a Microsoft id_token is a few kilobytes.</summary>
    public const int MaxTokenLength = 32 * 1024;

    /// <summary>The value of <c>xms_edov</c> when it is written as text.</summary>
    private const string TrueText = "true";

    /// <summary>The value of <c>xms_edov</c> when it is written as a digit.</summary>
    private const string OneText = "1";

    /// <summary>Reads a token.</summary>
    /// <param name="token">The compact token, <c>header.payload.signature</c>.</param>
    /// <returns>The parts, or <see langword="null"/> when the token is not a well-formed signed JWT.</returns>
    public static ParsedIdToken? Read(string? token)
    {
        if (string.IsNullOrEmpty(token) || token.Length > MaxTokenLength)
        {
            return null;
        }

        var parts = token.Split('.');
        if (parts.Length != 3
            || !Base64Url.TryDecode(parts[0], out var headerBytes)
            || !Base64Url.TryDecode(parts[1], out var payloadBytes)
            || !Base64Url.TryDecode(parts[2], out var signature))
        {
            return null;
        }

        try
        {
            using var header = JsonDocument.Parse(headerBytes);
            using var payload = JsonDocument.Parse(payloadBytes);
            if (header.RootElement.ValueKind != JsonValueKind.Object || payload.RootElement.ValueKind != JsonValueKind.Object)
            {
                return null;
            }

            var algorithm = Text(header.RootElement, "alg");
            var keyId = Text(header.RootElement, "kid");
            if (algorithm is null || keyId is null)
            {
                return null;
            }

            var signedPart = Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]);
            return new ParsedIdToken(algorithm, keyId, signedPart, signature, ClaimsOf(payload.RootElement));
        }
        catch (JsonException)
        {
            return null;
        }
    }

    /// <summary>Reads the claims the plugin uses from the payload.</summary>
    /// <param name="payload">The payload object.</param>
    /// <returns>The claims.</returns>
    private static IdTokenClaims ClaimsOf(JsonElement payload)
    {
        return new IdTokenClaims(
            Text(payload, "iss"),
            Audiences(payload),
            Number(payload, "exp"),
            Number(payload, "nbf"),
            Text(payload, "nonce"),
            Text(payload, "ver"),
            Text(payload, "tid"),
            Text(payload, "oid"),
            Text(payload, "email"),
            IsTrue(payload, "xms_edov"),
            Text(payload, "given_name"),
            Text(payload, "family_name"));
    }

    /// <summary>Reads <c>aud</c>, a text or an array of texts.</summary>
    /// <param name="payload">The payload object.</param>
    /// <returns>The audiences; empty when absent or malformed.</returns>
    private static IReadOnlyList<string> Audiences(JsonElement payload)
    {
        if (!payload.TryGetProperty("aud", out var aud))
        {
            return [];
        }

        if (aud.ValueKind == JsonValueKind.String)
        {
            return [aud.GetString() ?? string.Empty];
        }

        if (aud.ValueKind != JsonValueKind.Array)
        {
            return [];
        }

        var audiences = new List<string>();
        foreach (var item in aud.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String)
            {
                return [];
            }

            audiences.Add(item.GetString() ?? string.Empty);
        }

        return audiences;
    }

    /// <summary>Reads a text member.</summary>
    /// <param name="element">The object.</param>
    /// <param name="name">The member name.</param>
    /// <returns>The text, or <see langword="null"/> when absent or not a text.</returns>
    private static string? Text(JsonElement element, string name)
    {
        return element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
    }

    /// <summary>Reads a whole-number member.</summary>
    /// <param name="element">The object.</param>
    /// <param name="name">The member name.</param>
    /// <returns>The number, or <see langword="null"/> when absent or not a whole number.</returns>
    private static long? Number(JsonElement element, string name)
    {
        if (element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Number && value.TryGetInt64(out var number))
        {
            return number;
        }

        return null;
    }

    /// <summary>Reads a boolean claim that may be written as JSON <c>true</c>, as the text <c>true</c> or as <c>1</c>.</summary>
    /// <param name="element">The object.</param>
    /// <param name="name">The member name.</param>
    /// <returns><see langword="true"/> only for one of those values.</returns>
    private static bool IsTrue(JsonElement element, string name)
    {
        if (!element.TryGetProperty(name, out var value))
        {
            return false;
        }

        return value.ValueKind switch
        {
            JsonValueKind.True => true,
            JsonValueKind.String => string.Equals(value.GetString(), TrueText, StringComparison.OrdinalIgnoreCase) || value.GetString() == OneText,
            JsonValueKind.Number => value.TryGetInt32(out var number) && number == 1,
            _ => false,
        };
    }
}
