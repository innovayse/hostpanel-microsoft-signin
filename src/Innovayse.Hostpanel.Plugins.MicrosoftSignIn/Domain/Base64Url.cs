namespace Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Domain;

/// <summary>The unpadded base64url encoding of JSON web tokens and keys (RFC 7515, appendix C).</summary>
public static class Base64Url
{
    /// <summary>Decodes a base64url text.</summary>
    /// <param name="text">The text, without padding; the standard alphabet (<c>+</c> and <c>/</c>) is refused.</param>
    /// <param name="bytes">The decoded bytes, or an empty array when the text is not base64url.</param>
    /// <returns><see langword="true"/> when the text decoded.</returns>
    public static bool TryDecode(string? text, out byte[] bytes)
    {
        bytes = [];
        if (string.IsNullOrEmpty(text) || text.AsSpan().IndexOfAny('=', '+', '/') >= 0 || text.Length % 4 == 1)
        {
            return false;
        }

        var standard = text.Replace('-', '+').Replace('_', '/');
        standard += new string('=', (4 - (standard.Length % 4)) % 4);
        var buffer = new byte[standard.Length * 3 / 4];
        if (!Convert.TryFromBase64String(standard, buffer, out var written))
        {
            return false;
        }

        bytes = buffer[..written];
        return true;
    }

    /// <summary>Encodes bytes as unpadded base64url.</summary>
    /// <param name="bytes">The bytes.</param>
    /// <returns>The text.</returns>
    public static string Encode(ReadOnlySpan<byte> bytes)
    {
        return Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }
}
