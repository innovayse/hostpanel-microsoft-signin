using Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Domain;

namespace Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Tests.Domain;

/// <summary>The base64url codec of tokens and keys.</summary>
public sealed class Base64UrlTests
{
    /// <summary>Encoding and decoding give back the bytes, for every padding length.</summary>
    /// <param name="length">The byte count.</param>
    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(64)]
    public void EncodeThenDecode_RoundTrips(int length)
    {
        var bytes = Enumerable.Range(0, length).Select(i => (byte)(250 - i)).ToArray();

        Assert.True(Base64Url.TryDecode(Base64Url.Encode(bytes), out var decoded));
        Assert.Equal(bytes, decoded);
    }

    /// <summary>Padding, standard base64 characters and impossible lengths are refused.</summary>
    /// <param name="text">The text.</param>
    [Theory]
    [InlineData("")]
    [InlineData("AQ==")]
    [InlineData("a+b/")]
    [InlineData("abcde")]
    public void TryDecode_NotBase64Url_Refused(string text)
    {
        Assert.False(Base64Url.TryDecode(text, out _));
    }
}
