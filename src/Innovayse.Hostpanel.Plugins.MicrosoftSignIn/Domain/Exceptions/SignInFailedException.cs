using Hostpanel.Sdk.Plugins.SignIn;

namespace Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Domain.Exceptions;

/// <summary>
/// A sign-in that cannot complete, with the reason the host is told. The message is a fixed sentence: it never holds a
/// code, a token, a secret, an address or a body of Microsoft's answer.
/// </summary>
public sealed class SignInFailedException : Exception
{
    /// <summary>Initializes a new instance of the <see cref="SignInFailedException"/> class.</summary>
    /// <param name="reason">The reason the host is told.</param>
    /// <param name="message">A fixed sentence saying what failed, without any value.</param>
    public SignInFailedException(SignInFailureReason reason, string message)
        : base(message)
    {
        Reason = reason;
    }

    /// <summary>Gets the reason the host is told.</summary>
    public SignInFailureReason Reason { get; }
}
