namespace Innovayse.Hostpanel.Plugins.MicrosoftSignIn.Domain.Enums;

/// <summary>What the operator's <c>tenant</c> setting names, which decides who may sign in and which issuer is accepted.</summary>
public enum TenantKind
{
    /// <summary>One directory, named by its tenant id (a GUID): only its accounts sign in.</summary>
    TenantId = 1,

    /// <summary>One directory, named by one of its verified domain names: only its accounts sign in.</summary>
    Domain = 2,

    /// <summary><c>common</c>: work or school accounts of any directory and personal Microsoft accounts.</summary>
    Common = 3,

    /// <summary><c>organizations</c>: work or school accounts of any directory, never a personal Microsoft account.</summary>
    Organizations = 4,

    /// <summary><c>consumers</c>: personal Microsoft accounts only.</summary>
    Consumers = 5,
}
