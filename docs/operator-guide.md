# Sign in with Microsoft: operator guide

This page explains how to register the application in Microsoft Entra ID, which redirect address to register, and how
to configure the plugin.

## 1. Register the application

1. Sign in to the [Microsoft Entra admin center](https://entra.microsoft.com/) as at least an Application Developer.
2. Open **Entra ID**, then **App registrations**, then **New registration**.
3. **Name**: what people see on Microsoft's consent page, for example your company's panel name.
4. **Supported account types**: choose who may sign in. It must agree with the plugin's **Tenant** setting:

   | Supported account types | Tenant setting |
   |---|---|
   | Accounts in this organizational directory only (single tenant) | your **Directory (tenant) ID**, or one of the directory's verified domains |
   | Accounts in any organizational directory (multitenant) | `organizations` |
   | Accounts in any organizational directory and personal Microsoft accounts | `common` |
   | Personal Microsoft accounts only | `consumers` |

   The tenant setting can be narrower than the registration (for example `organizations` on a registration that also
   allows personal accounts), never wider: Microsoft refuses a sign-in the registration does not allow.
5. **Redirect URI**: platform **Web**, address

   ```
   https://<panel host>/api/portal/auth/external/microsoft/callback
   ```

   where `<panel host>` is the public host name of your panel, for example
   `https://panel.example.com/api/portal/auth/external/microsoft/callback`. It must be https and match exactly (scheme, host,
   port and path); the provider key `microsoft` is part of the path. Do not use the "Single-page application"
   platform: the plugin redeems the code on the server with a client secret.
6. Select **Register**. On the **Overview** page, copy the **Application (client) ID** and the **Directory (tenant)
   ID**.

## 2. Create the client secret

1. In the app registration, open **Certificates & secrets**, then **Client secrets**, then **New client secret**.
2. Choose an expiry and select **Add**.
3. Copy the secret's **Value** at once (not its Secret ID); it is shown only once. It is a password: paste it only
   into the plugin settings.
4. Note the expiry date. Create a new secret and update the plugin before it expires, or sign-in stops working with a
   "not configured" failure.

## 3. Add the optional claims (verified email)

Microsoft does not vouch for the `email` claim by itself. The plugin treats a Microsoft email as verified only when the
token also carries `xms_edov` ("email domain owner verified") with the value true, and the panel only matches an
existing client by a verified email.

1. In the app registration, open **Token configuration**, then **Add optional claim**, token type **ID**.
2. Select `email` and `xms_edov`, then **Add**. Accept the prompt to add the Microsoft Graph `email` permission.
3. Also add `given_name` and `family_name` if you want names filled in for new clients.

Without these claims sign-in still works, but the email is never treated as verified.

## 4. Configure the plugin

Open **Integrations**, then **Sign in with Microsoft**, in the admin panel.

| Setting | Required | What to enter |
|---|---|---|
| Tenant | yes | See the table in step 1: your tenant id or verified domain, `organizations`, `common` or `consumers`. Default `common`. |
| Application (client) id | yes | The Application (client) ID from step 1. |
| Client secret | yes | The secret Value from step 2. Stored encrypted, never shown again and never written to a log. |
| Allowed tenants | no | Tenant ids allowed to sign in, separated by commas, to limit `organizations` or `common` to known directories. |

The **Sign in with Microsoft** button appears on the login page once the tenant, the client id and the client secret
are set.

## How a sign-in is checked

The plugin accepts a sign-in only when Microsoft's id_token verifies: its signature against Microsoft's published keys,
the issuer and tenant (a personal account is refused under `organizations`, a work account under `consumers`, any other
tenant under a single tenant setting or outside the allowed list), the audience (your client id), the lifetime and the
one-time nonce. If Microsoft cannot be reached or a token does not verify, the person stays signed out. Each person is
identified by their directory's tenant id and their immutable object id, never by email, so a changed email does not
change who they are.
