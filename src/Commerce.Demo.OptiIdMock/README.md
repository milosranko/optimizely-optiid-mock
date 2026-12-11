# Local Opti ID mock

This is a fake Optimizely Identity (Opti ID) server for local development (SPEC §15, ADR-011). The site runs the real `AddOptimizelyIdentity()` package against it. Users, groups and roles come from a JSON file, and sign-in is a user picker.

**Local only:** it is never deployed, and the site refuses to start with a `localhost` Opti ID authority outside Development.

## Solution

The mock has its own solution, `tools\optiid-mock\OptiIdMock.slnx`, separate from `src\Commerce.Demo.slnx`. Its tests live in `tools\optiid-mock\tests\Commerce.Demo.OptiIdMock.Tests`:

```
dotnet test --project tools\optiid-mock\tests\Commerce.Demo.OptiIdMock.Tests
```

The tests that pin the site's own Opti ID wiring (`GlobalHeaderOptionsTests`, `OptimizelyIdentityOptionsBindingTests`) need the Optimizely packages, so they stay in `src\Commerce.Demo.Tests\OptiId`.

## Run it

1. Start the mock from the repository root: `dotnet run --project tools\optiid-mock\src\Commerce.Demo.OptiIdMock`. It listens on `https://localhost:5100`.
2. Start the site with the launch profile **"Optimizely.Commerce.Demo (Opti ID mock)"**:

   ```
   cd src\Commerce.Demo.Web
   dotnet run --launch-profile "Optimizely.Commerce.Demo (Opti ID mock)"
   ```

   The startup log says `Opti ID enabled (authority: local Opti ID mock)`.
3. Open `https://localhost:5000/ui/cms` and pick a user.

The profile sets these values. They point at the mock and are not secrets:

| Setting | Value |
|---|---|
| `EPiServer:Cms:OptimizelyIdentity:Authority` | `https://localhost:5100/oauth2/default` |
| `EPiServer:Cms:OptimizelyIdentity:InstanceId` | `cms-local` |
| `EPiServer:Cms:OptimizelyIdentity:ClientId` | `commerce-demo-local` |
| `EPiServer:Cms:OptimizelyIdentity:ClientSecret` | `local-mock-not-a-secret` |

The default profile is unchanged: it uses ASP.NET Identity for the back office.

**Content Graph must be reachable.** With Graph disabled, every back-office page (`/ui/...`) fails with `Unable to resolve service for type 'IGraphPortalAvailabilityChecker' … 'Optimizely.Graph.Cms.MenuProvider'`, whatever the sign-in method. Start the local Graph emulator (`Optimizely:ContentGraph:GatewayAddress`, default `http://127.0.0.1:8082`) before you use the back office.

**Header differences under the mock:** with the mock, the site uses the **standard CMS header** instead of Optimizely's common header, so the CMS ⇄ Commerce product dropdown works. Optimizely's own top bar (its Optimizely product/instance switcher and profile menu) does not appear locally.
- Real Opti ID turns on Optimizely's common header, `<opti-common-header>`, which is loaded from `common.optimizely.com`.
- That header sends the access token to Optimizely's own login and identity services, and it trusts only Optimizely token issuers. Those services reject mock tokens, so the header never signals ready.
- The CMS waits for that signal before it draws its CMS/Commerce dropdown, so the dropdown never appeared.
- Startup therefore sets `GlobalHeaderOptions.UseCommonComponent = false` when the Opti ID `Authority` is the local mock, which happens only in Development.

## Users, groups and roles

Edit `optiid-mock.json`. Your editor validates it against `optiid-mock.schema.json` through `$schema`, and the mock validates it again at startup. To use a different file, set `OptiIdMock:DataFile`, for example `dotnet run --project tools\optiid-mock\src\Commerce.Demo.OptiIdMock -- --OptiIdMock:DataFile=C:\path\my-users.json`.

- **instances**: one must have the site's `InstanceId` (`cms-local`). An instance whose `productName` is `Admin Center` holds the `Super Admin` role.
- **groups**: grant roles on instances through `instancePermissions`. Opti ID role names map to CMS virtual roles:
  - `Content Editors` → CmsEditors
  - `Content Admins` → CmsAdmins
  - `Commerce Admins` → CommerceAdmins
- **users**: belong to groups. A user's roles on an instance are the union of the roles their groups grant there. A user without any role on `cms-local` is sent to the 403 page.

| Sample user | Roles on `cms-local` | Notes |
|---|---|---|
| `editor@commerce-demo.local` | Content Editors | |
| `content.admin@commerce-demo.local` | Content Editors, Content Admins | Admin mode |
| `commerce.admin@commerce-demo.local` | Content Editors, Commerce Admins | |
| `super.admin@commerce-demo.local` | all three | Super Admin in Admin Center, so it can run **Admin → User Synchronization** |
| `no.access@commerce-demo.local` | none | Gets the access-denied page |

Restart the mock after you edit the file. Signed-in users keep their session until their tokens expire.

**Testing token refresh:** set `tokenLifetimeSeconds` to 90. The site refreshes its tokens once less than 60 s remain, and the mock logs `Tokens issued … via refresh_token`.

## Endpoints

These follow the paths and response shapes that `EPiServer.OptimizelyIdentity` 13.6.0 uses.

| Endpoint | Used by |
|---|---|
| `GET /oauth2/default/.well-known/openid-configuration`, `GET …/v1/keys` | OIDC handler: discovery and signing keys |
| `GET …/v1/authorize` (user picker), `POST …/v1/authorize/select` | Sign-in. Supports `query` and `form_post` response modes; PKCE S256 is required |
| `POST …/v1/token` | Code exchange and refresh (refresh tokens rotate) |
| `GET …/v1/userinfo` | Profile claims |
| `GET …/v1/logout` | Sign-out. Redirects only to a registered `post_logout_redirect_uri` and revokes the user's refresh tokens |
| `GET /api/users/{id}/instancepermissions` | Roles at sign-in. A user may read only their own |
| `GET /api/usergroups`, `GET /api/users` | User Synchronization. Listing the whole organization requires Super Admin |

## Notes

- **Signing key:** generated on first start in `App_Data/signing-key.pem` (gitignored) and reused afterwards. The site caches the keys and re-fetches them at most every 5 minutes, so a new key on each start would break sign-in for that long. Delete the file to rotate the key.
- **No persistence:** codes and refresh tokens are kept in memory. After a mock restart, refreshing fails and the site signs the user out, which is the same behaviour as a revoked session.
- **Cookies:** cookies on `localhost` are shared across ports, so the mock uses its own antiforgery cookie name (`optiid-mock-antiforgery`).
