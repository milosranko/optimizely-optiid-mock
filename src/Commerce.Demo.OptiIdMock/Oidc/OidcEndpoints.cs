using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using Commerce.Demo.OptiIdMock.Data;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.IdentityModel.Tokens;

namespace Commerce.Demo.OptiIdMock.Oidc;

/// <summary>
/// OIDC endpoints at the paths Opti ID (Okta) uses: <c>/oauth2/default/...</c>. The issuer is built from
/// the request, so it equals the <c>Authority</c> the site is configured with.
/// </summary>
public static class OidcEndpoints
{
    public const string AuthorityPath = "/oauth2/default";

    private static readonly string[] Scopes = ["openid", "profile", "email", "offline_access", "idx_instancepermissions"];

    public static IEndpointRouteBuilder MapOidcEndpoints(this IEndpointRouteBuilder app)
    {
        var oidc = app.MapGroup(AuthorityPath);
        oidc.MapGet("/.well-known/openid-configuration", Discovery);
        oidc.MapGet("/v1/keys", (TokenService tokens) => Results.Json(new { keys = new[] { tokens.PublicJwk } }));
        oidc.MapGet("/v1/authorize", Authorize);
        oidc.MapPost("/v1/authorize/select", SelectUser).DisableAntiforgery(); // validated explicitly
        oidc.MapPost("/v1/token", Token).DisableAntiforgery();
        oidc.MapGet("/v1/userinfo", UserInfo);
        oidc.MapGet("/v1/logout", Logout);
        return app;
    }

    public static string BaseUrl(HttpRequest request) => $"{request.Scheme}://{request.Host}{request.PathBase}";

    public static string Issuer(HttpRequest request) => BaseUrl(request) + AuthorityPath;

    private static IResult Discovery(HttpRequest request)
    {
        var issuer = Issuer(request);
        return Results.Json(new Dictionary<string, object>
        {
            ["issuer"] = issuer,
            ["authorization_endpoint"] = $"{issuer}/v1/authorize",
            ["token_endpoint"] = $"{issuer}/v1/token",
            ["userinfo_endpoint"] = $"{issuer}/v1/userinfo",
            ["jwks_uri"] = $"{issuer}/v1/keys",
            ["end_session_endpoint"] = $"{issuer}/v1/logout",
            ["response_types_supported"] = new[] { "code" },
            ["response_modes_supported"] = new[] { "query", "form_post" },
            ["grant_types_supported"] = new[] { "authorization_code", "refresh_token" },
            ["subject_types_supported"] = new[] { "public" },
            ["id_token_signing_alg_values_supported"] = new[] { SecurityAlgorithms.RsaSha256 },
            ["scopes_supported"] = Scopes,
            ["code_challenge_methods_supported"] = new[] { "S256" },
            ["token_endpoint_auth_methods_supported"] = new[] { "client_secret_basic", "client_secret_post" },
            ["claims_supported"] = new[] { "sub", "preferred_username", "email", "name", "given_name", "family_name" },
        });
    }

    private static IResult Authorize(HttpContext context, MockDirectory directory, IAntiforgery antiforgery, ILogger<TokenService> log)
    {
        var request = AuthorizeRequest.From(name => context.Request.Query[name]);
        var (clientError, redirectError) = request.Validate(directory.Client);
        if (clientError is not null)
        {
            log.LogWarning("Authorize rejected: {Reason}", clientError);
            return LoginPage.Message("Sign-in request rejected", clientError, StatusCodes.Status400BadRequest);
        }
        if (redirectError is not null)
        {
            log.LogWarning("Authorize rejected with {Error} for client {ClientId}", redirectError, request.ClientId);
            return Respond(request, ("error", redirectError));
        }
        return LoginPage.Picker(request, directory, antiforgery.GetAndStoreTokens(context));
    }

    private static async Task<IResult> SelectUser(HttpContext context, MockDirectory directory, GrantStore grants, IAntiforgery antiforgery, ILogger<TokenService> log)
    {
        if (!await antiforgery.IsRequestValidAsync(context))
        {
            log.LogWarning("User selection rejected: antiforgery validation failed");
            return LoginPage.Message("Sign-in expired", "Start the sign-in again from the site.", StatusCodes.Status400BadRequest);
        }
        var form = context.Request.Form;
        var request = AuthorizeRequest.From(name => form[name]);
        var (clientError, redirectError) = request.Validate(directory.Client);
        if (clientError is not null || redirectError is not null)
        {
            log.LogWarning("User selection rejected: authorize parameters no longer valid");
            return LoginPage.Message("Sign-in request rejected", clientError ?? redirectError!, StatusCodes.Status400BadRequest);
        }
        if (form.ContainsKey("cancel"))
        {
            log.LogInformation("Sign-in cancelled for client {ClientId}", request.ClientId);
            return Respond(request, ("error", "access_denied"), ("error_description", "The user cancelled the sign-in."));
        }
        if (directory.FindUser(form["user_id"].ToString()) is not { } user)
        {
            return LoginPage.Message("Unknown user", "Pick one of the listed users.", StatusCodes.Status400BadRequest);
        }

        var code = grants.IssueCode(user.Id, request.ClientId!, request.RedirectUri!, request.Scope!, request.Nonce, request.CodeChallenge!);
        log.LogInformation("User {UserId} signed in to client {ClientId}; authorization code issued", user.Id, request.ClientId);
        return Respond(request, ("code", code));
    }

    private static async Task<IResult> Token(HttpContext context, MockDirectory directory, GrantStore grants, TokenService tokens, ILogger<TokenService> log)
    {
        var form = await context.Request.ReadFormAsync();
        if (!IsClientAuthenticated(context.Request, form, directory.Client))
        {
            log.LogWarning("Token request rejected: client authentication failed");
            return TokenError("invalid_client", StatusCodes.Status401Unauthorized);
        }

        string userId, scope;
        string? nonce = null;
        switch (form["grant_type"].ToString())
        {
            case "authorization_code":
                var code = grants.RedeemCode(form["code"].ToString());
                if (code is null || code.ClientId != directory.Client.ClientId || code.RedirectUri != form["redirect_uri"].ToString())
                {
                    log.LogWarning("Token request rejected: authorization code invalid, expired, used or not issued for this redirect_uri");
                    return TokenError("invalid_grant");
                }
                if (!PkceMatches(form["code_verifier"].ToString(), code.CodeChallenge))
                {
                    log.LogWarning("Token request rejected: PKCE verification failed for user {UserId}", code.UserId);
                    return TokenError("invalid_grant");
                }
                (userId, scope, nonce) = (code.UserId, code.Scope, code.Nonce);
                break;
            case "refresh_token":
                var refresh = grants.RedeemRefreshToken(form["refresh_token"].ToString());
                if (refresh is null || refresh.ClientId != directory.Client.ClientId)
                {
                    log.LogWarning("Token refresh rejected: refresh token invalid, expired or already used");
                    return TokenError("invalid_grant");
                }
                (userId, scope) = (refresh.UserId, refresh.Scope);
                break;
            default:
                return TokenError("unsupported_grant_type");
        }

        if (directory.FindUser(userId) is not { } user)
        {
            return TokenError("invalid_grant");
        }
        var lifetime = TimeSpan.FromSeconds(directory.TokenLifetimeSeconds);
        var issuer = Issuer(context.Request);
        var accessToken = tokens.CreateAccessToken(issuer, user, directory.Client.ClientId, scope, BaseUrl(context.Request), lifetime);
        var response = new Dictionary<string, object>
        {
            ["token_type"] = "Bearer",
            ["expires_in"] = directory.TokenLifetimeSeconds,
            ["scope"] = scope,
            ["access_token"] = accessToken,
            ["id_token"] = tokens.CreateIdToken(issuer, user, directory.Client.ClientId, nonce, accessToken, lifetime),
        };
        if (scope.Split(' ').Contains("offline_access"))
        {
            response["refresh_token"] = grants.IssueRefreshToken(user.Id, directory.Client.ClientId, scope);
        }
        log.LogInformation("Tokens issued to user {UserId} via {GrantType}", user.Id, form["grant_type"].ToString());
        context.Response.Headers.CacheControl = "no-store";
        return Results.Json(response);
    }

    private static async Task<IResult> UserInfo(HttpRequest request, MockDirectory directory, TokenService tokens, ILogger<TokenService> log)
    {
        var identity = await ValidateBearerAsync(request, tokens);
        if (identity?.FindFirst("uid")?.Value is not { } userId || directory.FindUser(userId) is not { } user)
        {
            log.LogWarning("Userinfo rejected: missing or invalid access token");
            return Results.Unauthorized();
        }
        var claims = new Dictionary<string, string> { ["sub"] = user.Id };
        foreach (var (type, value) in TokenService.ProfileClaims(user))
        {
            claims[type] = value;
        }
        return Results.Json(claims);
    }

    private static async Task<IResult> Logout(HttpRequest request, MockDirectory directory, GrantStore grants, TokenService tokens, ILogger<TokenService> log)
    {
        // The hint may be expired; it only identifies whose refresh tokens to revoke.
        if (request.Query["id_token_hint"].ToString() is { Length: > 0 } hint &&
            await tokens.ValidateAsync(hint, Issuer(request), directory.Client.ClientId, validateLifetime: false) is { } identity &&
            identity.FindFirst("sub")?.Value is { } userId)
        {
            var revoked = grants.RevokeRefreshTokens(userId, directory.Client.ClientId);
            log.LogInformation("User {UserId} signed out; {Revoked} refresh tokens revoked", userId, revoked);
        }

        var target = request.Query["post_logout_redirect_uri"].ToString();
        if (target.Length == 0)
        {
            return LoginPage.Message("Signed out", "You are signed out of the Opti ID mock.");
        }
        if (!directory.Client.PostLogoutRedirectUris.Contains(target, StringComparer.Ordinal))
        {
            log.LogWarning("Logout redirect rejected: post_logout_redirect_uri is not registered");
            return LoginPage.Message("Signed out", "post_logout_redirect_uri is not registered, so you were not redirected.", StatusCodes.Status400BadRequest);
        }
        var state = request.Query["state"].ToString();
        return Results.Redirect(state.Length > 0 ? QueryHelpers.AddQueryString(target, "state", state) : target);
    }

    public static async Task<System.Security.Claims.ClaimsIdentity?> ValidateBearerAsync(HttpRequest request, TokenService tokens) =>
        AuthenticationHeaderValue.TryParse(request.Headers.Authorization, out var header) &&
        string.Equals(header.Scheme, "Bearer", StringComparison.OrdinalIgnoreCase) && header.Parameter is { Length: > 0 } token
            ? await tokens.ValidateAsync(token, Issuer(request), TokenService.AccessTokenAudience)
            : null;

    private static IResult Respond(AuthorizeRequest request, params (string Name, string Value)[] values)
    {
        var parameters = values.Select(v => KeyValuePair.Create(v.Name, v.Value)).ToList();
        if (request.State is not null)
        {
            parameters.Add(KeyValuePair.Create("state", request.State));
        }
        return request.IsFormPost
            ? LoginPage.FormPost(request.RedirectUri!, parameters)
            : Results.Redirect(QueryHelpers.AddQueryString(request.RedirectUri!, parameters!));
    }

    private static bool IsClientAuthenticated(HttpRequest request, IFormCollection form, MockClient client)
    {
        string id = form["client_id"].ToString(), secret = form["client_secret"].ToString();
        if (AuthenticationHeaderValue.TryParse(request.Headers.Authorization, out var header) &&
            string.Equals(header.Scheme, "Basic", StringComparison.OrdinalIgnoreCase) && header.Parameter is not null)
        {
            try
            {
                // RFC 6749 2.3.1: id and secret are form-url-encoded before Base64.
                var parts = Encoding.UTF8.GetString(Convert.FromBase64String(header.Parameter)).Split(':', 2);
                if (parts.Length == 2)
                {
                    (id, secret) = (Uri.UnescapeDataString(parts[0].Replace('+', ' ')), Uri.UnescapeDataString(parts[1].Replace('+', ' ')));
                }
            }
            catch (FormatException)
            {
                return false;
            }
        }
        return id == client.ClientId && FixedTimeEquals(secret, client.ClientSecret);
    }

    private static bool PkceMatches(string verifier, string challenge) =>
        verifier.Length is >= 43 and <= 128 &&
        FixedTimeEquals(Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier))), challenge);

    private static bool FixedTimeEquals(string a, string b) =>
        CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(a), Encoding.UTF8.GetBytes(b));

    private static IResult TokenError(string error, int statusCode = StatusCodes.Status400BadRequest) =>
        Results.Json(new { error }, statusCode: statusCode);
}
