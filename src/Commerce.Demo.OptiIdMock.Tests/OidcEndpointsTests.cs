using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Commerce.Demo.OptiIdMock.Tests;

[TestClass]
public sealed class OidcEndpointsTests
{
    private static WebApplicationFactory<Program> _factory = null!;

    [ClassInitialize]
    public static void ClassInitialize(TestContext _) => _factory = new WebApplicationFactory<Program>();

    [ClassCleanup]
    public static void ClassCleanup() => _factory.Dispose();

    private static OidcClient Client() => new(_factory);

    private static async Task<JsonObject> JsonAsync(HttpResponseMessage response) =>
        JsonNode.Parse(await response.Content.ReadAsStringAsync())!.AsObject();

    [TestMethod]
    public async Task Discovery_UsesRequestHostAsIssuer()
    {
        var discovery = await JsonAsync(await Client().Http.GetAsync("/oauth2/default/.well-known/openid-configuration"));

        Assert.AreEqual(OidcClient.Issuer, discovery["issuer"]!.GetValue<string>());
        Assert.AreEqual($"{OidcClient.Issuer}/v1/token", discovery["token_endpoint"]!.GetValue<string>());
        Assert.AreEqual($"{OidcClient.Issuer}/v1/logout", discovery["end_session_endpoint"]!.GetValue<string>());
    }

    [TestMethod]
    public async Task SignIn_IdTokenValidatesLikeTheSiteHandler()
    {
        var client = Client();
        var tokens = await client.SignInAsync("u-editor");
        var jwks = new JsonWebKeySet(await client.Http.GetStringAsync("/oauth2/default/v1/keys"));

        // Same checks as AddOptimizelyIdentity(): issuer = Authority, audience = ClientId, signed by a JWKS key.
        var result = await new JsonWebTokenHandler().ValidateTokenAsync(tokens["id_token"]!.GetValue<string>(), new TokenValidationParameters
        {
            ValidIssuer = OidcClient.Issuer,
            ValidAudience = OidcClient.ClientId,
            IssuerSigningKeys = jwks.GetSigningKeys(),
        });

        Assert.IsTrue(result.IsValid, result.Exception?.Message);
        Assert.AreEqual("u-editor", result.Claims["sub"]);
        Assert.AreEqual("editor@commerce-demo.local", result.Claims["preferred_username"]);
        Assert.AreEqual("nonce-456", result.Claims["nonce"]);
        Assert.IsTrue(result.Claims.ContainsKey("at_hash"));
        Assert.AreEqual(3600, tokens["expires_in"]!.GetValue<int>());
        Assert.IsFalse(string.IsNullOrEmpty(tokens["refresh_token"]?.GetValue<string>()));
    }

    [TestMethod]
    public async Task SignIn_AccessTokenCarriesInstancePermissionsUrl()
    {
        var tokens = await Client().SignInAsync("u-super-admin");
        var accessToken = new JsonWebToken(tokens["access_token"]!.GetValue<string>());
        var url = new Uri(accessToken.GetClaim("instance_permissions").Value);

        Assert.AreEqual("https://localhost/api/users/u-super-admin/instancepermissions", url.ToString());
        // InstancePermissionsUrl.Parse in the package reads the user id from the second-to-last segment.
        Assert.AreEqual("u-super-admin", url.Segments[^2].TrimEnd('/'));
    }

    [TestMethod]
    public async Task Token_WrongVerifier_IsRejected()
    {
        var client = Client();
        var response = await client.RedeemAsync(await client.GetCodeAsync("u-editor"), verifier: new string('x', 43));

        Assert.AreEqual(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.AreEqual("invalid_grant", (await JsonAsync(response))["error"]!.GetValue<string>());
    }

    [TestMethod]
    public async Task Token_CodeUsedTwice_IsRejected()
    {
        var client = Client();
        var code = await client.GetCodeAsync("u-editor");

        Assert.AreEqual(HttpStatusCode.OK, (await client.RedeemAsync(code)).StatusCode);
        Assert.AreEqual(HttpStatusCode.BadRequest, (await client.RedeemAsync(code)).StatusCode);
    }

    [TestMethod]
    public async Task Token_DifferentRedirectUri_IsRejected()
    {
        var client = Client();
        var response = await client.RedeemAsync(await client.GetCodeAsync("u-editor"), redirectUri: "https://localhost:5000/other");

        Assert.AreEqual(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [TestMethod]
    public async Task Token_WrongClientSecret_IsUnauthorized()
    {
        var client = Client();
        var response = await client.TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = await client.GetCodeAsync("u-editor"),
            ["redirect_uri"] = OidcClient.RedirectUri,
            ["code_verifier"] = client.Verifier,
            ["client_id"] = OidcClient.ClientId,
            ["client_secret"] = "wrong",
        });

        Assert.AreEqual(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.AreEqual("invalid_client", (await JsonAsync(response))["error"]!.GetValue<string>());
    }

    [TestMethod]
    public async Task Refresh_WithBasicAuth_RotatesTheRefreshToken()
    {
        var client = Client();
        var first = (await client.SignInAsync("u-editor"))["refresh_token"]!.GetValue<string>();
        // RenewTokens in the package sends the client credentials as Basic auth.
        var basic = new AuthenticationHeaderValue("Basic",
            Convert.ToBase64String(Encoding.UTF8.GetBytes($"{OidcClient.ClientId}:{OidcClient.ClientSecret}")));
        Dictionary<string, string> Refresh(string token) => new() { ["grant_type"] = "refresh_token", ["refresh_token"] = token, ["scope"] = OidcClient.Scope };

        var refreshed = await client.TokenAsync(Refresh(first), basic);
        Assert.AreEqual(HttpStatusCode.OK, refreshed.StatusCode, await refreshed.Content.ReadAsStringAsync());
        var body = await JsonAsync(refreshed);
        Assert.AreNotEqual(first, body["refresh_token"]!.GetValue<string>());
        Assert.IsNotNull(body["id_token"]);

        Assert.AreEqual(HttpStatusCode.BadRequest, (await client.TokenAsync(Refresh(first), basic)).StatusCode);
    }

    [TestMethod]
    public async Task Authorize_UnregisteredRedirectUri_ShowsErrorWithoutRedirecting()
    {
        var client = Client();
        var parameters = client.AuthorizeParameters();
        parameters["redirect_uri"] = "https://evil.example/callback";

        var response = await client.Http.GetAsync(OidcClient.AuthorizeUrl(parameters));

        Assert.AreEqual(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.IsNull(response.Headers.Location);
    }

    [TestMethod]
    public async Task Authorize_WithoutPkce_RedirectsWithError()
    {
        var client = Client();
        var parameters = client.AuthorizeParameters();
        parameters.Remove("code_challenge");

        var response = await client.Http.GetAsync(OidcClient.AuthorizeUrl(parameters));

        Assert.AreEqual(HttpStatusCode.Redirect, response.StatusCode);
        var query = QueryHelpers.ParseQuery(response.Headers.Location!.Query);
        Assert.AreEqual("invalid_request", query["error"].ToString());
        Assert.AreEqual("state-123", query["state"].ToString());
    }

    [TestMethod]
    public async Task Picker_ListsUsersWithRoles_HintFirst_AndSetsCsp()
    {
        var client = Client();
        var parameters = client.AuthorizeParameters();
        parameters["login_hint"] = "super.admin@commerce-demo.local";

        var response = await client.Http.GetAsync(OidcClient.AuthorizeUrl(parameters));
        var html = await response.Content.ReadAsStringAsync();

        Assert.AreEqual(HttpStatusCode.OK, response.StatusCode);
        StringAssert.Contains(response.Headers.GetValues("Content-Security-Policy").Single(), "frame-ancestors 'none'");
        StringAssert.Contains(html, "No access to any instance");
        StringAssert.Contains(html, "Admin Center: Super Admin");
        Assert.IsLessThan(html.IndexOf("value=\"u-editor\"", StringComparison.Ordinal), html.IndexOf("value=\"u-super-admin\"", StringComparison.Ordinal));
    }

    [TestMethod]
    public async Task Select_WithoutAntiforgeryToken_IsRejected()
    {
        var client = Client();
        var form = client.AuthorizeParameters().Where(p => p.Value is not null).ToDictionary(p => p.Key, p => p.Value!);
        form["user_id"] = "u-editor";

        var response = await client.Http.PostAsync("/oauth2/default/v1/authorize/select", new FormUrlEncodedContent(form));

        Assert.AreEqual(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [TestMethod]
    public async Task Select_FormPostMode_PostsCodeToRedirectUri()
    {
        var client = Client();
        var response = await client.SelectAsync("u-editor", client.AuthorizeParameters("form_post"));
        var html = await response.Content.ReadAsStringAsync();

        Assert.AreEqual(HttpStatusCode.OK, response.StatusCode);
        StringAssert.Contains(html, $"action=\"{OidcClient.RedirectUri}\"");
        var fields = OidcClient.HiddenFields(html);
        Assert.AreEqual("state-123", fields["state"]);
        Assert.AreEqual(HttpStatusCode.OK, (await client.RedeemAsync(fields["code"])).StatusCode);
        StringAssert.Contains(response.Headers.GetValues("Content-Security-Policy").Single(), "form-action https://localhost:5000");
    }

    [TestMethod]
    public async Task Select_Cancel_RedirectsWithAccessDenied()
    {
        var response = await Client().SelectAsync("", cancel: true);

        Assert.AreEqual("access_denied", QueryHelpers.ParseQuery(response.Headers.Location!.Query)["error"].ToString());
    }

    [TestMethod]
    public async Task UserInfo_RequiresAValidAccessToken()
    {
        var client = Client();
        Assert.AreEqual(HttpStatusCode.Unauthorized, (await client.Http.GetAsync("/oauth2/default/v1/userinfo")).StatusCode);

        var tokens = await client.SignInAsync("u-content-admin");
        var request = new HttpRequestMessage(HttpMethod.Get, "/oauth2/default/v1/userinfo");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", tokens["access_token"]!.GetValue<string>());
        var userInfo = await JsonAsync(await client.Http.SendAsync(request));

        Assert.AreEqual("u-content-admin", userInfo["sub"]!.GetValue<string>());
        Assert.AreEqual("Carl", userInfo["given_name"]!.GetValue<string>());
    }

    [TestMethod]
    public async Task Logout_RedirectsToRegisteredUri_AndRevokesRefreshTokens()
    {
        var client = Client();
        var tokens = await client.SignInAsync("u-editor");
        var url = QueryHelpers.AddQueryString("/oauth2/default/v1/logout", new Dictionary<string, string?>
        {
            ["id_token_hint"] = tokens["id_token"]!.GetValue<string>(),
            ["post_logout_redirect_uri"] = "https://localhost:5000/signout-oid",
            ["state"] = "bye",
        });

        var response = await client.Http.GetAsync(url);

        Assert.AreEqual(HttpStatusCode.Redirect, response.StatusCode);
        Assert.AreEqual("https://localhost:5000/signout-oid?state=bye", response.Headers.Location!.ToString());
        var refresh = await client.TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token",
            ["refresh_token"] = tokens["refresh_token"]!.GetValue<string>(),
            ["client_id"] = OidcClient.ClientId,
            ["client_secret"] = OidcClient.ClientSecret,
        });
        Assert.AreEqual(HttpStatusCode.BadRequest, refresh.StatusCode);
    }

    [TestMethod]
    public async Task Logout_UnregisteredRedirect_IsNotFollowed()
    {
        var response = await Client().Http.GetAsync("/oauth2/default/v1/logout?post_logout_redirect_uri=https%3A%2F%2Fevil.example%2F");

        Assert.AreEqual(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.IsNull(response.Headers.Location);
    }
}
