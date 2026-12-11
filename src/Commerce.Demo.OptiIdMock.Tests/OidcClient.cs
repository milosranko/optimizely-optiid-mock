using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.IdentityModel.Tokens;

namespace Commerce.Demo.OptiIdMock.Tests;

/// <summary>Drives the mock the way the site's OIDC handler does: authorize → pick user → token.</summary>
internal sealed partial class OidcClient(WebApplicationFactory<Program> factory)
{
    public const string ClientId = "commerce-demo-local";
    public const string ClientSecret = "local-mock-not-a-secret";
    public const string RedirectUri = "https://localhost:5000/signin-oid";
    public const string Scope = "openid profile email offline_access idx_instancepermissions";
    public const string Issuer = "https://localhost/oauth2/default";

    public HttpClient Http { get; } = factory.CreateClient(new WebApplicationFactoryClientOptions
    {
        AllowAutoRedirect = false,
        BaseAddress = new Uri("https://localhost"),
    });

    public string Verifier { get; } = Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(32));

    public string Challenge => Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(Verifier)));

    public static string AuthorizeUrl(IDictionary<string, string?> parameters) =>
        QueryHelpers.AddQueryString("/oauth2/default/v1/authorize", parameters);

    public Dictionary<string, string?> AuthorizeParameters(string responseMode = "query") => new()
    {
        ["client_id"] = ClientId,
        ["redirect_uri"] = RedirectUri,
        ["response_type"] = "code",
        ["response_mode"] = responseMode,
        ["scope"] = Scope,
        ["state"] = "state-123",
        ["nonce"] = "nonce-456",
        ["code_challenge"] = Challenge,
        ["code_challenge_method"] = "S256",
    };

    /// <summary>GETs the picker and posts its form back with the chosen user (or cancel).</summary>
    public async Task<HttpResponseMessage> SelectAsync(string userId, IDictionary<string, string?>? parameters = null, bool cancel = false)
    {
        var picker = await Http.GetAsync(AuthorizeUrl(parameters ?? AuthorizeParameters()));
        Assert.AreEqual(HttpStatusCode.OK, picker.StatusCode, await picker.Content.ReadAsStringAsync());
        var fields = HiddenFields(await picker.Content.ReadAsStringAsync());
        fields[cancel ? "cancel" : "user_id"] = cancel ? "1" : userId;
        return await Http.PostAsync("/oauth2/default/v1/authorize/select", new FormUrlEncodedContent(fields));
    }

    public async Task<string> GetCodeAsync(string userId)
    {
        var response = await SelectAsync(userId);
        Assert.AreEqual(HttpStatusCode.Redirect, response.StatusCode);
        var query = QueryHelpers.ParseQuery(response.Headers.Location!.Query);
        Assert.AreEqual("state-123", query["state"].ToString());
        return query["code"].ToString();
    }

    public Task<HttpResponseMessage> RedeemAsync(string code, string? verifier = null, string redirectUri = RedirectUri) =>
        TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code,
            ["redirect_uri"] = redirectUri,
            ["code_verifier"] = verifier ?? Verifier,
            ["client_id"] = ClientId,
            ["client_secret"] = ClientSecret,
        });

    public Task<HttpResponseMessage> TokenAsync(Dictionary<string, string> form, AuthenticationHeaderValue? auth = null)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, "/oauth2/default/v1/token") { Content = new FormUrlEncodedContent(form) };
        request.Headers.Authorization = auth;
        return Http.SendAsync(request);
    }

    public async Task<JsonObject> SignInAsync(string userId)
    {
        var response = await RedeemAsync(await GetCodeAsync(userId));
        Assert.AreEqual(HttpStatusCode.OK, response.StatusCode, await response.Content.ReadAsStringAsync());
        return JsonNode.Parse(await response.Content.ReadAsStringAsync())!.AsObject();
    }

    public static Dictionary<string, string> HiddenFields(string html) =>
        HiddenInput().Matches(html).ToDictionary(
            m => WebUtility.HtmlDecode(m.Groups[1].Value),
            m => WebUtility.HtmlDecode(m.Groups[2].Value));

    [GeneratedRegex("<input type=hidden name=\"([^\"]*)\" value=\"([^\"]*)\">")]
    private static partial Regex HiddenInput();
}
