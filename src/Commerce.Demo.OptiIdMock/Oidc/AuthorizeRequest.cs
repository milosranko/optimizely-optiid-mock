using Commerce.Demo.OptiIdMock.Data;

namespace Commerce.Demo.OptiIdMock.Oidc;

/// <summary>
/// The authorize request parameters. They travel from GET authorize to POST authorize/select as hidden
/// fields and are validated again on POST, so a tampered form gains nothing.
/// </summary>
public sealed record AuthorizeRequest(
    string? ClientId, string? RedirectUri, string? ResponseType, string? ResponseMode, string? Scope,
    string? State, string? Nonce, string? CodeChallenge, string? CodeChallengeMethod, string? LoginHint)
{
    private static readonly string[] Fields =
        ["client_id", "redirect_uri", "response_type", "response_mode", "scope", "state", "nonce", "code_challenge", "code_challenge_method", "login_hint"];

    public static AuthorizeRequest From(Func<string, string?> read)
    {
        var v = Fields.Select(f => read(f) is { Length: > 0 } s ? s : null).ToArray();
        return new AuthorizeRequest(v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7], v[8], v[9]);
    }

    public IEnumerable<KeyValuePair<string, string>> ToForm() =>
        Fields.Zip([ClientId, RedirectUri, ResponseType, ResponseMode, Scope, State, Nonce, CodeChallenge, CodeChallengeMethod, LoginHint])
            .Where(x => x.Second is not null)
            .Select(x => KeyValuePair.Create(x.First, x.Second!));

    public bool IsFormPost => string.Equals(ResponseMode, "form_post", StringComparison.Ordinal);

    public bool IsHintFor(MockUser user) =>
        LoginHint is not null &&
        (string.Equals(LoginHint, user.Email, StringComparison.OrdinalIgnoreCase) || string.Equals(LoginHint, user.Id, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// Errors that must not be redirected (unknown client, unregistered redirect URI) come back as
    /// <c>ClientError</c>; errors the client should receive at its redirect URI as <c>RedirectError</c>.
    /// </summary>
    public (string? ClientError, string? RedirectError) Validate(MockClient client)
    {
        if (ClientId != client.ClientId)
        {
            return ("Unknown client_id.", null);
        }
        if (RedirectUri is null || !client.RedirectUris.Contains(RedirectUri, StringComparer.Ordinal))
        {
            return ("redirect_uri is not registered for this client.", null);
        }
        if (ResponseType != "code")
        {
            return (null, "unsupported_response_type");
        }
        if (ResponseMode is not (null or "query" or "form_post"))
        {
            return (null, "invalid_request");
        }
        if (Scope is null || !Scope.Split(' ').Contains("openid"))
        {
            return (null, "invalid_scope");
        }
        // PKCE S256 is required, as the package always sends it.
        if (CodeChallenge is null || CodeChallengeMethod != "S256")
        {
            return (null, "invalid_request");
        }
        return (null, null);
    }
}
