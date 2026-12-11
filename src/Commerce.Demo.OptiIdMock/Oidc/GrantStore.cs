using System.Collections.Concurrent;
using System.Security.Cryptography;
using Microsoft.IdentityModel.Tokens;

namespace Commerce.Demo.OptiIdMock.Oidc;

public sealed record AuthorizationGrant(
    string UserId, string ClientId, string RedirectUri, string Scope, string? Nonce, string CodeChallenge, DateTimeOffset ExpiresAt);

public sealed record RefreshGrant(string UserId, string ClientId, string Scope, DateTimeOffset ExpiresAt);

/// <summary>
/// In-memory authorization codes (one-time, 60 s) and refresh tokens (rotated on every use).
/// Lost on restart, which signs local sessions out: acceptable for a local mock.
/// </summary>
public sealed class GrantStore(TimeProvider time)
{
    public static readonly TimeSpan CodeLifetime = TimeSpan.FromSeconds(60);
    public static readonly TimeSpan RefreshLifetime = TimeSpan.FromHours(8);

    private readonly ConcurrentDictionary<string, AuthorizationGrant> _codes = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, RefreshGrant> _refreshTokens = new(StringComparer.Ordinal);

    public string IssueCode(string userId, string clientId, string redirectUri, string scope, string? nonce, string codeChallenge)
    {
        var code = NewHandle();
        _codes[code] = new AuthorizationGrant(userId, clientId, redirectUri, scope, nonce, codeChallenge, time.GetUtcNow().Add(CodeLifetime));
        return code;
    }

    /// <summary>Removes the code whatever happens next, so a code can be tried only once.</summary>
    public AuthorizationGrant? RedeemCode(string code) =>
        _codes.TryRemove(code, out var grant) && grant.ExpiresAt > time.GetUtcNow() ? grant : null;

    public string IssueRefreshToken(string userId, string clientId, string scope)
    {
        var token = NewHandle();
        _refreshTokens[token] = new RefreshGrant(userId, clientId, scope, time.GetUtcNow().Add(RefreshLifetime));
        return token;
    }

    /// <summary>Rotation: the presented refresh token is consumed; the caller issues a new one.</summary>
    public RefreshGrant? RedeemRefreshToken(string token) =>
        _refreshTokens.TryRemove(token, out var grant) && grant.ExpiresAt > time.GetUtcNow() ? grant : null;

    public int RevokeRefreshTokens(string userId, string clientId)
    {
        var revoked = 0;
        foreach (var (token, grant) in _refreshTokens)
        {
            if (grant.UserId == userId && grant.ClientId == clientId && _refreshTokens.TryRemove(token, out _))
            {
                revoked++;
            }
        }
        return revoked;
    }

    private static string NewHandle() => Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(32));
}
