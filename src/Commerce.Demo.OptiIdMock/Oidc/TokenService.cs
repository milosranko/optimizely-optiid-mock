using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Commerce.Demo.OptiIdMock.Data;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Commerce.Demo.OptiIdMock.Oidc;

/// <summary>
/// Signs and validates the mock's JWTs with an RSA key. Claim names follow what <c>AddOptimizelyIdentity()</c> reads.
/// </summary>
/// <remarks>
/// The key is kept in a local PEM file (gitignored App_Data) and reused across restarts: the site caches the
/// JWKS and re-fetches it at most every 5 minutes, so a new key per restart broke sign-in for that long.
/// The key id is the key's thumbprint, so it stays the same too.
/// </remarks>
public sealed class TokenService
{
    /// <summary>Audience of access tokens; the mock's own APIs require it.</summary>
    public const string AccessTokenAudience = "api://optiid-mock";

    private readonly JsonWebTokenHandler _handler = new() { MapInboundClaims = false };
    private readonly RsaSecurityKey _key;
    private readonly SigningCredentials _credentials;

    public TokenService(string signingKeyFile)
    {
        _key = new RsaSecurityKey(LoadOrCreateKey(signingKeyFile));
        _key.KeyId = Base64UrlEncoder.Encode(_key.ComputeJwkThumbprint());
        _credentials = new SigningCredentials(_key, SecurityAlgorithms.RsaSha256);
    }

    public JsonWebKey PublicJwk
    {
        get
        {
            var jwk = JsonWebKeyConverter.ConvertFromRSASecurityKey(new RsaSecurityKey(_key.Rsa.ExportParameters(false)) { KeyId = _key.KeyId });
            jwk.Use = "sig";
            jwk.Alg = SecurityAlgorithms.RsaSha256;
            return jwk;
        }
    }

    public string CreateAccessToken(string issuer, MockUser user, string clientId, string scope, string baseUrl, TimeSpan lifetime) =>
        Create(issuer, AccessTokenAudience, lifetime, new Dictionary<string, object>
        {
            ["sub"] = user.Email,
            ["uid"] = user.Id,
            ["cid"] = clientId,
            ["scp"] = scope.Split(' ', StringSplitOptions.RemoveEmptyEntries),
            // The package GETs this URL; the User Management API host and user id are parsed from it.
            ["instance_permissions"] = $"{baseUrl}/api/users/{Uri.EscapeDataString(user.Id)}/instancepermissions",
        });

    public string CreateIdToken(string issuer, MockUser user, string clientId, string? nonce, string accessToken, TimeSpan lifetime)
    {
        var claims = new Dictionary<string, object>
        {
            ["sub"] = user.Id,
            ["at_hash"] = AtHash(accessToken),
            ["auth_time"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
        };
        foreach (var (type, value) in ProfileClaims(user))
        {
            claims[type] = value;
        }
        if (!string.IsNullOrEmpty(nonce))
        {
            claims["nonce"] = nonce;
        }
        return Create(issuer, clientId, lifetime, claims);
    }

    /// <summary>Claims shared by the ID token and the userinfo response.</summary>
    public static IEnumerable<(string Type, string Value)> ProfileClaims(MockUser user)
    {
        yield return ("preferred_username", user.Email);
        yield return ("email", user.Email);
        yield return ("name", user.DisplayName);
        if (user.FirstName.Length > 0) yield return ("given_name", user.FirstName);
        if (user.LastName.Length > 0) yield return ("family_name", user.LastName);
    }

    /// <summary>Validates a token this mock issued. <paramref name="validateLifetime"/> is off for id_token_hint at logout.</summary>
    public async Task<ClaimsIdentity?> ValidateAsync(string token, string issuer, string audience, bool validateLifetime = true)
    {
        var result = await _handler.ValidateTokenAsync(token, new TokenValidationParameters
        {
            ValidIssuer = issuer,
            ValidAudience = audience,
            IssuerSigningKey = _key,
            ValidateLifetime = validateLifetime,
            ClockSkew = TimeSpan.FromSeconds(30),
        });
        return result.IsValid ? result.ClaimsIdentity : null;
    }

    private string Create(string issuer, string audience, TimeSpan lifetime, Dictionary<string, object> claims)
    {
        var now = DateTime.UtcNow;
        return _handler.CreateToken(new SecurityTokenDescriptor
        {
            Issuer = issuer,
            Audience = audience,
            IssuedAt = now,
            NotBefore = now,
            Expires = now.Add(lifetime),
            Claims = claims,
            SigningCredentials = _credentials,
        });
    }

    private static RSA LoadOrCreateKey(string path)
    {
        if (!File.Exists(path))
        {
            // Write to a temp file and move it into place, so two instances starting together
            // (parallel tests) never read a half-written key: the loser of the move reads the winner's.
            using var created = RSA.Create(2048);
            Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
            var temp = $"{path}.{Guid.NewGuid():N}.tmp";
            File.WriteAllText(temp, created.ExportPkcs8PrivateKeyPem());
            try
            {
                File.Move(temp, path, overwrite: false);
            }
            catch (IOException) when (File.Exists(path))
            {
                File.Delete(temp);
            }
        }
        var rsa = RSA.Create();
        rsa.ImportFromPem(File.ReadAllText(path));
        return rsa;
    }

    // OIDC Core 3.1.3.6: base64url of the left half of SHA-256 over the access token.
    private static string AtHash(string accessToken)
    {
        var hash = SHA256.HashData(Encoding.ASCII.GetBytes(accessToken));
        return Base64UrlEncoder.Encode(hash, 0, hash.Length / 2);
    }
}
