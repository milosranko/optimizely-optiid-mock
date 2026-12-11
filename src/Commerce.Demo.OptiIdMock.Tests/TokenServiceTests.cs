using Commerce.Demo.OptiIdMock.Data;
using Commerce.Demo.OptiIdMock.Oidc;

namespace Commerce.Demo.OptiIdMock.Tests;

[TestClass]
public sealed class TokenServiceTests
{
    private static readonly MockUser User = new() { Id = "u-1", Email = "u1@test.local" };

    [TestMethod]
    public async Task SigningKey_SurvivesRestart_SoCachedJwksStaysValid()
    {
        // Regression: a new key per start broke sign-in until the site re-fetched the JWKS (up to 5 minutes).
        var keyFile = Path.Combine(Path.GetTempPath(), $"optiid-mock-{Guid.NewGuid():N}", "signing-key.pem");
        try
        {
            var first = new TokenService(keyFile);
            var token = first.CreateIdToken("https://issuer", User, "client", "n", "access", TimeSpan.FromMinutes(5));

            var restarted = new TokenService(keyFile);

            Assert.AreEqual(first.PublicJwk.Kid, restarted.PublicJwk.Kid);
            Assert.IsNotNull(await restarted.ValidateAsync(token, "https://issuer", "client"));
        }
        finally
        {
            Directory.Delete(Path.GetDirectoryName(keyFile)!, recursive: true);
        }
    }

    [TestMethod]
    public async Task ValidateAsync_TokenFromAnotherKey_IsRejected()
    {
        var dir = Path.Combine(Path.GetTempPath(), $"optiid-mock-{Guid.NewGuid():N}");
        try
        {
            var token = new TokenService(Path.Combine(dir, "a.pem")).CreateIdToken("https://issuer", User, "client", null, "access", TimeSpan.FromMinutes(5));

            Assert.IsNull(await new TokenService(Path.Combine(dir, "b.pem")).ValidateAsync(token, "https://issuer", "client"));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [TestMethod]
    public void PublicJwk_HasNoPrivateParts()
    {
        var dir = Path.Combine(Path.GetTempPath(), $"optiid-mock-{Guid.NewGuid():N}");
        try
        {
            var jwk = new TokenService(Path.Combine(dir, "k.pem")).PublicJwk;

            Assert.IsFalse(jwk.HasPrivateKey);
            Assert.IsTrue(string.IsNullOrEmpty(jwk.D));
            Assert.AreEqual("RSA", jwk.Kty);
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }
}
