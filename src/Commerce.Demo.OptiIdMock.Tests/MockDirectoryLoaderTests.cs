using System.Text.Json.Nodes;
using Commerce.Demo.OptiIdMock.Data;

namespace Commerce.Demo.OptiIdMock.Tests;

[TestClass]
public sealed class MockDirectoryLoaderTests
{
    // Copied to the test output from the mock project (CopyToOutputDirectory).
    private static readonly string SampleJson = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "optiid-mock.json"));
    private static readonly string SchemaJson = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "optiid-mock.schema.json"));

    private static MockDirectoryLoadResult LoadModified(Action<JsonObject> change)
    {
        var data = JsonNode.Parse(SampleJson)!.AsObject();
        change(data);
        return MockDirectoryLoader.Load(data.ToJsonString(), SchemaJson);
    }

    private static JsonObject User(JsonObject data, int index) => data["users"]![index]!.AsObject();

    [TestMethod]
    public void Load_Sample_IsValid()
    {
        var result = MockDirectoryLoader.Load(SampleJson, SchemaJson);

        Assert.IsTrue(result.IsValid, string.Join(Environment.NewLine, result.Errors));
        Assert.HasCount(5, result.Directory!.Users);
        Assert.AreEqual("commerce-demo-local", result.Directory.Client.ClientId);
        Assert.AreEqual(3600, result.Directory.TokenLifetimeSeconds);
    }

    [TestMethod]
    public void LoadFile_MissingFile_ReportsPath()
    {
        var result = MockDirectoryLoader.LoadFile("does-not-exist.json", "schema.json");

        Assert.IsFalse(result.IsValid);
        StringAssert.Contains(result.Errors.Single(), "does-not-exist.json");
    }

    [TestMethod]
    public void Load_InvalidJson_ReportsLine()
    {
        var result = MockDirectoryLoader.Load("{ \"client\": ", SchemaJson);

        Assert.IsFalse(result.IsValid);
        StringAssert.Contains(result.Errors.Single(), "not valid JSON");
    }

    [TestMethod]
    public void Load_InvalidEmail_ReportsOnlyTheLeafError()
    {
        var result = LoadModified(d => User(d, 4)["email"] = "not-an-email");

        Assert.IsFalse(result.IsValid);
        Assert.AreEqual("$.users[4].email: Value does not match format \"email\"", result.Errors.Single());
    }

    [TestMethod]
    public void Load_MissingClient_ReportsRequiredProperty()
    {
        var result = LoadModified(d => d.Remove("client"));

        Assert.IsFalse(result.IsValid);
        StringAssert.Contains(result.Errors.Single(), "client");
    }

    [TestMethod]
    public void Load_UnknownProperty_IsRejected()
    {
        var result = LoadModified(d => User(d, 0)["role"] = "Content Admins");

        Assert.IsFalse(result.IsValid);
        StringAssert.StartsWith(result.Errors.Single(), "$.users[0]");
    }

    [TestMethod]
    public void Load_IdWithSlash_IsRejected()
    {
        var result = LoadModified(d => User(d, 0)["id"] = "a/b");

        Assert.IsFalse(result.IsValid);
        StringAssert.StartsWith(result.Errors.Single(), "$.users[0].id");
    }

    [TestMethod]
    public void Load_TokenLifetimeTooShortToRefresh_IsRejected()
    {
        var result = LoadModified(d => d["tokenLifetimeSeconds"] = 60);

        Assert.IsFalse(result.IsValid);
        StringAssert.StartsWith(result.Errors.Single(), "$.tokenLifetimeSeconds");
    }

    [TestMethod]
    public void Load_UnknownGroupReference_IsReported()
    {
        var result = LoadModified(d => User(d, 0)["groups"] = new JsonArray("grp-nope"));

        Assert.IsFalse(result.IsValid);
        Assert.AreEqual("$.users[0].groups[0]: unknown group 'grp-nope'.", result.Errors.Single());
    }

    [TestMethod]
    public void Load_UnknownInstanceReference_IsReported()
    {
        var result = LoadModified(d => d["groups"]![0]!["instancePermissions"]![0]!["instanceId"] = "cms-other");

        Assert.IsFalse(result.IsValid);
        Assert.AreEqual("$.groups[0].instancePermissions[0].instanceId: unknown instance 'cms-other'.", result.Errors.Single());
    }

    [TestMethod]
    public void Load_DuplicateEmailIgnoringCase_IsReported()
    {
        var result = LoadModified(d => User(d, 1)["email"] = "EDITOR@commerce-demo.local");

        Assert.IsFalse(result.IsValid);
        StringAssert.Contains(result.Errors.Single(), "duplicate user email");
        StringAssert.Contains(result.Errors.Single(), "$.users[0].email, $.users[1].email");
    }

    [TestMethod]
    public void Load_DuplicateGroupId_IsReported()
    {
        var result = LoadModified(d => d["groups"]![1]!["id"] = "grp-editors");

        // Users still pointing at the renamed group are reported too.
        Assert.IsFalse(result.IsValid);
        Assert.IsTrue(result.Errors.Any(e => e.Contains("duplicate group id 'grp-editors'")), string.Join(Environment.NewLine, result.Errors));
        Assert.IsTrue(result.Errors.Any(e => e.Contains("unknown group 'grp-content-admins'")));
    }
}
