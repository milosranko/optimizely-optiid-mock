using Commerce.Demo.OptiIdMock.Data;

namespace Commerce.Demo.OptiIdMock.Tests;

[TestClass]
public sealed class MockDirectoryTests
{
    private static readonly MockDirectory Sample = MockDirectoryLoader.LoadFile(
        Path.Combine(AppContext.BaseDirectory, "optiid-mock.json"),
        Path.Combine(AppContext.BaseDirectory, "optiid-mock.schema.json")).Directory!;

    private static IReadOnlyList<string> RolesOn(string userId, string instanceId) =>
        Sample.GetInstanceAccess(Sample.FindUser(userId)!)
            .SingleOrDefault(a => a.Instance.Id == instanceId)?.Roles ?? [];

    [TestMethod]
    public void GetInstanceAccess_Editor_HasOnlyContentEditorsOnCms()
    {
        var access = Sample.GetInstanceAccess(Sample.FindUser("u-editor")!);

        Assert.AreEqual("cms-local", access.Single().Instance.Id);
        CollectionAssert.AreEqual(new[] { "Content Editors" }, access.Single().Roles.ToArray());
    }

    [TestMethod]
    public void GetInstanceAccess_UserInSeveralGroups_GetsUnionWithoutDuplicates()
    {
        // grp-content-admins (Content Editors, Content Admins) + grp-commerce-admins (Commerce Admins)
        CollectionAssert.AreEqual(
            new[] { "Commerce Admins", "Content Admins", "Content Editors" },
            RolesOn("u-super-admin", "cms-local").ToArray());
    }

    [TestMethod]
    public void GetInstanceAccess_SuperAdmin_HasSuperAdminOnAdminCenter()
    {
        var adminCenter = Sample.GetInstanceAccess(Sample.FindUser("u-super-admin")!)
            .Single(a => a.Instance.ProductName == MockInstance.AdminCenterProductName);

        CollectionAssert.AreEqual(new[] { "Super Admin" }, adminCenter.Roles.ToArray());
    }

    [TestMethod]
    public void GetInstanceAccess_UserWithoutPermissions_HasNoAccess()
    {
        Assert.IsEmpty(Sample.GetInstanceAccess(Sample.FindUser("u-no-access")!));
    }

    [TestMethod]
    public void FindUser_IsCaseInsensitive()
    {
        Assert.AreEqual("u-editor", Sample.FindUser("U-EDITOR")?.Id);
        Assert.IsNull(Sample.FindUser("u-missing"));
    }

    [TestMethod]
    public void DisplayName_FallsBackToEmail()
    {
        Assert.AreEqual("Eva Editor", Sample.FindUser("u-editor")!.DisplayName);
        Assert.AreEqual("x@y.local", new MockUser { Id = "x", Email = "x@y.local" }.DisplayName);
    }
}
