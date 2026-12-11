using System.Collections;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Reflection;
using Microsoft.AspNetCore.Mvc.Testing;

namespace Commerce.Demo.OptiIdMock.Tests;

/// <summary>
/// Contract tests: responses are read with the package's own internal DTO types
/// (EPiServer.OptimizelyIdentity 13.6.0) and the way the package reads them (ReadFromJsonAsync, web defaults),
/// so a shape the package can't bind fails here rather than in the browser.
/// </summary>
[TestClass]
public sealed class UserManagementEndpointsTests
{
    private const string Package = "EPiServer.OptimizelyIdentity";
    private static WebApplicationFactory<Program> _factory = null!;

    [ClassInitialize]
    public static void ClassInitialize(TestContext _) => _factory = new WebApplicationFactory<Program>();

    [ClassCleanup]
    public static void ClassCleanup() => _factory.Dispose();

    private static Type PackageType(string name) =>
        Type.GetType($"{name}, {Package}", throwOnError: true)!;

    private static object? Prop(object target, string name) =>
        target.GetType().GetProperty(name, BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(target);

    private static IEnumerable<object> Items(object target, string name) => ((IEnumerable)Prop(target, name)!).Cast<object>();

    private static async Task<(OidcClient Client, string UserId)> SignedInAsync(string userId)
    {
        var client = new OidcClient(_factory);
        var tokens = await client.SignInAsync(userId);
        client.Http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", tokens["access_token"]!.GetValue<string>());
        return (client, userId);
    }

    private static async Task<object> GetAsAsync(OidcClient client, string url, string packageType)
    {
        var response = await client.Http.GetAsync(url);
        Assert.AreEqual(HttpStatusCode.OK, response.StatusCode, await response.Content.ReadAsStringAsync());
        return (await response.Content.ReadFromJsonAsync(PackageType(packageType)))!;
    }

    [TestMethod]
    public async Task InstancePermissions_BindToHandleInstancePermissionsModel_WithUnionOfRoles()
    {
        var (client, userId) = await SignedInAsync("u-super-admin");

        var collection = await GetAsAsync(client, $"/api/users/{userId}/instancepermissions?size=200",
            "EPiServer.OptimizelyIdentity.Internal.HandleInstancePermissions+InstancePermissionsCollection");

        var items = Items(collection, "Items").ToList();
        // One item per instance: the package uses the first item whose InstanceId matches.
        var cms = items.Single(i => (string)Prop(i, "InstanceId")! == "cms-local");
        CollectionAssert.AreEquivalent(
            new[] { "Content Editors", "Content Admins", "Commerce Admins" },
            Items(cms, "Roles").Select(r => (string)Prop(r, "Name")!).ToArray());
        Assert.AreEqual("org-commerce-demo", Prop(cms, "OrganizationId"));

        // Super Admin detection: same organization, ProductName "Admin Center", role "Super Admin".
        var adminCenter = items.Single(i => (string)Prop(i, "ProductName")! == "Admin Center");
        Assert.AreEqual("org-commerce-demo", Prop(adminCenter, "OrganizationId"));
        Assert.AreEqual("Super Admin", Prop(Items(adminCenter, "Roles").Single(), "Name"));
    }

    [TestMethod]
    public async Task InstancePermissions_UserWithoutAccess_GetsNoItems()
    {
        var (client, userId) = await SignedInAsync("u-no-access");

        var collection = await GetAsAsync(client, $"/api/users/{userId}/instancepermissions",
            "EPiServer.OptimizelyIdentity.Internal.HandleInstancePermissions+InstancePermissionsCollection");

        Assert.IsFalse(Items(collection, "Items").Any());
    }

    [TestMethod]
    public async Task InstancePermissions_OfAnotherUser_IsForbidden()
    {
        var (client, _) = await SignedInAsync("u-editor");

        var response = await client.Http.GetAsync("/api/users/u-super-admin/instancepermissions");

        Assert.AreEqual(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [TestMethod]
    [DataRow("/api/users/u-editor/instancepermissions")]
    [DataRow("/api/usergroups")]
    [DataRow("/api/users")]
    public async Task Api_WithoutToken_IsUnauthorized(string url)
    {
        var response = await new OidcClient(_factory).Http.GetAsync(url);

        Assert.AreEqual(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [TestMethod]
    public async Task Api_WithIdTokenInsteadOfAccessToken_IsUnauthorized()
    {
        var client = new OidcClient(_factory);
        var tokens = await client.SignInAsync("u-editor");
        client.Http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", tokens["id_token"]!.GetValue<string>());

        var response = await client.Http.GetAsync("/api/users/u-editor/instancepermissions");

        Assert.AreEqual(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [TestMethod]
    public async Task UserGroups_OwnGroups_AllowedForAnyUser()
    {
        // UserManagementApiClient.GetOrganizationIdAsync: users={self}&instanceIds={instance}.
        var (client, userId) = await SignedInAsync("u-editor");

        var response = await GetAsAsync(client, $"/api/usergroups?users={userId}&size=100&offset=0&instanceIds=cms-local&excludeTeams=false",
            "EPiServer.OptimizelyIdentity.Synchronization.UserGroupsResponse");

        var group = Items(response, "Items").Single();
        Assert.AreEqual("grp-editors", Prop(group, "Id"));
        Assert.AreEqual("org-commerce-demo", Prop(group, "OrganizationId"));
        Assert.AreEqual(1, Prop(response, "TotalItemCount"));
    }

    [TestMethod]
    public async Task UserGroups_AllGroups_RequireSuperAdmin()
    {
        var (client, _) = await SignedInAsync("u-content-admin");

        var response = await client.Http.GetAsync("/api/usergroups?organizationId=org-commerce-demo&instanceIds=cms-local");

        Assert.AreEqual(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [TestMethod]
    public async Task UserGroups_ForInstance_BindToPackageModel_WithRoles()
    {
        // UserManagementApiClient.GetInstanceRolesByGroupAsync: organizationId + instanceIds, no users filter.
        var (client, _) = await SignedInAsync("u-super-admin");

        var response = await GetAsAsync(client, "/api/usergroups?size=100&offset=0&organizationId=org-commerce-demo&instanceIds=cms-local&excludeTeams=false",
            "EPiServer.OptimizelyIdentity.Synchronization.UserGroupsResponse");

        var groups = Items(response, "Items").ToDictionary(g => (string)Prop(g, "Id")!);
        CollectionAssert.AreEquivalent(new[] { "grp-editors", "grp-content-admins", "grp-commerce-admins" }, groups.Keys.ToArray());
        var permission = Items(groups["grp-content-admins"], "InstancePermissions").Single();
        Assert.AreEqual("cms-local", Prop(permission, "InstanceId"));
        CollectionAssert.AreEquivalent(new[] { "Content Editors", "Content Admins" },
            Items(permission, "Roles").Select(r => (string)Prop(r, "Name")!).ToArray());
    }

    [TestMethod]
    public async Task UserGroups_OtherOrganization_IsEmpty()
    {
        var (client, _) = await SignedInAsync("u-super-admin");

        var response = await GetAsAsync(client, "/api/usergroups?organizationId=org-other",
            "EPiServer.OptimizelyIdentity.Synchronization.UserGroupsResponse");

        Assert.AreEqual(0, Prop(response, "TotalItemCount"));
    }

    [TestMethod]
    public async Task Users_BindToPackageModel_AndPage()
    {
        var (client, _) = await SignedInAsync("u-super-admin");

        var first = await GetAsAsync(client, "/api/users?organizationId=org-commerce-demo&size=2&offset=0",
            "EPiServer.OptimizelyIdentity.Synchronization.UsersResponse");
        var last = await GetAsAsync(client, "/api/users?organizationId=org-commerce-demo&size=2&offset=4",
            "EPiServer.OptimizelyIdentity.Synchronization.UsersResponse");

        Assert.AreEqual(5, Prop(first, "TotalItemCount"));
        var users = Items(first, "Items").ToList();
        Assert.HasCount(2, users);
        Assert.AreEqual("editor@commerce-demo.local", Prop(users[0], "Email"));
        Assert.AreEqual("Eva", Prop(users[0], "FirstName"));
        CollectionAssert.AreEqual(new[] { "grp-editors" }, ((IEnumerable<string>)Prop(users[0], "UserGroupIds")!).ToArray());
        Assert.AreEqual("no.access@commerce-demo.local", Prop(Items(last, "Items").Single(), "Email"));
    }

    [TestMethod]
    public async Task Users_RequireSuperAdmin_AndValidPaging()
    {
        var (editor, _) = await SignedInAsync("u-editor");
        Assert.AreEqual(HttpStatusCode.Forbidden, (await editor.Http.GetAsync("/api/users")).StatusCode);

        var (admin, _) = await SignedInAsync("u-super-admin");
        Assert.AreEqual(HttpStatusCode.BadRequest, (await admin.Http.GetAsync("/api/users?size=0")).StatusCode);
        Assert.AreEqual(HttpStatusCode.BadRequest, (await admin.Http.GetAsync("/api/users?offset=-1")).StatusCode);
    }
}
