namespace Commerce.Demo.OptiIdMock.Data;

/// <summary>
/// The fake Opti ID tenant: OIDC client, organization, instances, groups and users, as read from
/// <c>optiid-mock.json</c>. Shapes mirror what Opti ID exposes through instance permissions and the
/// User Management API (see ADR-011).
/// </summary>
public sealed class MockDirectory
{
    public int TokenLifetimeSeconds { get; init; } = 3600;
    public required MockClient Client { get; init; }
    public required MockOrganization Organization { get; init; }
    public required IReadOnlyList<MockInstance> Instances { get; init; }
    public required IReadOnlyList<MockGroup> Groups { get; init; }
    public required IReadOnlyList<MockUser> Users { get; init; }

    public MockUser? FindUser(string id) =>
        Users.FirstOrDefault(u => string.Equals(u.Id, id, StringComparison.OrdinalIgnoreCase));

    public MockGroup? FindGroup(string id) =>
        Groups.FirstOrDefault(g => string.Equals(g.Id, id, StringComparison.OrdinalIgnoreCase));

    public MockInstance? FindInstance(string id) =>
        Instances.FirstOrDefault(i => string.Equals(i.Id, id, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// The instances a user can access and their roles on each: the union of the roles that the user's
    /// groups grant per instance. Same rule as the package's <c>UserSyncService.ResolveAccess</c>.
    /// Instances no group grants are left out, so a user without access gets an empty list.
    /// </summary>
    public IReadOnlyList<InstanceAccess> GetInstanceAccess(MockUser user)
    {
        var rolesByInstance = new Dictionary<string, SortedSet<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var group in user.Groups.Select(FindGroup).OfType<MockGroup>())
        {
            foreach (var permission in group.InstancePermissions)
            {
                if (!rolesByInstance.TryGetValue(permission.InstanceId, out var roles))
                {
                    rolesByInstance[permission.InstanceId] = roles = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
                }
                roles.UnionWith(permission.Roles);
            }
        }

        return Instances
            .Where(i => rolesByInstance.ContainsKey(i.Id))
            .Select(i => new InstanceAccess(i, [.. rolesByInstance[i.Id]]))
            .ToList();
    }
}

public sealed class MockClient
{
    public required string ClientId { get; init; }
    public required string ClientSecret { get; init; }
    public required IReadOnlyList<string> RedirectUris { get; init; }
    public IReadOnlyList<string> PostLogoutRedirectUris { get; init; } = [];
}

public sealed class MockOrganization
{
    public required string Id { get; init; }
    public required string Name { get; init; }
}

public sealed class MockInstance
{
    /// <summary>Opti ID product name that marks the organization's Admin Center (where Super Admin lives).</summary>
    public const string AdminCenterProductName = "Admin Center";

    public required string Id { get; init; }
    public required string Name { get; init; }
    public required string ProductName { get; init; }
    public string ProductType { get; init; } = "";
    public string Region { get; init; } = "";
    public string NavigationUrl { get; init; } = "";
}

public sealed class MockGroup
{
    public required string Id { get; init; }
    public required string Name { get; init; }
    public string Description { get; init; } = "";
    public IReadOnlyList<MockInstancePermission> InstancePermissions { get; init; } = [];
}

public sealed class MockInstancePermission
{
    public required string InstanceId { get; init; }
    public required IReadOnlyList<string> Roles { get; init; }
}

public sealed class MockUser
{
    public required string Id { get; init; }
    public required string Email { get; init; }
    public string FirstName { get; init; } = "";
    public string LastName { get; init; } = "";
    public IReadOnlyList<string> Groups { get; init; } = [];

    public string DisplayName => $"{FirstName} {LastName}".Trim() is { Length: > 0 } name ? name : Email;
}

public sealed record InstanceAccess(MockInstance Instance, IReadOnlyList<string> Roles);
