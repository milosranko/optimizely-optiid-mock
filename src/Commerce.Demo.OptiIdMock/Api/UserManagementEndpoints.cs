using System.Security.Claims;
using System.Text.Json;
using Commerce.Demo.OptiIdMock.Data;
using Commerce.Demo.OptiIdMock.Oidc;

namespace Commerce.Demo.OptiIdMock.Api;

/// <summary>
/// The Opti ID User Management API calls made by <c>EPiServer.OptimizelyIdentity</c> 13.6.0:
/// instance permissions at sign-in (<c>HandleInstancePermissions</c>), and user groups and users for
/// Admin → User Synchronization (<c>UserGroupsReader</c>, <c>UserManagementApiClient</c>). Response
/// shapes follow the package's DTOs (ADR-011). Every call needs a Bearer access token from this mock.
/// </summary>
public static class UserManagementEndpoints
{
    private const int MaxPageSize = 200;
    private const string SuperAdminRole = "Super Admin";
    private static readonly DateTime Timestamp = new(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);

    // HandleInstancePermissions binds PascalCase names ([JsonPropertyName("InstanceId")] etc.).
    private static readonly JsonSerializerOptions PascalCase = new() { PropertyNamingPolicy = null };

    public static IEndpointRouteBuilder MapUserManagementEndpoints(this IEndpointRouteBuilder app)
    {
        var api = app.MapGroup("/api");
        api.MapGet("/users/{userId}/instancepermissions", InstancePermissions);
        api.MapGet("/usergroups", UserGroups);
        api.MapGet("/users", Users);
        return app;
    }

    /// <summary>
    /// One item per instance with the union of the user's roles on it: the package takes the first item
    /// whose InstanceId matches, so one item per group would drop roles.
    /// </summary>
    private static async Task<IResult> InstancePermissions(string userId, HttpRequest request, MockDirectory directory, TokenService tokens, ILogger<MockDirectory> log)
    {
        if (await CallerAsync(request, directory, tokens) is not { } caller)
        {
            log.LogWarning("Instance permissions rejected: missing or invalid access token");
            return Results.Unauthorized();
        }
        if (!string.Equals(caller.Id, userId, StringComparison.OrdinalIgnoreCase))
        {
            log.LogWarning("Instance permissions of user {UserId} refused to caller {CallerId}", userId, caller.Id);
            return Forbidden();
        }

        var items = directory.GetInstanceAccess(caller).Select(access =>
        {
            var groups = caller.Groups.Select(directory.FindGroup).OfType<MockGroup>()
                .Where(g => g.InstancePermissions.Any(p => string.Equals(p.InstanceId, access.Instance.Id, StringComparison.OrdinalIgnoreCase)))
                .ToList();
            return new
            {
                InstanceId = access.Instance.Id,
                InstanceName = access.Instance.Name,
                InstanceNickname = access.Instance.Name,
                access.Instance.NavigationUrl,
                access.Instance.Region,
                GroupName = string.Join(", ", groups.Select(g => g.Name)),
                GroupId = groups.FirstOrDefault()?.Id ?? "",
                ProductId = Slug(access.Instance.ProductName),
                access.Instance.ProductName,
                access.Instance.ProductType,
                IsHomeOrganization = true,
                OrganizationName = directory.Organization.Name,
                OrganizationId = directory.Organization.Id,
                Roles = access.Roles.Select(r => new { Id = Slug(r), Name = r }),
            };
        }).ToList();

        log.LogInformation("Instance permissions served for user {UserId}: {Count} instances", caller.Id, items.Count);
        return Results.Json(new { items }, PascalCase);
    }

    private static async Task<IResult> UserGroups(HttpRequest request, MockDirectory directory, TokenService tokens, ILogger<MockDirectory> log)
    {
        var (caller, error) = await AuthorizeListingAsync(request, directory, tokens, log, allowOwnGroups: true);
        if (error is not null)
        {
            return error;
        }

        var query = request.Query;
        IEnumerable<MockGroup> groups = directory.Groups;
        if (query["users"].ToString() is { Length: > 0 } userFilter)
        {
            var user = directory.FindUser(userFilter);
            groups = groups.Where(g => user?.Groups.Contains(g.Id, StringComparer.OrdinalIgnoreCase) == true);
        }
        if (query["instanceIds"].ToString() is { Length: > 0 } instanceFilter)
        {
            groups = groups.Where(g => g.InstancePermissions.Any(p => string.Equals(p.InstanceId, instanceFilter, StringComparison.OrdinalIgnoreCase)));
        }
        if (!MatchesOrganization(query, directory))
        {
            groups = [];
        }

        var all = groups.ToList();
        var page = all.Skip(Offset(request)).Take(Size(request)).Select(g => new
        {
            created = Timestamp,
            description = g.Description,
            groupOwner = "",
            groupType = "UserGroup",
            id = g.Id,
            instancePermissions = g.InstancePermissions.Select(p => new
            {
                instanceId = p.InstanceId,
                roles = p.Roles.Select(r => new { attributes = Array.Empty<object>(), id = Slug(r), name = r, properties = Array.Empty<object>() }),
            }),
            links = Array.Empty<object>(),
            modified = Timestamp,
            name = g.Name,
            organizationId = directory.Organization.Id,
            properties = Array.Empty<object>(),
            userCount = directory.Users.Count(u => u.Groups.Contains(g.Id, StringComparer.OrdinalIgnoreCase)),
        }).ToList();

        log.LogInformation("User groups served to {CallerId}: {Count} of {Total}", caller!.Id, page.Count, all.Count);
        return Results.Json(new { items = page, links = Array.Empty<object>(), totalItemCount = all.Count });
    }

    private static async Task<IResult> Users(HttpRequest request, MockDirectory directory, TokenService tokens, ILogger<MockDirectory> log)
    {
        var (caller, error) = await AuthorizeListingAsync(request, directory, tokens, log, allowOwnGroups: false);
        if (error is not null)
        {
            return error;
        }

        var all = MatchesOrganization(request.Query, directory) ? directory.Users : [];
        var page = all.Skip(Offset(request)).Take(Size(request)).Select(u => new
        {
            firstName = u.FirstName,
            lastName = u.LastName,
            email = u.Email,
            userGroupIds = u.Groups,
        }).ToList();

        log.LogInformation("Users served to {CallerId}: {Count} of {Total}", caller!.Id, page.Count, all.Count);
        return Results.Json(new { totalItemCount = all.Count, items = page });
    }

    /// <summary>
    /// Listing the organization needs a Super Admin in Admin Center, as user sync does. A user may read
    /// their own groups (<c>users={self}</c>), which the package does to find the organization.
    /// </summary>
    private static async Task<(MockUser? Caller, IResult? Error)> AuthorizeListingAsync(
        HttpRequest request, MockDirectory directory, TokenService tokens, ILogger log, bool allowOwnGroups)
    {
        if (await CallerAsync(request, directory, tokens) is not { } caller)
        {
            log.LogWarning("{Path} rejected: missing or invalid access token", request.Path.Value);
            return (null, Results.Unauthorized());
        }
        if (!IsPaging(request.Query["size"], 1, MaxPageSize) || !IsPaging(request.Query["offset"], 0, int.MaxValue))
        {
            return (caller, Results.BadRequest(new { error = $"size must be 1-{MaxPageSize} and offset 0 or more." }));
        }
        var ownGroups = allowOwnGroups && string.Equals(request.Query["users"].ToString(), caller.Id, StringComparison.OrdinalIgnoreCase);
        if (!ownGroups && !IsSuperAdmin(caller, directory))
        {
            log.LogWarning("{Path} refused to {CallerId}: not a Super Admin in Admin Center", request.Path.Value, caller.Id);
            return (caller, Forbidden());
        }
        return (caller, null);
    }

    private static bool IsSuperAdmin(MockUser user, MockDirectory directory) =>
        directory.GetInstanceAccess(user).Any(a =>
            string.Equals(a.Instance.ProductName, MockInstance.AdminCenterProductName, StringComparison.OrdinalIgnoreCase) &&
            a.Roles.Contains(SuperAdminRole, StringComparer.OrdinalIgnoreCase));

    private static async Task<MockUser?> CallerAsync(HttpRequest request, MockDirectory directory, TokenService tokens) =>
        await OidcEndpoints.ValidateBearerAsync(request, tokens) is { } identity && identity.FindFirst("uid")?.Value is { } uid
            ? directory.FindUser(uid)
            : null;

    private static bool MatchesOrganization(IQueryCollection query, MockDirectory directory) =>
        query["organizationId"].ToString() is not { Length: > 0 } org ||
        string.Equals(org, directory.Organization.Id, StringComparison.OrdinalIgnoreCase);

    private static bool IsPaging(string? value, int min, int max) =>
        string.IsNullOrEmpty(value) || (int.TryParse(value, out var n) && n >= min && n <= max);

    private static int Size(HttpRequest request) => int.TryParse(request.Query["size"], out var n) ? n : 100;

    private static int Offset(HttpRequest request) => int.TryParse(request.Query["offset"], out var n) ? n : 0;

    // Results.Forbid() would need an authentication scheme; the mock validates tokens itself.
    private static IResult Forbidden() => Results.Json(new { error = "forbidden" }, statusCode: StatusCodes.Status403Forbidden);

    private static string Slug(string value) => value.ToLowerInvariant().Replace(' ', '-');
}
