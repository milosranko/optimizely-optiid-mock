using Commerce.Demo.OptiIdMock.Api;
using Commerce.Demo.OptiIdMock.Data;
using Commerce.Demo.OptiIdMock.Oidc;

var builder = WebApplication.CreateBuilder(args);

// Data file path: OptiIdMock:DataFile (relative to the content root), so each developer can point at their own file.
var dataFile = ResolvePath(builder.Configuration["OptiIdMock:DataFile"] ?? "optiid-mock.json");
var schemaFile = ResolvePath("optiid-mock.schema.json");

var load = MockDirectoryLoader.LoadFile(dataFile, schemaFile);
using (var loggerFactory = LoggerFactory.Create(l => l.AddConsole()))
{
    var startupLog = loggerFactory.CreateLogger("Commerce.Demo.OptiIdMock.Startup");
    if (!load.IsValid)
    {
        startupLog.LogError("Opti ID mock data file {DataFile} is invalid ({ErrorCount} errors):{NewLine}{Errors}",
            dataFile, load.Errors.Count, Environment.NewLine, string.Join(Environment.NewLine, load.Errors));
        return 1;
    }
    startupLog.LogInformation("Opti ID mock loaded {DataFile}: {Users} users, {Groups} groups, {Instances} instances",
        dataFile, load.Directory!.Users.Count, load.Directory.Groups.Count, load.Directory.Instances.Count);
}

builder.Services
    .AddSingleton(load.Directory!)
    .AddSingleton(TimeProvider.System)
    // Local-only key, gitignored (App_Data/); kept across restarts so the site's cached JWKS stays valid.
    .AddSingleton(new TokenService(ResolvePath(builder.Configuration["OptiIdMock:SigningKeyFile"] ?? "App_Data/signing-key.pem")))
    .AddSingleton<GrantStore>()
    // Cookies are shared across ports on localhost: give the mock's own cookie a name the site doesn't use.
    .AddAntiforgery(o => o.Cookie.Name = "optiid-mock-antiforgery");

var app = builder.Build();

app.MapOidcEndpoints();
app.MapUserManagementEndpoints();

app.MapGet("/", (MockDirectory d) => Results.Text(
    $"Opti ID mock for {d.Organization.Name}: {d.Users.Count} users, {d.Groups.Count} groups. " +
    "Not a real identity provider; local development only."));

app.Run();
return 0;

string ResolvePath(string path) =>
    Path.IsPathRooted(path) ? path : Path.Combine(builder.Environment.ContentRootPath, path);

/// <summary>Entry point type, public for WebApplicationFactory in Commerce.Demo.Tests.</summary>
public partial class Program;
