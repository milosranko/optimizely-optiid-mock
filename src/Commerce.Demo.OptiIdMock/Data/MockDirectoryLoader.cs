using System.Text.Json;
using Json.Schema;

namespace Commerce.Demo.OptiIdMock.Data;

public sealed record MockDirectoryLoadResult(MockDirectory? Directory, IReadOnlyList<string> Errors)
{
    public bool IsValid => Directory is not null && Errors.Count == 0;
}

/// <summary>
/// Reads <c>optiid-mock.json</c>, validates it against <c>optiid-mock.schema.json</c> (JSON Schema 2020-12)
/// and then checks what a schema can't: unique ids and emails, and that every group and instance
/// reference resolves. Errors name the JSON path so the file can be fixed without guessing.
/// </summary>
public static class MockDirectoryLoader
{
    private static readonly JsonSerializerOptions SerializerOptions = new(JsonSerializerDefaults.Web)
    {
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
    };

    public static MockDirectoryLoadResult LoadFile(string dataPath, string schemaPath)
    {
        if (!File.Exists(dataPath))
        {
            return Fail($"Data file not found: {dataPath}");
        }
        if (!File.Exists(schemaPath))
        {
            return Fail($"Schema file not found: {schemaPath}");
        }
        return Load(File.ReadAllText(dataPath), File.ReadAllText(schemaPath));
    }

    public static MockDirectoryLoadResult Load(string dataJson, string schemaJson)
    {
        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(dataJson, new JsonDocumentOptions
            {
                CommentHandling = JsonCommentHandling.Skip,
                AllowTrailingCommas = true,
            });
        }
        catch (JsonException ex)
        {
            return Fail($"Data file is not valid JSON (line {ex.LineNumber + 1}, position {ex.BytePositionInLine + 1}): {ex.Message}");
        }

        using var _ = document;
        var data = document.RootElement;
        // A registry per load: the schema's $id would otherwise be registered globally, and loading twice
        // (tests, or a re-load) throws "Overwriting registered schemas is not permitted".
        var schema = JsonSchema.FromText(schemaJson, new BuildOptions { SchemaRegistry = new SchemaRegistry() });
        var evaluation = schema.Evaluate(data, new EvaluationOptions
        {
            OutputFormat = OutputFormat.List,
            RequireFormatValidation = true,
        });
        if (!evaluation.IsValid)
        {
            var failures = (evaluation.Details ?? [])
                .Where(d => d.Errors is { Count: > 0 })
                .SelectMany(d => d.Errors!.Select(e => (Path: Path(d.InstanceLocation.ToString()), Message: e.Value)))
                .Distinct()
                .ToList();
            // Keep only the most specific errors: a parent's "some items/properties did not match" repeats its children.
            var schemaErrors = failures
                .Where(f => !failures.Any(o => o.Path.Length > f.Path.Length && IsChildPath(o.Path, f.Path)))
                .Select(f => $"{f.Path}: {f.Message}")
                .ToList();
            return new MockDirectoryLoadResult(null, schemaErrors.Count > 0 ? schemaErrors : ["Data file does not match the schema."]);
        }

        var directory = data.Deserialize<MockDirectory>(SerializerOptions)!;
        var errors = CheckReferences(directory);
        return new MockDirectoryLoadResult(errors.Count == 0 ? directory : null, errors);
    }

    private static List<string> CheckReferences(MockDirectory d)
    {
        var errors = new List<string>();

        AddDuplicates(errors, d.Instances.Select((x, i) => (x.Id, $"$.instances[{i}].id")), "instance id");
        AddDuplicates(errors, d.Groups.Select((x, i) => (x.Id, $"$.groups[{i}].id")), "group id");
        AddDuplicates(errors, d.Users.Select((x, i) => (x.Id, $"$.users[{i}].id")), "user id");
        AddDuplicates(errors, d.Users.Select((x, i) => (x.Email, $"$.users[{i}].email")), "user email");

        for (var g = 0; g < d.Groups.Count; g++)
        {
            for (var p = 0; p < d.Groups[g].InstancePermissions.Count; p++)
            {
                var instanceId = d.Groups[g].InstancePermissions[p].InstanceId;
                if (d.FindInstance(instanceId) is null)
                {
                    errors.Add($"$.groups[{g}].instancePermissions[{p}].instanceId: unknown instance '{instanceId}'.");
                }
            }
        }

        for (var u = 0; u < d.Users.Count; u++)
        {
            for (var g = 0; g < d.Users[u].Groups.Count; g++)
            {
                var groupId = d.Users[u].Groups[g];
                if (d.FindGroup(groupId) is null)
                {
                    errors.Add($"$.users[{u}].groups[{g}]: unknown group '{groupId}'.");
                }
            }
        }

        return errors;
    }

    private static void AddDuplicates(List<string> errors, IEnumerable<(string Value, string Path)> items, string what)
    {
        foreach (var duplicate in items
                     .GroupBy(x => x.Value, StringComparer.OrdinalIgnoreCase)
                     .Where(g => g.Count() > 1))
        {
            errors.Add($"{string.Join(", ", duplicate.Select(x => x.Path))}: duplicate {what} '{duplicate.Key}'.");
        }
    }

    // JSON Pointer ("/users/0/email") → JSONPath-like ("$.users[0].email") to match the reference errors.
    private static string Path(string pointer) =>
        "$" + string.Concat(pointer.Split('/', StringSplitOptions.RemoveEmptyEntries)
            .Select(s => int.TryParse(s, out _) ? $"[{s}]" : $".{s}"));

    private static bool IsChildPath(string path, string parent) =>
        path.StartsWith(parent, StringComparison.Ordinal) && path[parent.Length] is '.' or '[';

    private static MockDirectoryLoadResult Fail(string error) => new(null, [error]);
}
