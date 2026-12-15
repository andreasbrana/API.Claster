using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;

namespace API.Claster.Examples;

// Esempi illustrativi dei corpi di errore, privi di dati diagnostici reali.
public static class SwaggerErrorExamples
{
    public static HttpValidationProblemDetails InvalidPayload() =>
        new(new Dictionary<string, string[]>
        {
            ["payload"] = new[] { "Payload is required." }
        })
        {
            Status = StatusCodes.Status400BadRequest,
            Title = "One or more validation errors occurred."
        };

    public static HttpValidationProblemDetails InvalidIdentifier() =>
        new(new Dictionary<string, string[]>
        {
            ["id"] = new[] { "The payload id must be a valid UUID v4." }
        })
        {
            Status = StatusCodes.Status400BadRequest,
            Title = "Invalid payload identifier."
        };

    public static ProblemDetails Unauthorized() => new()
    {
        Status = StatusCodes.Status401Unauthorized,
        Title = "Unauthorized"
    };

    public static ProblemDetails Forbidden() => new()
    {
        Status = StatusCodes.Status403Forbidden,
        Title = "Forbidden"
    };

    public static ProblemDetails NotFound() => new()
    {
        Status = StatusCodes.Status404NotFound,
        Title = "Traffic analysis payload not found.",
        Detail = $"No traffic analysis payload was found with id '{TrafficAnalysisPayloadExamples.MissingPayloadId:D}'."
    };

    public static ProblemDetails Conflict() => new()
    {
        Status = StatusCodes.Status409Conflict,
        Title = "Traffic analysis payload identifier conflict.",
        Detail = $"A different payload already exists with id '{TrafficAnalysisPayloadExamples.PayloadId:D}'."
    };

    public static ProblemDetails InternalServerError() => new()
    {
        Status = StatusCodes.Status500InternalServerError,
        Title = "Internal server error."
    };
}
