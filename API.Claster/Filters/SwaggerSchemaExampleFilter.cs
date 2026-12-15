using API.Claster.Contracts;
using API.Claster.DTOs;
using API.Claster.Examples;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.OpenApi.Models;
using Swashbuckle.AspNetCore.SwaggerGen;

namespace API.Claster.Filters;

// Esempi generali associati ai tipi C#, non ai nomi degli schemi.
public sealed class SwaggerSchemaExampleFilter : ISchemaFilter
{
    private readonly SwaggerExampleSerializer _serializer;

    public SwaggerSchemaExampleFilter(SwaggerExampleSerializer serializer)
    {
        _serializer = serializer;
    }

    public void Apply(OpenApiSchema schema, SchemaFilterContext context)
    {
        Type type = context.Type;
        object? example =
            type == typeof(Direction) ? TrafficAnalysisPayloadExamples.FirstDirection() :
            type == typeof(DirectionRating) ? TrafficAnalysisPayloadExamples.Rating() :
            type == typeof(Place) ? TrafficAnalysisPayloadExamples.StudyArea() :
            type == typeof(ReferencePeriod) ? TrafficAnalysisPayloadExamples.Period() :
            type == typeof(TrafficAnalysisPayload) ? TrafficAnalysisPayloadExamples.Payload() :
            type == typeof(TrafficAnalysisPayloadStatusResponse) ? TrafficAnalysisPayloadExamples.Status() :
            type == typeof(TrafficAnalysisPayloadWriteResponse) ? TrafficAnalysisPayloadExamples.Created() :
            type == typeof(TrafficLevel) ? TrafficLevel.LOW :
            type == typeof(HttpValidationProblemDetails) ? SwaggerErrorExamples.InvalidIdentifier() :
            type == typeof(ProblemDetails) ? SwaggerErrorExamples.NotFound() :
            null;

        if (example is not null)
            schema.Example = _serializer.Create(example, type);
    }
}
