using API.Claster.DTOs;
using API.Claster.Examples;
using Microsoft.OpenApi.Models;
using Swashbuckle.AspNetCore.SwaggerGen;

namespace API.Claster.Filters;

// Espone il payload dimostrativo anche come esempio del request body.
public sealed class SwaggerRequestExampleFilter : IRequestBodyFilter
{
    private readonly SwaggerExampleSerializer _serializer;

    public SwaggerRequestExampleFilter(SwaggerExampleSerializer serializer)
    {
        _serializer = serializer;
    }

    public void Apply(OpenApiRequestBody requestBody, RequestBodyFilterContext context)
    {
        if (context.BodyParameterDescription?.Type != typeof(TrafficAnalysisPayload))
            return;

        if (requestBody.Content.TryGetValue("application/json", out var mediaType))
            mediaType.Example = _serializer.Create(TrafficAnalysisPayloadExamples.Payload());
    }
}
