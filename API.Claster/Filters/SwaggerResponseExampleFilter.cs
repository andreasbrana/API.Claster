using System.Globalization;
using API.Claster.Examples;
using API.Claster.Metadata;
using Microsoft.OpenApi.Models;
using Swashbuckle.AspNetCore.SwaggerGen;

namespace API.Claster.Filters;

// Associa gli esempi ai media type delle risposte documentate.
public sealed class SwaggerResponseExampleFilter : IOperationFilter
{
    private readonly SwaggerExampleSerializer _serializer;

    public SwaggerResponseExampleFilter(SwaggerExampleSerializer serializer)
    {
        _serializer = serializer;
    }

    public void Apply(OpenApiOperation operation, OperationFilterContext context)
    {
        var examples = context.ApiDescription.ActionDescriptor.EndpointMetadata
            .OfType<SwaggerResponseExampleMetadata>();

        foreach (var example in examples)
        {
            string code = example.StatusCode.ToString(CultureInfo.InvariantCulture);

            if (!operation.Responses.TryGetValue(code, out var response))
                throw new InvalidOperationException(
                    $"Response {code} is not documented.");

            if (!response.Content.TryGetValue(example.ContentType, out var mediaType))
                throw new InvalidOperationException(
                    $"Media type '{example.ContentType}' is not documented for response {code}.");

            mediaType.Example = _serializer.Create(
                example.Example, example.ResponseType);
        }
    }
}
