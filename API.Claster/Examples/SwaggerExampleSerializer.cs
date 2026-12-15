using System.Text.Json;
using Microsoft.Extensions.Options;
using Microsoft.OpenApi.Any;
using Swashbuckle.AspNetCore.SwaggerGen;
using HttpJsonOptions = Microsoft.AspNetCore.Http.Json.JsonOptions;

namespace API.Claster.Examples;

// Un'unica procedura di serializzazione per richieste, risposte e schemi.
public sealed class SwaggerExampleSerializer
{
    private readonly JsonSerializerOptions _serializerOptions;

    public SwaggerExampleSerializer(IOptions<HttpJsonOptions> jsonOptions)
    {
        _serializerOptions = jsonOptions.Value.SerializerOptions;
    }

    public IOpenApiAny Create(object example, Type type)
    {
        string json = JsonSerializer.Serialize(
            example, type, _serializerOptions);

        return OpenApiAnyFactory.CreateFromJson(json)
            ?? throw new InvalidOperationException(
                $"Unable to generate an OpenAPI example for {type.Name}.");
    }

    public IOpenApiAny Create<T>(T example) where T : notnull =>
        Create(example, typeof(T));
}
