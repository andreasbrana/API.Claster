// Importa le funzionalità di serializzazione e deserializzazione JSON
using System.Text.Json.Serialization;
// Importa gli attributi per arricchire la documentazione OpenAPI
using Swashbuckle.AspNetCore.Annotations;

// Dichiara lo spazio dei nomi dei DTO di CLASTER
using API.Claster.Constants;

namespace API.Claster.DTOs;

[JsonUnmappedMemberHandling(
    JsonUnmappedMemberHandling.Disallow)]
[JsonNumberHandling(JsonNumberHandling.Strict)]
[SwaggerSchema(Description = SwaggerSchemaDescriptions.Place)]
public record Place(

    [property: JsonPropertyName("id")]
    [property: JsonRequired]
    [property: SwaggerSchema(Description =
        "Unique identifier (UUID v4) of the study area.")]
    Guid Id,

    [property: JsonPropertyName("name")]
    [property: JsonRequired]
    [property: SwaggerSchema(Description =
        "Name of the study area.")]
    string Name
);