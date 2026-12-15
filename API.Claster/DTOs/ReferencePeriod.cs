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
[SwaggerSchema(Description = SwaggerSchemaDescriptions.ReferencePeriod)]
public record ReferencePeriod(

    [property: JsonPropertyName("start")]
    [property: JsonConverter(typeof(UtcDateTimeOffsetJsonConverter))]
    [property: JsonRequired]
    [property: SwaggerSchema(Description =
        "Start of the reference time interval (UTC, 'Z' suffix).")]
    DateTimeOffset Start,

    [property: JsonPropertyName("end")]
    [property: JsonConverter(typeof(UtcDateTimeOffsetJsonConverter))]
    [property: JsonRequired]
    [property: SwaggerSchema(Description =
        "End of the reference time interval (UTC, 'Z' suffix).")]
    DateTimeOffset End
);