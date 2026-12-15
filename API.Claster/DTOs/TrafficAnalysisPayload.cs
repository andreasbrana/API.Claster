// Importa gli attributi per la validazione dei dati
//using System.ComponentModel.DataAnnotations;
// Importa le funzionalità di serializzazione e deserializzazione JSON
using System.Text.Json.Serialization;
// Importa gli attributi per arricchire la documentazione OpenAPI
using Swashbuckle.AspNetCore.Annotations;

// Dichiara lo spazio dei nomi dei DTO di CLASTER
using API.Claster.Constants;

namespace API.Claster.DTOs;

// Il JSON Schema viene validato sul documento originario prima del binding.
[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]

//
[JsonNumberHandling(JsonNumberHandling.Strict)]

// Definisce il record per il payload di analisi del traffico
[SwaggerSchema(Description = SwaggerSchemaDescriptions.TrafficAnalysisPayload)]
public record TrafficAnalysisPayload(

    [property: JsonPropertyName("schema_version")]
    [property: JsonRequired]
    [property: SwaggerSchema(Description =
        "Payload schema version. Fixed value '1.0'.")]
    string SchemaVersion,

    /*
    [property: JsonPropertyName("schema_version")]
    [property: JsonRequired]
    [property: AllowedValues("1.0", ErrorMessage = "Schema version must be '1.0'.")]
    [property: RegularExpression(@"^1\.0$")]
    //[property: Required]
    [property: SwaggerSchema(Description =
        "Versione dello schema del payload. Valore fisso '1.0'.")]
    string SchemaVersion,
    */

    [property: JsonPropertyName("id")]
    [property: JsonRequired]
    [property: SwaggerSchema(Description =
        "Globally unique and immutable payload identifier (UUID v4).")]
    Guid Id,

    /*
    [property: JsonPropertyName("id")]
    [property: SwaggerSchema(Description =
        "Identificatore globale, univoco e immutabile del payload (UUID v4). " +
        "Ogni nuova elaborazione, inclusa una rielaborazione dello stesso " +
        "intervallo temporale, riceve un nuovo identificativo. La ritrasmissione " +
        "dello stesso payload, senza modifiche, riutilizza l'identificativo originario.")]
    [property: JsonRequired]
    Guid Id,
    */

    [property: JsonPropertyName("generated_at")]
    [property: JsonConverter(typeof(UtcDateTimeOffsetJsonConverter))]
    //[property: RegularExpression(@"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$")]
    [property: JsonRequired]
    [property: SwaggerSchema(Description =
        "Payload generation timestamp (UTC, 'Z' suffix).")]
    DateTimeOffset GeneratedAt,

    [property: JsonPropertyName("reference_period")]
    [property: JsonRequired]
    ReferencePeriod ReferencePeriod,

    [property: JsonPropertyName("place")]
    [property: JsonRequired]
    Place Place,

    [property: JsonPropertyName("directions")]
    [property: JsonRequired]
    [property: SwaggerSchema(Description =
        "List of monitored road traffic directions.")]
    IReadOnlyList<Direction> Directions);