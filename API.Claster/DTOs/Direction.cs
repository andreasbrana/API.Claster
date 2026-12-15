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
[SwaggerSchema(Description = SwaggerSchemaDescriptions.Direction)]
public record Direction(

    [property: JsonPropertyName("id")]
    [property: JsonRequired]
    [property: SwaggerSchema(Description =
        "Unique identifier (UUID v4) of the road traffic direction.")]
    Guid Id,

    [property: JsonPropertyName("name")]
    [property: JsonRequired]
    [property: SwaggerSchema(Description =
        "Name of the road traffic direction.")]
    string Name,

    [property: JsonPropertyName("distance_m")]
    [property: JsonRequired]
    [property: SwaggerSchema(Description =
        "Length of the road traffic direction in metres.")]
    double DistanceM,

    [property: JsonPropertyName("travel_time_s")]
    [property: JsonRequired]
    [property: SwaggerSchema(Description =
        "Average travel time in seconds.")]
    double TravelTimeS,

    [property: JsonPropertyName("average_speed_kmh")]
    [property: JsonRequired]
    [property: SwaggerSchema(Description =
        "Average travel speed in km/h.")]
    double AverageSpeedKmh,

    [property: JsonPropertyName("traffic_level")]
    [property: JsonRequired]
    TrafficLevel TrafficLevel,

    [property: JsonPropertyName("rating")]
    [property: JsonRequired]
    DirectionRating Rating,

    [property: JsonPropertyName("rank")]
    [property: JsonRequired]
    [property: JsonConverter(
        typeof(IntegralRankJsonConverter))]
    [property: SwaggerSchema(Description =
        "Ranking position (1 = best).")]
    int Rank
);