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
[SwaggerSchema(Description = SwaggerSchemaDescriptions.DirectionRating)]
public record DirectionRating(

    [property: JsonPropertyName("overall")]
    [property: JsonRequired]
    [property: SwaggerSchema(Description =
        "Overall quality rating.")]
    double Overall,

    [property: JsonPropertyName("travel_time")]
    [property: JsonRequired]
    [property: SwaggerSchema(Description =
        "Travel time rating.")]
    double TravelTime,

    [property: JsonPropertyName("noise")]
    [property: JsonRequired]
    [property: SwaggerSchema(Description =
        "Noise rating of the road axis, independent of the direction of " +
        "travel.")]
    double Noise,

    [property: JsonPropertyName("safety")]
    [property: SwaggerSchema(Description =
        "Safety rating, not yet calculated. Optional field.")]
    double? Safety = null
);