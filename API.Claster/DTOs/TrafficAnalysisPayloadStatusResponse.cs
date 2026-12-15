// Importa le funzionalità di serializzazione JSON
using System.Text.Json.Serialization;
// Importa gli attributi per arricchire la documentazione OpenAPI
using Swashbuckle.AspNetCore.Annotations;

// Dichiara lo spazio dei nomi dei DTO di CLASTER
using API.Claster.Constants;

namespace API.Claster.DTOs;

/// <summary>
/// Rappresenta lo stato di acquisizione, validazione ed elaborazione
/// di un payload di analisi del traffico CLASTER.
/// </summary>
/// <remarks>
/// Espone i metadati relativi al ciclo di vita del payload,
/// senza restituire il contenuto informativo del documento JSON.
/// Le informazioni sono riferite all'elaborazione identificata
/// dall'UUID v4 originariamente assegnato dal sistema produttore.
/// </remarks>
[SwaggerSchema(Description = SwaggerSchemaDescriptions.TrafficAnalysisPayloadStatusResponse)]
public sealed record TrafficAnalysisPayloadStatusResponse(

    // Identificativo globale dell'elaborazione.
    [property: JsonPropertyName("id")]
    [property: SwaggerSchema(Description =
        "Globally unique and immutable UUID v4 identifier " +
        "assigned by the producer.")]
    Guid Id,

    // Versione del contratto dati del payload.
    [property: JsonPropertyName("schema_version")]
    [property: SwaggerSchema(Description =
        "JSON Schema version declared by the payload.")]
    string SchemaVersion,

    // Istante di ricezione del payload di riferimento.
    [property: JsonPropertyName("received_at")]
    [property: JsonConverter(
        typeof(UtcDateTimeOffsetJsonConverter))]
    [property: SwaggerSchema(Description =
        "Reception timestamp of the reference payload, in UTC.")]
    DateTimeOffset ReceivedAt,

    // Istante di completamento della validazione.
    [property: JsonPropertyName("validated_at")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    [property: JsonConverter(
        typeof(UtcDateTimeOffsetJsonConverter))]
    [property: SwaggerSchema(Description =
        "Validation completion timestamp in UTC. " +
        "Null if not yet available.")]
    DateTimeOffset? ValidatedAt,

    // Istante di registrazione del payload acquisito.
    [property: JsonPropertyName("stored_at")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    [property: JsonConverter(
        typeof(UtcDateTimeOffsetJsonConverter))]
    [property: SwaggerSchema(Description =
        "Payload storage timestamp in UTC. " +
        "Null if not yet stored.")]
    DateTimeOffset? StoredAt,

    // Istante di completamento dell'elaborazione.
    [property: JsonPropertyName("processed_at")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    [property: JsonConverter(
        typeof(UtcDateTimeOffsetJsonConverter))]
    [property: SwaggerSchema(Description =
        "Processing completion timestamp in UTC. " +
        "Null if processing has not been completed.")]
    DateTimeOffset? ProcessedAt,

    // Stato della validazione del payload.
    [property: JsonPropertyName("validation_status")]
    [property: SwaggerSchema(Description =
        "Current validation status of the reference payload.")]
    string ValidationStatus,

    // Stato dell'elaborazione del payload.
    [property: JsonPropertyName("processing_status")]
    [property: SwaggerSchema(Description =
        "Current processing status of the payload.")]
    string ProcessingStatus,

    // Numero complessivo di ricezioni associate all'elaborazione.
    [property: JsonPropertyName("reception_count")]
    [property: SwaggerSchema(Description =
        "Number of recorded receptions associated with " +
        "the same producer-assigned UUID.")]
    long ReceptionCount,

    // Eventuali informazioni diagnostiche della validazione.
    [property: JsonPropertyName("validation_details")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    [property: SwaggerSchema(Description =
        "Additional validation diagnostic information. " +
        "Null when no details are available.")]
    string? ValidationDetails
);
