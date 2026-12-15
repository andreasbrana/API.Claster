// Dichiara lo spazio dei nomi delle costanti di CLASTER.
namespace API.Claster.Constants;

// Centralizza le descrizioni dei modelli documentati in OpenAPI.
public static class SwaggerSchemaDescriptions
{
    public const string Direction =
        "Represents a monitored road traffic direction, including " +
        "identification, distance, travel time, average speed, congestion " +
        "level, quality ratings and ranking.";

    public const string DirectionRating =
        "Represents the quality ratings associated with a road traffic " +
        "direction, including overall, travel time, noise and optional safety " +
        "indicators.";

    public const string HttpValidationProblemDetails =
        "Represents a structured HTTP error response containing validation " +
        "errors associated with the submitted request.";

    public const string Place =
        "Identifies the geographical study area associated with the traffic " +
        "analysis payload.";

    public const string ProblemDetails =
        "Represents structured information describing an HTTP error, " +
        "including its status, title and available diagnostic details.";

    public const string ReferencePeriod =
        "Defines the reference time interval covered by the traffic analysis, " +
        "expressed using UTC start and end timestamps.";

    public const string TrafficAnalysisPayload =
        "Represents the CLASTER traffic analysis payload, including its " +
        "unique identifier, schema version, generation timestamp, reference " +
        "period, study area and monitored traffic directions.";

    public const string TrafficAnalysisPayloadStatusResponse =
        "Represents the lifecycle status of an acquired traffic analysis " +
        "payload, including processing timestamps, validation status, " +
        "reception count and available diagnostic information.";

    public const string TrafficAnalysisPayloadWriteResponse =
        "Represents the response message associated with successful " +
        "acquisition or idempotent retransmission of a traffic analysis " +
        "payload.";

    public const string TrafficLevel =
        "Defines the five supported road traffic congestion levels: VERY_LOW, " +
        "LOW, MEDIUM, HIGH and VERY_HIGH.";
}
