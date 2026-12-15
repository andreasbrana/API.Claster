// Dichiara lo spazio dei nomi dei contratti applicativi di CLASTER
using API.Claster.Constants;
using Swashbuckle.AspNetCore.Annotations;

namespace API.Claster.Contracts;

// Definisce il contratto di risposta per l'acquisizione del payload di analisi del traffico
[SwaggerSchema(Description = SwaggerSchemaDescriptions.TrafficAnalysisPayloadWriteResponse)]
public sealed record TrafficAnalysisPayloadWriteResponse(
    // Messaggio di conferma dell'acquisizione del payload
    [property: SwaggerSchema(Description =
        "Message describing the payload acquisition outcome.")]
    string Message
);

/// <summary>Esiti applicativi dell'acquisizione nell'area di staging.</summary>
public enum TrafficAnalysisPayloadCreateOutcome
{
    Created,
    AlreadyExists,
    Conflict
}

/// <summary>
/// Esito interno del servizio di acquisizione, distinto dal corpo HTTP.
/// </summary>
public sealed record TrafficAnalysisPayloadCreateResult(
    TrafficAnalysisPayloadCreateOutcome Outcome,
    TrafficAnalysisPayloadWriteResponse Response);
