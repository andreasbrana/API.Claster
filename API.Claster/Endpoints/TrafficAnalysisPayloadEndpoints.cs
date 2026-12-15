// Importa i tipi e gli attributi di ASP.NET Core MVC
using Microsoft.AspNetCore.Mvc;
// Importa i contratti applicativi di CLASTER
using API.Claster.Contracts;
// Importa i modelli di trasferimento dati di CLASTER
using API.Claster.DTOs;
// Importa i servizi applicativi di CLASTER
using API.Claster.Services;
// Importa la validazione condivisa degli UUID
using API.Claster.Utilities;
using API.Claster.Security.Authorization;
// Importa le estensioni per la documentazione delle risposte HTTP.
using API.Claster.Extensions;
using API.Claster.Examples;
// Importa le descrizioni condivise dei parametri OpenAPI.
using API.Claster.Constants;
// Importa gli attributi per la documentazione dei parametri OpenAPI.
using Swashbuckle.AspNetCore.Annotations;

// Dichiara lo spazio dei nomi degli endpoint di CLASTER
namespace API.Claster.Endpoints;

// Definisce i metodi di estensione per la mappatura degli endpoint
// dedicati al payload di analisi del traffico.
public static class TrafficAnalysisPayloadEndpoints
{
    // Mappatura del gruppo di endpoint per il payload di analisi del traffico.
    public static IEndpointRouteBuilder MapTrafficAnalysisPayloadEndpoints(
        this IEndpointRouteBuilder app,
        bool allowAnonymous = false)
    {
        // Crea un gruppo di endpoint con il prefisso /traffic-analysis/payload
        var trafficAnalysisPayloadGroup =
            app.MapGroup("/traffic-analysis/payload")
                .WithTags("Traffic Analysis Payload")
                .RequireAuthorization();

        // Consente l'accesso anonimo in modalità di collaudo.
        if (allowAnonymous)
        {
            // Consente l'accesso anonimo a tutti gli endpoint del gruppo.
            trafficAnalysisPayloadGroup.AllowAnonymous();
        }

        // Esposizione dell'endpoint POST per l'acquisizione del payload.
        trafficAnalysisPayloadGroup.MapPost("", async (
            [FromBody] TrafficAnalysisPayload? payload,
            [FromServices] ITrafficAnalysisPayloadService service,
            CancellationToken cancellationToken) =>
        {
            // Interrompe l'elaborazione se la richiesta è stata annullata.
            cancellationToken.ThrowIfCancellationRequested();

            // Verifica la presenza del payload deserializzato.
            if (payload is null)
            {
                return Results.ValidationProblem(
                    new Dictionary<string, string[]>
                    {
                        ["payload"] = new[] { "Payload is required." }
                    });
            }

            // Delega al servizio la validazione applicativa e semantica.
            // La validazione formale del JSON originario costituisce
            // una responsabilità distinta, da implementare separatamente.
            string? validationError = service.Validate(payload);

            // Restituisce HTTP 400 senza procedere all'acquisizione
            // se il servizio rileva un errore di validazione.
            if (validationError is not null)
            {
                return Results.ValidationProblem(
                    new Dictionary<string, string[]>
                    {
                        ["payload"] = new[] { validationError }
                    });
            }

            // Delega l'acquisizione del payload validato al servizio.
            // La risposta positiva segue il commit della transazione.
            TrafficAnalysisPayloadCreateResult result =
                await service.CreateAsync(payload, cancellationToken);

            return result.Outcome switch
            {
                TrafficAnalysisPayloadCreateOutcome.Created =>
                    Results.CreatedAtRoute(
                        "GetTrafficAnalysisPayload",
                        new { id = payload.Id },
                        result.Response),

                TrafficAnalysisPayloadCreateOutcome.AlreadyExists =>
                    Results.Ok(result.Response),

                TrafficAnalysisPayloadCreateOutcome.Conflict =>
                    Results.Problem(
                        statusCode: StatusCodes.Status409Conflict,
                        title: "Traffic analysis payload identifier conflict.",
                        detail: result.Response.Message),

                _ => throw new InvalidOperationException(
                    "Unexpected payload acquisition outcome.")
            };
        })
        .RequireAuthorization(ClasterPolicies.PayloadWrite)
        .WithName("CreateTrafficAnalysisPayload")
        .WithSummary("Receive, validate and acquire a traffic analysis payload.")
        .WithDescription(
            "Validates and stores a traffic analysis payload, " +
            "supporting idempotent acquisition based on its " +
            "producer-assigned identifier.")

        .ProducesDescribed<TrafficAnalysisPayloadWriteResponse>(
            StatusCodes.Status200OK,
            "The payload has already been acquired. " +
            "The retransmission contains identical content.",
            TrafficAnalysisPayloadExamples.AlreadyExists())

        .ProducesDescribed<TrafficAnalysisPayloadWriteResponse>(
            StatusCodes.Status201Created,
            "The payload has been successfully acquired and stored. " +
            "The Location header identifies the newly created resource.",
            TrafficAnalysisPayloadExamples.Created())

        .ProducesDescribedValidationProblem(
            "The request body is missing, malformed or contains " +
            "an invalid traffic analysis payload.",
            SwaggerErrorExamples.InvalidPayload())

        .ProducesDescribedProblem(
            StatusCodes.Status409Conflict,
            "A payload with the same identifier already exists " +
            "but contains different content.",
            SwaggerErrorExamples.Conflict())

        .ProducesCommonErrors();

        // GET /api/claster/traffic-analysis/payload/{id}
        // Recupera il payload identificato dal relativo UUID v4.
        // I risultati di errore sono esposti come ProblemDetails
        // per mantenere coerente il contratto HTTP dell'API.
        trafficAnalysisPayloadGroup.MapGet("/{id:guid}", async (
            [SwaggerParameter(SwaggerParameterDescriptions.PayloadId)]
            Guid id,
            [FromServices] ITrafficAnalysisPayloadService service,
            CancellationToken cancellationToken) =>
        {
            // Interrompe l'elaborazione se la richiesta è stata annullata.
            cancellationToken.ThrowIfCancellationRequested();

            // Il route constraint :guid verifica solo il formato GUID;
            // il contratto CLASTER richiede specificamente un UUID v4.
            if (!UuidValidator.IsUuidV4(id))
            {
                return Results.ValidationProblem(
                    new Dictionary<string, string[]>
                    {
                        ["id"] = new[]
                        {
                            "The payload id must be a valid UUID v4."
                        }
                    },
                    title: "Invalid payload identifier.");
            }

            // Delega il recupero del payload al servizio applicativo.
            // Il repository distingue il record inesistente (null)
            // dagli errori di accesso ai dati, che rimangono eccezioni
            // gestite dal GlobalExceptionHandler (HTTP 500).
            TrafficAnalysisPayload? payload =
                await service.GetAsync(id, cancellationToken);

            // Restituisce il payload se presente nella base dati.
            if (payload is not null)
                return Results.Ok(payload);

            // Restituisce HTTP 404 se il payload non esiste.
            return Results.Problem(
                statusCode: StatusCodes.Status404NotFound,
                title: "Traffic analysis payload not found.",
                detail: $"No traffic analysis payload was found with id '{id:D}'.");
        })
        .RequireAuthorization(ClasterPolicies.PayloadRead)
        .WithName("GetTrafficAnalysisPayload")
        .WithSummary("Retrieve a traffic analysis payload.")
        .WithDescription(
            "Retrieves a stored traffic analysis payload " +
            "by its producer-assigned UUID v4 identifier.")

        .ProducesDescribed<TrafficAnalysisPayload>(
            StatusCodes.Status200OK,
            "The requested traffic analysis payload " +
            "was successfully retrieved.",
            TrafficAnalysisPayloadExamples.Payload())

        .ProducesPayloadLookupErrors()
        .ProducesCommonErrors();

        // GET /api/claster/traffic-analysis/payload/{id}/status
        // Recupera lo stato di acquisizione del payload identificato
        // dal relativo UUID v4, senza restituire il documento JSON.
        trafficAnalysisPayloadGroup.MapGet("/{id:guid}/status", async (
            [SwaggerParameter(SwaggerParameterDescriptions.PayloadId)]
            Guid id,
            [FromServices] ITrafficAnalysisPayloadService service,
            CancellationToken cancellationToken) =>
        {
            // Interrompe l'elaborazione se la richiesta è stata annullata.
            cancellationToken.ThrowIfCancellationRequested();

            // Verifica la conformità dell'identificativo al contratto CLASTER.
            if (!UuidValidator.IsUuidV4(id))
            {
                return Results.ValidationProblem(
                    new Dictionary<string, string[]>
                    {
                        ["id"] = new[]
                        {
                            "The payload id must be a valid UUID v4."
                        }
                    },
                    title: "Invalid payload identifier.");
            }

            // Delega al servizio il recupero dei metadati
            // relativi allo stato di acquisizione del payload.
            TrafficAnalysisPayloadStatusResponse? status =
                await service.GetStatusAsync(id, cancellationToken);

            // Restituisce lo stato del payload se presente.
            if (status is not null)
                return Results.Ok(status);

            // Restituisce HTTP 404 se il payload non esiste.
            return Results.Problem(
                statusCode: StatusCodes.Status404NotFound,
                title: "Traffic analysis payload not found.",
                detail:
                    $"No traffic analysis payload was found with id '{id:D}'.");
        })
        .RequireAuthorization(ClasterPolicies.PayloadStatus)
        .WithName("GetTrafficAnalysisPayloadStatus")
        .WithSummary(
            "Retrieve the lifecycle status of a traffic analysis payload.")
        .WithDescription(
            "Retrieves the acquisition, validation and processing status " +
            "of a traffic analysis payload using its producer-assigned " +
            "UUID v4 identifier, without returning the full payload. " +
            "Includes lifecycle timestamps, the number of associated " +
            "receptions and available validation diagnostics.")

        .ProducesDescribed<TrafficAnalysisPayloadStatusResponse>(
            StatusCodes.Status200OK,
            "The lifecycle status of the requested traffic " +
            "analysis payload was successfully retrieved.",
            TrafficAnalysisPayloadExamples.Status())

        .ProducesPayloadLookupErrors()
        .ProducesCommonErrors();

        // DELETE /api/claster/traffic-analysis/payload/{id}
        // I risultati di errore sono esposti come ProblemDetails
        // per mantenere coerente il contratto HTTP dell'API.
        trafficAnalysisPayloadGroup.MapDelete("/{id:guid}", async (
            [SwaggerParameter(SwaggerParameterDescriptions.PayloadId)]
            Guid id,
            [FromServices] ITrafficAnalysisPayloadService service,
            CancellationToken cancellationToken) =>
        {
            cancellationToken.ThrowIfCancellationRequested();

            // Il route constraint :guid verifica solo il formato GUID;
            // il contratto CLASTER richiede specificamente un UUID v4.
            if (!UuidValidator.IsUuidV4(id))
            {
                return Results.ValidationProblem(
                    new Dictionary<string, string[]>
                    {
                        ["id"] = new[]
                        {
                            "The payload id must be a valid UUID v4."
                        }
                    },
                    title: "Invalid payload identifier.");
            }

            // Il repository distingue il record inesistente (false)
            // dagli errori di accesso ai dati, che rimangono eccezioni
            // gestite dal GlobalExceptionHandler (HTTP 500).
            bool deleted = await service.DeleteAsync(id, cancellationToken);

            if (deleted)
                return Results.NoContent();

            return Results.Problem(
                statusCode: StatusCodes.Status404NotFound,
                title: "Traffic analysis payload not found.",
                detail: $"No traffic analysis payload was found with id '{id:D}'.");
        })
        .RequireAuthorization(ClasterPolicies.PayloadDelete)
        .WithName("DeleteTrafficAnalysisPayload")
        .WithSummary("Delete a traffic analysis payload.")
        .WithDescription(
            "Deletes a stored traffic analysis payload " +
            "by its UUID v4 identifier.")

        .ProducesDescribedNoContent(
            "The traffic analysis payload was successfully deleted. " +
            "No response body is returned.")

        .ProducesPayloadLookupErrors()
        .ProducesCommonErrors();

        //
        return app;
    }
}
