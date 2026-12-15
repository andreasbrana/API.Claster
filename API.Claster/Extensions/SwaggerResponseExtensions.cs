// Importa i tipi per la rappresentazione delle risposte di errore.
using Microsoft.AspNetCore.Mvc;
using API.Claster.Examples;
using API.Claster.Metadata;

// Importa i tipi per la definizione dei metadati delle risposte OpenAPI.
using Swashbuckle.AspNetCore.Annotations;

// Dichiara lo spazio dei nomi delle estensioni di CLASTER.
namespace API.Claster.Extensions;

// Definisce i metodi di estensione per la documentazione
// fortemente tipizzata delle risposte HTTP in Swagger.
public static class SwaggerResponseExtensions
{
    // =========================================================
    // 1. RISPOSTE HTTP CON CORPO TIPIZZATO
    // =========================================================

    public static RouteHandlerBuilder ProducesDescribed<TResponse>(
        this RouteHandlerBuilder builder,
        int statusCode,
        string description)
    {
        return builder
            .Produces<TResponse>(statusCode)
            .WithMetadata(
                new SwaggerResponseAttribute(
                    statusCode,
                    description,
                    typeof(TResponse)));
    }

    // Registra un esempio dello stesso tipo della risposta documentata.
    public static RouteHandlerBuilder ProducesDescribed<TResponse>(
        this RouteHandlerBuilder builder,
        int statusCode,
        string description,
        TResponse example)
        where TResponse : notnull
    {
        return builder
            .ProducesDescribed<TResponse>(statusCode, description)
            .WithMetadata(new SwaggerResponseExampleMetadata(
                statusCode, typeof(TResponse), example));
    }

    // =========================================================
    // 2. RISPOSTE HTTP DI TIPO PROBLEM DETAILS
    // =========================================================

    public static RouteHandlerBuilder ProducesDescribedProblem(
        this RouteHandlerBuilder builder,
        int statusCode,
        string description)
    {
        return builder
            .ProducesProblem(statusCode)
            .WithMetadata(
                new SwaggerResponseAttribute(
                    statusCode,
                    description,
                    typeof(ProblemDetails)));
    }

    public static RouteHandlerBuilder ProducesDescribedProblem(
        this RouteHandlerBuilder builder,
        int statusCode,
        string description,
        ProblemDetails example)
    {
        return builder
            .ProducesDescribedProblem(statusCode, description)
            .WithMetadata(new SwaggerResponseExampleMetadata(
                statusCode, typeof(ProblemDetails), example,
                "application/problem+json"));
    }

    // =========================================================
    // 3. RISPOSTE HTTP DI VALIDAZIONE
    // =========================================================

    public static RouteHandlerBuilder ProducesDescribedValidationProblem(
        this RouteHandlerBuilder builder,
        string description,
        int statusCode = StatusCodes.Status400BadRequest)
    {
        return builder
            .ProducesValidationProblem(statusCode)
            .WithMetadata(
                new SwaggerResponseAttribute(
                    statusCode,
                    description,
                    typeof(HttpValidationProblemDetails)));
    }

    public static RouteHandlerBuilder ProducesDescribedValidationProblem(
        this RouteHandlerBuilder builder,
        string description,
        HttpValidationProblemDetails example,
        int statusCode = StatusCodes.Status400BadRequest)
    {
        return builder
            .ProducesDescribedValidationProblem(description, statusCode)
            .WithMetadata(new SwaggerResponseExampleMetadata(
                statusCode, typeof(HttpValidationProblemDetails), example,
                "application/problem+json"));
    }

    // =========================================================
    // 4. RISPOSTE HTTP PRIVE DI CORPO
    // =========================================================

    public static RouteHandlerBuilder ProducesDescribedNoContent(
        this RouteHandlerBuilder builder,
        string description)
    {
        return builder
            .Produces(StatusCodes.Status204NoContent)
            .WithMetadata(
                new SwaggerResponseAttribute(
                    StatusCodes.Status204NoContent,
                    description,
                    typeof(void)));
    }

    // =========================================================
    // 5. RISPOSTE DI ERRORE COMUNI AGLI ENDPOINT PROTETTI
    // =========================================================

    public static RouteHandlerBuilder ProducesCommonErrors(
        this RouteHandlerBuilder builder)
    {
        return builder
            .ProducesDescribedProblem(
                StatusCodes.Status401Unauthorized,
                "The API key is missing or invalid.",
                SwaggerErrorExamples.Unauthorized())

            .ProducesDescribedProblem(
                StatusCodes.Status403Forbidden,
                "The authenticated client does not have " +
                "the permission required to perform this operation.",
                SwaggerErrorExamples.Forbidden())

            .ProducesDescribedProblem(
                StatusCodes.Status500InternalServerError,
                "An unexpected internal server error occurred " +
                "while processing the request.",
                SwaggerErrorExamples.InternalServerError());
    }

    // =========================================================
    // 6. RISPOSTE DI ERRORE RELATIVE ALLA RICERCA DEL PAYLOAD
    // =========================================================

    public static RouteHandlerBuilder ProducesPayloadLookupErrors(
        this RouteHandlerBuilder builder)
    {
        return builder
            .ProducesDescribedValidationProblem(
                "The supplied identifier is a GUID " +
                "but is not a valid UUID v4.",
                SwaggerErrorExamples.InvalidIdentifier())

            .ProducesDescribedProblem(
                StatusCodes.Status404NotFound,
                "No traffic analysis payload exists with " +
                "the specified identifier, or the route " +
                "constraint is not satisfied.",
                SwaggerErrorExamples.NotFound());
    }
}
