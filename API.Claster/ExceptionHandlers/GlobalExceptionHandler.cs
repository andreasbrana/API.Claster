// Importa i tipi per l'elaborazione dei dati JSON
using System.Text.Json;
// Importa i tipi per la diagnostica e la gestione delle eccezioni HTTP
using Microsoft.AspNetCore.Diagnostics;
// Importa i tipi e gli attributi di ASP.NET Core MVC
using Microsoft.AspNetCore.Mvc;

// Dichiara lo spazio dei nomi dei gestori delle eccezioni di CLASTER
namespace API.Claster.ExceptionHandlers;

// Definisce il gestore centralizzato delle eccezioni dell'applicazione
public class GlobalExceptionHandler : IExceptionHandler
{
    // Gestisce in modo asincrono le eccezioni non intercettate dall'applicazione
    public async ValueTask<bool> TryHandleAsync(
        HttpContext context,
        Exception exception,
        CancellationToken cancellationToken)
    {
        // Errori di sintassi JSON o body non valido durante il binding/lettura
        // Verifica se l'eccezione riguarda una richiesta HTTP o un JSON non valido
        if (exception is BadHttpRequestException or JsonException)
        {
            // Crea una risposta strutturata contenente gli errori di validazione
            var problem = new ValidationProblemDetails(new Dictionary<string, string[]>
            {
                // Espone un messaggio pubblico stabile, indipendente dal DTO
                // e dai dettagli diagnostici dell'eccezione di binding.
                ["$"] = ["The request body could not be deserialized as a valid JSON payload."]
            })
            {
                // Imposta il titolo della risposta di errore
                Title = "Invalid JSON request.",
                // Descrive la causa dell'errore nel corpo della richiesta
                Detail = "The request body is empty or contains syntactically malformed JSON.",
                // Imposta il codice HTTP 400 per una richiesta non valida
                Status = StatusCodes.Status400BadRequest,
                // Associa l'errore al percorso della richiesta HTTP
                Instance = context.Request.Path
            };

            // Imposta il codice di stato HTTP 400 nella risposta
            context.Response.StatusCode = StatusCodes.Status400BadRequest;
            // Serializza e invia la risposta di errore in formato JSON
            await context.Response.WriteAsJsonAsync(problem, cancellationToken);
            // Segnala che l'eccezione è stata gestita
            return true;
        }

        // Qualsiasi altro errore imprevisto
        // Crea una risposta standardizzata per gli errori interni del server
        var fallback = new ProblemDetails
        {
            // Imposta il titolo generico dell'errore interno
            Title = "Internal server error.",
            // Imposta il codice HTTP 500 per un errore interno del server
            Status = StatusCodes.Status500InternalServerError,
            // Associa l'errore al percorso della richiesta HTTP
            Instance = context.Request.Path
        };

        // Imposta il codice di stato HTTP 500 nella risposta
        context.Response.StatusCode = StatusCodes.Status500InternalServerError;
        // Serializza e invia la risposta di errore in formato JSON
        await context.Response.WriteAsJsonAsync(fallback, cancellationToken);
        // Segnala che l'eccezione è stata gestita
        return true;
    }
}