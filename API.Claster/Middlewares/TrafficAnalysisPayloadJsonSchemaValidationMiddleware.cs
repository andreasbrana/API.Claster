// Importa i tipi per l'elaborazione dei documenti JSON.
using System.Text.Json;
// Importa i risultati della validazione JSON Schema.
using Json.Schema;
// Importa il servizio di validazione dello schema.
using API.Claster.Services;

// Dichiara lo spazio dei nomi dei middleware di CLASTER
namespace API.Claster.Middlewares;

/// <summary>
/// Valida il documento JSON originario prima che
/// ASP.NET Core effettui il binding verso i DTO.
/// </summary>
public sealed class TrafficAnalysisPayloadJsonSchemaValidationMiddleware
{
    // Endpoint interessato dalla validazione.
    private const string TrafficAnalysisPayloadEndpoint =
        "/api/claster/traffic-analysis/payload";

    // Componente successiva della pipeline HTTP.
    private readonly RequestDelegate _next;

    public TrafficAnalysisPayloadJsonSchemaValidationMiddleware(
        RequestDelegate next)
    {
        ArgumentNullException.ThrowIfNull(next);

        _next = next;
    }

    /// <summary>
    /// Intercetta e valida le richieste di acquisizione CLASTER.
    /// </summary>
    public async Task InvokeAsync(
        HttpContext context,
        TrafficAnalysisPayloadJsonSchemaValidator validator)
    {
        // ---------------------------------------------------------
        // 1. Individuazione della richiesta da validare
        // ---------------------------------------------------------

        string requestPath =
            context.Request.Path.Value?.TrimEnd('/') ?? "";

        bool isPayloadRequest =
            HttpMethods.IsPost(context.Request.Method) &&
            string.Equals(
                requestPath,
                TrafficAnalysisPayloadEndpoint,
                StringComparison.OrdinalIgnoreCase);

        // Le altre richieste non sono interessate
        // dalla validazione dello schema CLASTER.
        if (!isPayloadRequest)
        {
            await _next(context);
            return;
        }

        CancellationToken cancellationToken =
            context.RequestAborted;

        cancellationToken.ThrowIfCancellationRequested();

        // ---------------------------------------------------------
        // 2. Verifica del Content-Type
        // ---------------------------------------------------------

        if (!context.Request.HasJsonContentType())
        {
            await Results.Problem(
                statusCode:
                    StatusCodes.Status415UnsupportedMediaType,
                title: "Unsupported media type.",
                detail: "The request body must contain JSON.")
                .ExecuteAsync(context);

            return;
        }

        // ---------------------------------------------------------
        // 3. Abilitazione della rilettura del body
        // ---------------------------------------------------------

        // Consente al middleware di leggere il body
        // senza impedirne il successivo utilizzo
        // da parte del model binding.
        context.Request.EnableBuffering();

        // Memorizza la posizione iniziale dello stream.
        long originalPosition =
            context.Request.Body.Position;

        // ---------------------------------------------------------
        // 4. Lettura e validazione del documento JSON
        // ---------------------------------------------------------

        try
        {
            using JsonDocument document =
                await JsonDocument.ParseAsync(
                    context.Request.Body,
                    new JsonDocumentOptions
                    {
                        AllowTrailingCommas = false,
                        CommentHandling = JsonCommentHandling.Disallow,
                        MaxDepth = 64
                    },
                    cancellationToken);

            // Controllo applicativo aggiuntivo:
            // rifiuta proprietà duplicate nel documento.
            string? duplicateError =
                FindDuplicateProperty(document.RootElement, "");

            if (duplicateError is not null)
            {
                await Results.ValidationProblem(
                    new Dictionary<string, string[]>
                    {
                        ["$"] = new[] { duplicateError }
                    },
                    title: "Duplicate JSON property.")
                    .ExecuteAsync(context);

                return;
            }

            // Valutazione rispetto al JSON Schema ufficiale.
            EvaluationResults validationResult =
                validator.Validate(document.RootElement);

            if (!validationResult.IsValid)
            {
                // Estrae i dettagli degli errori rilevati.
                Dictionary<string, string[]> errors =
                    ExtractValidationErrors(validationResult);

                // Restituisce HTTP 400 Bad Request.
                await Results.ValidationProblem(
                    errors,
                    title: "JSON Schema validation failed.",
                    detail: "The request body does not conform " +
                            "to the CLASTER JSON Schema.")
                    .ExecuteAsync(context);

                return;
            }
        }
        catch (JsonException)
        {
            // Gestione del JSON sintatticamente non valido.
            await Results.ValidationProblem(
                new Dictionary<string, string[]>
                {
                    ["$"] = new[]
                    {
                        "The request body contains invalid JSON."
                    }
                },
                title: "Invalid JSON request.")
                .ExecuteAsync(context);

            return;
        }
        finally
        {
            // Ripristina sempre la posizione dello stream,
            // anche in presenza di errori di validazione.
            context.Request.Body.Position = originalPosition;
        }

        // ---------------------------------------------------------
        // 5. Prosecuzione della pipeline HTTP
        // ---------------------------------------------------------

        // Il documento ha superato la validazione formale.
        // ASP.NET Core può ora effettuare il binding dei DTO
        // e invocare l'endpoint di acquisizione.
        await _next(context);
    }

    // =============================================================
    // 6. ESTRAZIONE DEGLI ERRORI DI VALIDAZIONE
    // =============================================================

    private static Dictionary<string, string[]>
        ExtractValidationErrors(EvaluationResults result)
    {
        var errors =
            new Dictionary<string, List<string>>(
                StringComparer.Ordinal);

        CollectErrors(result, errors);

        // Messaggio di fallback nel caso in cui
        // il validatore non abbia restituito dettagli.
        if (errors.Count == 0)
        {
            errors["$"] = new List<string>
            {
                "The payload does not conform to the JSON Schema."
            };
        }

        return errors.ToDictionary(
            item => item.Key,
            item => item.Value.Distinct().ToArray(),
            StringComparer.Ordinal);
    }

    private static void CollectErrors(
        EvaluationResults result,
        Dictionary<string, List<string>> errors)
    {
        // Considera esclusivamente le valutazioni non valide.
        if (result.IsValid)
            return;

        if (result.Errors is not null &&
            result.Errors.Count > 0)
        {
            // Il percorso è espresso come JSON Pointer.
            string path = result.InstanceLocation.ToString();

            if (string.IsNullOrEmpty(path))
                path = "$";

            if (!errors.TryGetValue(path, out var messages))
            {
                messages = new List<string>();
                errors[path] = messages;
            }

            foreach (var error in result.Errors)
            {
                messages.Add($"{error.Key}: {error.Value}");
            }
        }

        // Esamina le valutazioni annidate.
        if (result.Details is not null)
        {
            foreach (var detail in result.Details)
            {
                CollectErrors(detail, errors);
            }
        }
    }

    // =============================================================
    // 7. CONTROLLO DELLE PROPRIETÀ DUPLICATE
    // =============================================================

    private static string? FindDuplicateProperty(
        JsonElement element,
        string path)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            var propertyNames =
                new HashSet<string>(StringComparer.Ordinal);

            foreach (JsonProperty property
                in element.EnumerateObject())
            {
                string propertyPath =
                    path + "/" + EscapeJsonPointer(property.Name);

                if (!propertyNames.Add(property.Name))
                {
                    return $"Duplicate property at '{propertyPath}'.";
                }

                string? error = FindDuplicateProperty(
                    property.Value,
                    propertyPath);

                if (error is not null)
                    return error;
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            int index = 0;

            foreach (JsonElement item in element.EnumerateArray())
            {
                string? error = FindDuplicateProperty(
                    item,
                    $"{path}/{index}");

                if (error is not null)
                    return error;

                index++;
            }
        }

        return null;
    }

    private static string EscapeJsonPointer(string value)
    {
        return value
            .Replace("~", "~0")
            .Replace("/", "~1");
    }
}
