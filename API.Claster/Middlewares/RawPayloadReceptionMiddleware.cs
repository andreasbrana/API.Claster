using API.Claster.Repositories;
using Microsoft.AspNetCore.Routing;

namespace API.Claster.Middlewares;

/// <summary>Conserva i byte del body HTTP prima di qualsiasi parsing JSON.</summary>
public sealed class RawPayloadReceptionMiddleware
{
    private readonly RequestDelegate _next;
    private readonly ILogger<RawPayloadReceptionMiddleware> _logger;
    private readonly bool _allowAnonymousInDevelopment;

    // Identifica la ricezione nella richiesta corrente per le fasi successive.
    public static readonly object ReceptionIdKey = new();

    public RawPayloadReceptionMiddleware(
        RequestDelegate next, bool allowAnonymousInDevelopment,
        ILogger<RawPayloadReceptionMiddleware> logger)
    {
        _next = next;
        _logger = logger;
        _allowAnonymousInDevelopment = allowAnonymousInDevelopment;
    }

    public async Task InvokeAsync(
        HttpContext context, RawPayloadReceptionRepository repository)
    {
        // Il nome identifica l'endpoint reale anche con PathBase/reverse proxy.
        string? endpointName = context.GetEndpoint()?.Metadata
            .GetMetadata<IEndpointNameMetadata>()?.EndpointName;

        if (!HttpMethods.IsPost(context.Request.Method) ||
            !string.Equals(endpointName, "CreateTrafficAnalysisPayload", StringComparison.Ordinal))
        {
            await _next(context);
            return;
        }

        // Difesa aggiuntiva: il middleware è collocato dopo UseAuthorization.
        // L'eccezione anonima è limitata al collaudo Development locale.
        bool anonymousLocalTest = _allowAnonymousInDevelopment &&
            LocalDevelopmentAccessMiddleware.IsLocalRequest(context);
        if (!context.User.Identities.Any(identity => identity.IsAuthenticated) &&
            !anonymousLocalTest)
        {
            await Results.Problem(statusCode: StatusCodes.Status401Unauthorized,
                title: "Authentication required.").ExecuteAsync(context);
            return;
        }

        // Solo richieste JSON ammissibili. Conserviamo anche JSON vuoto o malformato.
        if (!context.Request.HasJsonContentType())
        {
            await Results.Problem(statusCode: StatusCodes.Status415UnsupportedMediaType,
                title: "Unsupported media type.").ExecuteAsync(context);
            return;
        }

        DateTimeOffset receivedAt = DateTimeOffset.UtcNow;
        const int maxBytes = RawPayloadReceptionRepository.MaxPayloadBytes;
        if (context.Request.ContentLength is long length && length > maxBytes)
        {
            await RejectOversizeAsync(context);
            return;
        }

        // Limite applicato anche ai body senza Content-Length.
        // Non vengono mai archiviati documenti parziali.
        using var buffer = new MemoryStream();
        byte[] chunk = new byte[8192];
        while (true)
        {
            int read = await context.Request.Body.ReadAsync(
                chunk.AsMemory(), context.RequestAborted);
            if (read == 0)
                break;

            if (buffer.Length + read > maxBytes)
            {
                await RejectOversizeAsync(context);
                return;
            }

            buffer.Write(chunk, 0, read);
        }

        byte[] rawPayload = buffer.ToArray();

        // Dopo la lettura completa, la conservazione non dipende dalla connessione
        // HTTP del produttore; il timeout limita il tentativo SQL.
        using var persistenceTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        long receptionId = await repository.RegisterAsync(
            rawPayload, receivedAt, persistenceTimeout.Token);

        context.Items[ReceptionIdKey] = receptionId;
        _logger.LogInformation("RAW reception registered: {ReceptionId}", receptionId);

        // Se la scrittura RAW fallisce, l'eccezione interrompe la pipeline prima
        // dell'attuale repository di staging. Nessun body originale nei log.
        Stream originalBody = context.Request.Body;
        using var replay = new MemoryStream(rawPayload, writable: false);
        context.Request.Body = replay;
        try
        {
            await _next(context);
        }
        finally
        {
            context.Request.Body = originalBody;
        }
    }

    private static Task RejectOversizeAsync(HttpContext context) =>
        Results.Problem(statusCode: StatusCodes.Status413PayloadTooLarge,
            title: "Payload too large.",
            detail: "The maximum size is 1048576 bytes.")
            .ExecuteAsync(context);
}
