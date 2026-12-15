using System.Net;

namespace API.Claster.Middlewares;

/// <summary>
/// Limita la modalità anonima di Development alle connessioni locali dirette.
/// Non utilizzare questa modalità dietro un reverse proxy, tunnel o port forwarding.
/// </summary>
public sealed class LocalDevelopmentAccessMiddleware
{
    private readonly RequestDelegate _next;

    public LocalDevelopmentAccessMiddleware(RequestDelegate next)
    {
        _next = next;
    }

    public async Task InvokeAsync(HttpContext context)
    {
        if (!IsLocalRequest(context))
        {
            await Results.Problem(
                statusCode: StatusCodes.Status403Forbidden,
                title: "Anonymous development mode is restricted to direct localhost access.")
                .ExecuteAsync(context);
            return;
        }

        await _next(context);
    }

    internal static bool IsLocalRequest(HttpContext context)
    {
        // Verifica gli indirizzi della connessione, non gli header del client.
        if (!IsLoopback(context.Connection.RemoteIpAddress) ||
            !IsLoopback(context.Connection.LocalIpAddress))
        {
            return false;
        }

        // Rifiuta indicazioni di inoltro. Non prova l'assenza di proxy:
        // utilizzare esclusivamente Kestrel diretto.
        var headers = context.Request.Headers;
        if (headers.ContainsKey("Forwarded") ||
            headers.Keys.Any(name =>
                name.StartsWith("X-Forwarded-", StringComparison.OrdinalIgnoreCase)))
        {
            return false;
        }

        // Evita anche richieste con Host non locale (es. DNS rebinding).
        string host = context.Request.Host.Host;
        return string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase) ||
            (IPAddress.TryParse(host.Trim('[', ']'), out IPAddress? hostAddress) &&
             IsLoopback(hostAddress));
    }

    private static bool IsLoopback(IPAddress? address)
    {
        if (address is null)
            return false;

        if (address.IsIPv4MappedToIPv6)
            address = address.MapToIPv4();

        return IPAddress.IsLoopback(address);
    }
}
