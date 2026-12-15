// Dichiara lo spazio dei nomi dei middleware di CLASTER
namespace API.Claster.Middlewares;

// Definisce i metodi di estensione per la registrazione del middleware
public static class ClientIpMiddlewareExtensions
{
    // Espone il metodo di estensione per la registrazione del middleware
    public static IApplicationBuilder UseClientIp(this IApplicationBuilder app)
    {
        // Registra il middleware per la rilevazione dell'indirizzo IP del client
        return app.UseMiddleware<ClientIpMiddleware>();
    }
}
