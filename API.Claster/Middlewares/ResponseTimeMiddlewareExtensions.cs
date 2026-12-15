// Dichiara lo spazio dei nomi dei middleware di CLASTER
namespace API.Claster.Middlewares;

// Definisce i metodi di estensione per la registrazione del middleware
public static class ResponseTimeMiddlewareExtensions
{
    // Espone il metodo di estensione per la registrazione del middleware
    public static IApplicationBuilder UseResponseTime(this IApplicationBuilder app)
    {
        // Registra il middleware per il calcolo del tempo di risposta
        return app.UseMiddleware<ResponseTimeMiddleware>();
    }
}