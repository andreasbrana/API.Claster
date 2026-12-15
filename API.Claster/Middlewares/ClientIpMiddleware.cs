// Dichiara lo spazio dei nomi dei middleware di CLASTER
namespace API.Claster.Middlewares;

// Definisce il middleware per la rilevazione dell'indirizzo IP del client
public class ClientIpMiddleware
{
    // Memorizza il riferimento al componente successivo della pipeline HTTP
    private readonly RequestDelegate _successivo;

    // Inizializza il middleware con il componente successivo della pipeline
    public ClientIpMiddleware(RequestDelegate successivo)
    {
        // Memorizza il delegato associato al componente successivo
        _successivo = successivo;
    }

    // Esegue il middleware per ogni richiesta HTTP ricevuta
    public Task InvokeAsync(HttpContext contesto)
    {
        // Recupera l'indirizzo IP remoto associato alla connessione HTTP
        var indirizzoIp = contesto.Connection.RemoteIpAddress;

        // Converte l'indirizzo IPv4 rappresentato in formato IPv6 nel formato IPv4
        if (indirizzoIp?.IsIPv4MappedToIPv6 == true)
        {
            indirizzoIp = indirizzoIp.MapToIPv4();
        }

        // Converte l'indirizzo IP in stringa oppure utilizza un valore convenzionale
        var indirizzoIpFormattato = indirizzoIp?.ToString() ?? "unknown";

        // Registra il callback da eseguire prima dell'invio della risposta HTTP
        contesto.Response.OnStarting(() =>
        {
            // Aggiunge l'indirizzo IP del client all'header HTTP X-Client-IP
            contesto.Response.Headers["X-Client-IP"] = indirizzoIpFormattato;

            // Restituisce un task già completato per terminare il callback
            return Task.CompletedTask;
        });

        // Passa il controllo al middleware successivo della pipeline
        return _successivo(contesto);
    }
}
