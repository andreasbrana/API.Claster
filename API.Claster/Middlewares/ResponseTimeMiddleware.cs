// Importa i tipi per la diagnostica e la misurazione dei tempi
using System.Diagnostics;
// Importa i tipi per la gestione delle impostazioni culturali
using System.Globalization;

// Dichiara lo spazio dei nomi dei middleware di CLASTER
namespace API.Claster.Middlewares;

// Definisce la logica del middleware per il calcolo del tempo di risposta
public class ResponseTimeMiddleware
{
    // Memorizza il riferimento al componente successivo della pipeline HTTP
    private readonly RequestDelegate _successivo;

    // Inizializza il middleware con il componente successivo della pipeline
    public ResponseTimeMiddleware(RequestDelegate successivo)
    {
        // Memorizza il delegato associato al componente successivo
        _successivo = successivo;
    }

    // Esegue il middleware per ogni richiesta HTTP ricevuta
    public Task InvokeAsync(HttpContext contesto)
    {
        // Avvia il cronometro per misurare il tempo di elaborazione della richiesta
        var cronometro = Stopwatch.StartNew();

        // Registra il callback da eseguire prima dell'invio della risposta HTTP
        contesto.Response.OnStarting(() =>
        {
            // Arresta il cronometro prima dell'invio della risposta
            cronometro.Stop();

            // Converte il tempo trascorso in secondi con tre cifre decimali
            var tempoFormattato = cronometro.Elapsed.TotalSeconds.ToString("F3", CultureInfo.InvariantCulture);

            // Aggiunge il tempo di risposta all'header HTTP X-Response-Time
            contesto.Response.Headers.Append("X-Response-Time", $"{tempoFormattato}s");

            // Restituisce un task già completato per terminare il callback
            return Task.CompletedTask;
        });

        // Passa il controllo al middleware successivo della pipeline
        return _successivo(contesto);
    }
}
