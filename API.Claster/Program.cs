
// Importa le definizioni degli endpoint di CLASTER
using API.Claster.Endpoints;
// Importa i gestori delle eccezioni di CLASTER
using API.Claster.ExceptionHandlers;
// Importa i metodi di estensione di CLASTER
using API.Claster.Extensions;
// Importa i middleware personalizzati di CLASTER
using API.Claster.Middlewares;
// Importa i componenti di persistenza di CLASTER
using API.Claster.Repositories;
// Importa i servizi applicativi di CLASTER
using API.Claster.Services;

// Dichiara lo spazio dei nomi principale di CLASTER
namespace API.Claster;

// Definisce la classe principale dell'applicazione
public partial class Program
{
    // Definisce il metodo di ingresso dell'applicazione
    public static void Main(string[] args)
    {
        // Inizializza il builder per la configurazione dell'applicazione web
        var builder = WebApplication.CreateBuilder(args);

        /*********************************************************************
         * 1. Configurazione dell'host
         *********************************************************************/
        // Configura la validazione preventiva delle dipendenze applicative
        builder.Host.UseDefaultServiceProvider(options =>
        {
            // Abilita la validazione dei cicli di vita dei servizi
            options.ValidateScopes = true;

            // Abilita la validazione dei servizi durante la costruzione del contenitore
            options.ValidateOnBuild = true;
        });

        /*********************************************************************
         * 2. Configurazione del server web
         *********************************************************************/
        // Configura le opzioni del server web Kestrel
        builder.ConfigureClasterKestrel();

        /*********************************************************************
         * 3. Registrazione dei servizi dell'applicazione
         *********************************************************************/
        // Registra il validatore del JSON Schema ufficiale CLASTER.
        builder.Services.AddSingleton<TrafficAnalysisPayloadJsonSchemaValidator>();

        // Registra il servizio per la gestione centralizzata delle eccezioni
        builder.Services.AddExceptionHandler<GlobalExceptionHandler>();

        // Registra il servizio per la generazione delle risposte Problem Details
        builder.Services.AddProblemDetails();

        // Registra i servizi per l'esplorazione degli endpoint dell'API
        builder.Services.AddEndpointsApiExplorer();

        // Registra i servizi per la generazione della documentazione OpenAPI
        builder.Services.AddClasterSwagger();

        // Registra lo schema di autenticazione API Key e le policy CLASTER.
        builder.Services.AddClasterAuthentication(builder.Configuration);
        builder.Services.AddClasterAuthorization();

        // Modalità anonima esclusivamente in Development, fissata all'avvio.
        bool allowAnonymousInDevelopment =
            builder.Environment.IsDevelopment() &&
            builder.Configuration.GetValue<bool>("Security:AllowAnonymousInDevelopment");

        // Acquisizione documentale RAW: attivazione esplicita solo dopo il collaudo SQL.
        bool rawAcquisitionEnabled =
            builder.Configuration.GetValue<bool>("RawAcquisition:Enabled");
        if (rawAcquisitionEnabled)
        {
            builder.Services.AddScoped<RawPayloadReceptionRepository>();
        }

        // Registra il repository per la persistenza dei payload di analisi del traffico
        builder.Services.AddScoped<ITrafficAnalysisPayloadRepository, TrafficAnalysisPayloadRepository>();

        // Registra il servizio applicativo per la gestione dei payload di analisi del traffico
        builder.Services.AddScoped<ITrafficAnalysisPayloadService, TrafficAnalysisPayloadService>();

        /*********************************************************************
         * 4. Costruzione dell'applicazione
         *********************************************************************/
        // Costruisce l'applicazione web con i servizi configurati
        var app = builder.Build();

        // Forza l'istanziazione del validatore JSON Schema
        // durante la fase di avvio dell'applicazione.
        //
        // Questa operazione consente di rilevare immediatamente
        // eventuali problemi relativi alla disponibilità,
        // accessibilità o caricabilità del file JSON Schema,
        // evitando che si manifestino soltanto alla ricezione
        // del primo payload trasmesso da ARPAT.
        //
        // In caso di errore durante il caricamento dello schema,
        // l'applicazione non viene avviata.
        _ = app.Services.GetRequiredService<TrafficAnalysisPayloadJsonSchemaValidator>();

        /*********************************************************************
         * 5. Configurazione della pipeline HTTP
         *********************************************************************/
        // Registra il middleware per la gestione centralizzata delle eccezioni
        app.UseExceptionHandler();

        // Registra il middleware per la gestione delle risposte HTTP di errore prive di corpo
        app.UseStatusCodePages();

        // Limita l'intera pipeline alle connessioni locali dirette quando
        // l'accesso anonimo è consentito, prima di Swagger e del routing.
        if (allowAnonymousInDevelopment)
            app.UseMiddleware<LocalDevelopmentAccessMiddleware>();

        // Registra il middleware per il reindirizzamento delle richieste HTTP verso HTTPS
        app.UseHttpsRedirection();

        // Registra il middleware per la misurazione del tempo di risposta
        app.UseResponseTime();

        // Registra il middleware per l'esposizione dell'indirizzo IP del client
        app.UseClientIp();

        // Registra il middleware per la gestione dei file statici
        app.UseStaticFiles();

        // Registra i middleware per l'esposizione della documentazione OpenAPI in ambiente di sviluppo
        app.UseClasterSwagger();

        // Seleziona l'endpoint prima di verificare le relative autorizzazioni.
        app.UseRouting();

        // Identifica il client e verifica le policy prima della lettura del payload.
        app.UseAuthentication();
        app.UseAuthorization();

        // Acquisisce il body autorizzato prima della validazione e del binding.
        if (rawAcquisitionEnabled)
            app.UseMiddleware<RawPayloadReceptionMiddleware>(allowAnonymousInDevelopment);

        // Registra il middleware per la validazione formale
        // del documento JSON originario rispetto al JSON Schema
        // ufficiale del progetto CLASTER.
        //
        // Il middleware intercetta esclusivamente le richieste
        // POST destinate all'endpoint di acquisizione dei payload
        // di analisi del traffico.
        //
        // La validazione viene effettuata prima che ASP.NET Core
        // proceda alla deserializzazione del documento JSON
        // nel DTO TrafficAnalysisPayload.
        //
        // In caso di mancata conformità, il middleware interrompe
        // la pipeline HTTP e restituisce una risposta di errore
        // senza invocare l'endpoint di acquisizione.
        //
        // In caso di conformità, il middleware ripristina
        // la posizione dello stream della richiesta e consente
        // la prosecuzione della normale elaborazione.
        //app.UseMiddleware<TrafficAnalysisPayloadJsonSchemaValidationMiddleware>();

        /*********************************************************************
         * 6. Mappatura degli endpoint per responsabilità
         *********************************************************************/

        // Registra un avviso esplicito quando l'accesso anonimo locale
        // è temporaneamente consentito in Development.
        if (allowAnonymousInDevelopment)
        {
            app.Logger.LogWarning(
                "CLASTER API: anonymous local endpoint access is enabled in Development. " +
                "Use direct localhost access only, without reverse proxies. RAW enabled: {RawEnabled}.",
                rawAcquisitionEnabled);
        }

        // Mappa gli endpoint dedicati al payload di analisi del traffico.
        app.MapTrafficAnalysisPayloadEndpoints(
            allowAnonymous: allowAnonymousInDevelopment);

        /*********************************************************************
         * 7. Avvio dell'applicazione
         *********************************************************************/
        // Avvia il server web e rimane in ascolto delle richieste HTTP
        app.Run();
    }
}
