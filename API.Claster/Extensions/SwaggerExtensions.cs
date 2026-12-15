// Importa i tipi per la definizione dei metadati OpenAPI
// Compatibile con Microsoft.OpenApi 1.x e Swashbuckle.AspNetCore 9.x
using Microsoft.OpenApi.Models;
using API.Claster.Security.Authentication;
using API.Claster.Filters;
using API.Claster.Examples;

// Dichiara lo spazio dei nomi delle estensioni di CLASTER
namespace API.Claster.Extensions;

// Definisce i metodi di estensione per la configurazione di Swagger
public static class SwaggerExtensions
{
    // Espone il metodo di estensione per la registrazione e la configurazione dei servizi Swagger
    public static IServiceCollection AddClasterSwagger(this IServiceCollection services)
    {
        // Aggiunge e configura il servizio Swagger/OpenAPI per la documentazione dell'API
        // Condivide la serializzazione degli esempi tra i filtri OpenAPI.
        services.AddSingleton<SwaggerExampleSerializer>();

        services.AddSwaggerGen(options =>
        {
            // Registra il documento OpenAPI e ne configura i metadati descrittivi
            options.SwaggerDoc("v1", new OpenApiInfo
            {
                // Specifica il titolo dell'API per la documentazione Swagger
                Title = "CLASTER Project API",

                // Specifica la versione dell'API per la documentazione Swagger
                Version = "1.0",

                // Specifica la descrizione del progetto CLASTER,
                // delle finalità dell'API e dell'attribuzione
                // istituzionale dello sviluppo tecnologico.
                Description = @"
[CLASTER Project](https://interreg-marittimo.eu/web/claster)
(Compatibility and Sustainability of Port Noise), co-funded
by the Interreg Italy-France Maritime 2021–2027 Programme,
aimed at reducing the noise impact of port activities and
road traffic in surrounding urban areas through the development
of Intelligent Transport Systems (ITS) and innovative tools
for monitoring and sustainable mobility management.

The API enables the [Municipality of Pisa](https://www.comune.pisa.it)
to receive and ingest periodic road traffic analyses produced by
[ARPAT](https://www.arpat.toscana.it) for the Marina
di Pisa pilot area, using traffic simulations with
[SUMO](https://eclipse.dev/sumo) and acoustic modelling with
[NoiseModelling](https://noise-planet.org/noisemodelling.html).

The data include, for each road traffic direction and reference
time window, travel times, average speeds, congestion levels,
traffic and noise quality indicators, overall ratings and
direction rankings, supporting environmental monitoring
and sustainable mobility strategies.

The RESTful API and its Swagger UI were developed by
[Dr. Andrea Sbrana](https://github.com/andreasbrana),
Head of the Environmental Information System Unit (SIA)
of the Municipality of Pisa.

*Interface icons are provided by [Lucide](https://lucide.dev),
an open-source icon library distributed under the
[ISC and MIT licenses](https://lucide.dev/license).*"
            });

            // Abilita gli attributi di annotazione Swagger
            // per personalizzare la documentazione OpenAPI.
            options.EnableAnnotations();

            // Documenta gli schemi di risposta appartenenti ad ASP.NET Core.
            options.SchemaFilter<FrameworkSchemaDescriptionFilter>();

            // Genera esempi tipizzati per modelli, richieste e risposte.
            options.SchemaFilter<SwaggerSchemaExampleFilter>();
            options.RequestBodyFilter<SwaggerRequestExampleFilter>();
            options.OperationFilter<SwaggerResponseExampleFilter>();

            // Documenta l'autenticazione applicativa mediante header X-API-Key.
            options.AddSecurityDefinition(ApiKeyDefaults.Scheme, new OpenApiSecurityScheme
            {
                Type = SecuritySchemeType.ApiKey,
                Name = ApiKeyDefaults.HeaderName,
                In = ParameterLocation.Header,
                Description = "Enter the API key assigned to your application."
            });

            // Associa il requisito di sicurezza alle operazioni protette.
            options.OperationFilter<ApiKeySecurityOperationFilter>();

            // Abilita il riconoscimento dei tipi riferimento
            // non nullable durante la generazione dello schema OpenAPI
            options.SupportNonNullableReferenceTypes();

            // Configura l'ordinamento delle operazioni documentate
            // in Swagger in base alla tipologia di metodo HTTP,
            // anziché utilizzare il solo ordinamento per percorso.
            //
            // Gli endpoint GET destinati alla verifica dello stato
            // sono collocati dopo gli altri endpoint GET.
            //
            // A parità di priorità, le operazioni vengono ordinate
            // alfabeticamente in base al relativo percorso.
            options.OrderActionsBy(apiDesc =>
            {
                // Acquisisce il metodo HTTP dell'operazione
                var method = apiDesc.HttpMethod?.ToUpperInvariant();

                // Acquisisce il percorso relativo dell'endpoint
                var path = apiDesc.RelativePath ?? "";

                // Determina la priorità di ordinamento
                int priority = (
                    method,
                    path.EndsWith("/status", StringComparison.OrdinalIgnoreCase)
                ) switch
                {
                    ("POST", _) => 1,
                    ("GET", false) => 2,
                    ("GET", true) => 3,
                    ("PUT", _) => 4,
                    ("DELETE", _) => 5,
                    _ => 99
                };

                // Restituisce la chiave composta di ordinamento
                return priority.ToString("D2") + "_" + path;
            });
        });

        // Restituisce la collezione dei servizi configurati
        return services;
    }

    // Espone il metodo di estensione per la registrazione dei middleware Swagger
    public static WebApplication UseClasterSwagger(this WebApplication app)
    {
        // Abilita Swagger in Development oppure quando esplicitamente
        // previsto dalla configurazione applicativa.
        if (app.Environment.IsDevelopment() ||
            app.Configuration.GetValue<bool>("Swagger:Enabled"))
        {
            // Registra il middleware per l'esposizione del documento OpenAPI
            app.UseSwagger();

            // Registra il middleware per l'esposizione dell'interfaccia Swagger UI
            app.UseSwaggerUI(options =>
            {
                // Utilizza un percorso relativo per supportare anche
                // il deployment in sotto-applicazioni IIS.
                options.SwaggerEndpoint(
                    "./v1/swagger.json",
                    "CLASTER Project API v1");

                // Impostazione del titolo della pagina dell'interfaccia Swagger UI.
                options.DocumentTitle = "CLASTER Project API";

                // Personalizzazione dell'interfaccia Swagger UI
                // per nascondere la barra superiore e il link al JSON OpenAPI.
                options.HeadContent = @"
                <style>

                    /* Hide Swagger UI top bar */
                    .swagger-ui .topbar {
                        display: none !important;
                    }

                    /* Hide OpenAPI JSON specification link */
                    /* .swagger-ui .info hgroup.main a {
                        display: none !important;
                    } */

                </style>";

                // Carica il foglio di stile personalizzato
                // per la definizione del layout istituzionale CLASTER.
                options.InjectStylesheet(
                    "../swagger-branding/custom.css?v=1.2");

                // Carica il foglio di stile dedicato alle icone SVG
                // delle singole operazioni documentate in Swagger UI.
                options.InjectStylesheet(
                    "../swagger-branding/operation-icons.css?v=1.0");

                // Carica gli stili per le descrizioni e le icone degli schemi.
                options.InjectStylesheet(
                    "../swagger-branding/schema-descriptions.css?v=1.0");

                // Carica lo script JavaScript per la generazione
                // dell'intestazione istituzionale e dei relativi loghi.
                options.InjectJavascript(
                    "../swagger-branding/custom.js");

                // Carica la personalizzazione delle intestazioni degli schemi.
                options.InjectJavascript(
                    "../swagger-branding/schema-descriptions.js?v=1.0");

                // Acquisisce il template HTML originale di Swagger UI.
                var originalIndexStream = options.IndexStream;

                // Inserisce il criterio di ordinamento lato client
                // dopo il caricamento della libreria Swagger UI
                // e prima dell'esecuzione dello script di inizializzazione.
                options.IndexStream = () =>
                {
                    // Acquisisce lo stream del template HTML originale di Swagger UI.
                    using var stream = originalIndexStream();

                    // Legge il contenuto dello stream in un oggetto StreamReader.
                    using var reader = new StreamReader(stream);

                    // Legge l'intero contenuto del template HTML originale.
                    var html = reader.ReadToEnd();

                    // Sostituisce le favicon predefinite di Swagger UI
                    // con la favicon personalizzata del progetto CLASTER.
                    html = html.Replace(
                        "<link rel=\"icon\" type=\"image/png\" href=\"./favicon-32x32.png\" sizes=\"32x32\" />",
                        "<link rel=\"icon\" type=\"image/svg+xml\" href=\"../swagger-branding/images/favicon.svg?v=1.0\" sizes=\"any\" />",
                        StringComparison.Ordinal);
                    html = html.Replace(
                        "<link rel=\"icon\" type=\"image/png\" href=\"./favicon-16x16.png\" sizes=\"16x16\" />",
                        string.Empty,
                        StringComparison.Ordinal);

                    // Individua il punto di inizializzazione di Swagger UI.
                    const string marker = "<script src=\"index.js\"";

                    // Verifica la compatibilità del template HTML.
                    if (!html.Contains(marker, StringComparison.Ordinal))
                    {
                        throw new InvalidOperationException(
                            "Impossibile individuare lo script di " +
                            "inizializzazione di Swagger UI.");
                    }

                    // Predispone il caricamento dello script personalizzato.
                    const string replacement =
                        "<script src=\"../swagger-branding/" +
                        "operations-sorter.js?v=1.0\" " +
                        "charset=\"utf-8\"></script>\n" +
                        marker;

                    // Inserisce lo script prima dell'inizializzazione.
                    html = html.Replace(
                        marker,
                        replacement,
                        StringComparison.Ordinal);

                    // Restituisce il template HTML personalizzato.
                    return new MemoryStream(
                        System.Text.Encoding.UTF8.GetBytes(html));
                };

                // Disabilita l'espansione iniziale dei gruppi
                // e delle operazioni dell'API.
                options.DocExpansion(
                    Swashbuckle.AspNetCore.SwaggerUI.DocExpansion.None);
            });
        }

        // Restituisce l'applicazione web configurata
        return app;
    }

}

