// Importa i tipi per l'elaborazione dei documenti JSON.
using System.Text.Json;
// Importa il motore di validazione JSON Schema.
using Json.Schema;

// Dichiara lo spazio dei nomi dei servizi applicativi di CLASTER.
namespace API.Claster.Services;

/// <summary>
/// Valida il documento JSON originario rispetto
/// al JSON Schema ufficiale del progetto CLASTER.
/// </summary>
public sealed class TrafficAnalysisPayloadJsonSchemaValidator
{
    // =============================================================
    // 1. COSTANTI DI CONFIGURAZIONE
    // =============================================================

    // Directory contenente i JSON Schema ufficiali.
    private const string SchemaDirectory = "Schemas";

    // Chiave di configurazione del nome del JSON Schema
    // definita nel file appsettings.json.
    private const string SchemaConfigurationKey =
        "JsonSchemaValidation:TrafficAnalysisPayload:FileName";

    // =============================================================
    // 2. DIPENDENZE E RISORSE
    // =============================================================

    // JSON Schema costruito una sola volta all'avvio
    // e riutilizzato per la validazione dei documenti JSON.
    private readonly JsonSchema _schema;

    // =============================================================
    // 3. COSTRUTTORE
    // =============================================================

    /// <summary>
    /// Carica e costruisce il JSON Schema ufficiale CLASTER
    /// sulla base della configurazione applicativa.
    /// </summary>
    /// <param name="environment">
    /// Ambiente di hosting dell'applicazione.
    /// </param>
    /// <param name="configuration">
    /// Configurazione dell'applicazione.
    /// </param>
    public TrafficAnalysisPayloadJsonSchemaValidator(
        IWebHostEnvironment environment,
        IConfiguration configuration)
    {
        // Verifica la disponibilità delle dipendenze.
        ArgumentNullException.ThrowIfNull(environment);
        ArgumentNullException.ThrowIfNull(configuration);

        // ---------------------------------------------------------
        // 3.1 Acquisizione della configurazione
        // ---------------------------------------------------------

        // Acquisisce il nome del JSON Schema dalla configurazione.
        string? schemaFileName =
            configuration[SchemaConfigurationKey];

        // Verifica che il parametro sia stato configurato.
        if (string.IsNullOrWhiteSpace(schemaFileName))
        {
            throw new InvalidOperationException(
                $"Missing configuration parameter: " +
                $"'{SchemaConfigurationKey}'.");
        }

        // ---------------------------------------------------------
        // 3.2 Validazione del nome del file
        // ---------------------------------------------------------

        // Verifica che il parametro contenga esclusivamente
        // il nome di un file JSON e non un percorso assoluto
        // o un percorso relativo verso altre directory.
        if (Path.IsPathRooted(schemaFileName) ||
            schemaFileName.Contains('/') ||
            schemaFileName.Contains('\\') ||
            schemaFileName.IndexOfAny(
                Path.GetInvalidFileNameChars()) >= 0 ||
            !string.Equals(
                Path.GetExtension(schemaFileName),
                ".json",
                StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException(
                $"Invalid JSON Schema file name: " +
                $"'{schemaFileName}'.");
        }

        // ---------------------------------------------------------
        // 3.3 Determinazione del percorso assoluto
        // ---------------------------------------------------------

        // Costruisce il percorso assoluto del JSON Schema
        // a partire dalla directory radice dell'applicazione.
        string schemaPath = Path.Combine(
            environment.ContentRootPath,
            SchemaDirectory,
            schemaFileName);

        // ---------------------------------------------------------
        // 3.4 Verifica della disponibilità dello schema
        // ---------------------------------------------------------

        // L'assenza del JSON Schema rappresenta un errore
        // di configurazione dell'applicazione.
        if (!File.Exists(schemaPath))
        {
            throw new FileNotFoundException(
                "The CLASTER JSON Schema file was not found.",
                schemaPath);
        }

        // ---------------------------------------------------------
        // 3.5 Caricamento del JSON Schema
        // ---------------------------------------------------------

        // Acquisisce il contenuto del file JSON Schema ufficiale.
        string schemaText = File.ReadAllText(schemaPath);

        // ---------------------------------------------------------
        // 3.6 Configurazione del motore JSON Schema
        // ---------------------------------------------------------

        // Imposta esplicitamente il dialetto Draft 2020-12,
        // poiché il JSON Schema ufficiale ARPAT del 25/11/2026
        // non contiene la dichiarazione della keyword $schema.
        var buildOptions = new BuildOptions
        {
            Dialect = Dialect.Draft202012
        };

        // ---------------------------------------------------------
        // 3.7 Costruzione del JSON Schema
        // ---------------------------------------------------------

        // Costruisce lo schema una sola volta.
        //
        // Eventuali errori di costruzione dello schema
        // impediscono la corretta inizializzazione del servizio
        // e, con l'istanziazione preventiva in Program.cs,
        // l'avvio dell'applicazione.
        _schema = JsonSchema.FromText(
            schemaText,
            buildOptions);
    }

    // =============================================================
    // 4. VALIDAZIONE DEL DOCUMENTO JSON ORIGINARIO
    // =============================================================

    /// <summary>
    /// Valida il documento JSON originario rispetto
    /// al JSON Schema ufficiale CLASTER.
    /// </summary>
    /// <remarks>
    /// Il metodo opera direttamente sul documento JsonElement,
    /// prima della deserializzazione nei DTO applicativi.
    ///
    /// Non effettua controlli semantici o contestuali,
    /// che sono demandati al servizio applicativo
    /// TrafficAnalysisPayloadService.
    ///
    /// Non effettua accessi alla base dati.
    /// </remarks>
    /// <param name="document">
    /// Documento JSON da sottoporre a validazione.
    /// </param>
    /// <returns>
    /// Risultato della valutazione, comprensivo
    /// delle eventuali violazioni del JSON Schema.
    /// </returns>
    public EvaluationResults Validate(JsonElement document)
    {
        // Crea le opzioni per la singola valutazione.
        var options = new EvaluationOptions
        {
            // Restituisce una lista dettagliata
            // dei risultati della valutazione.
            OutputFormat = OutputFormat.List,

            // Abilita la validazione dei formati
            // riconosciuti, incluso date-time.
            RequireFormatValidation = true
        };

        // Valuta direttamente il documento JSON originario.
        //
        // Non è necessaria alcuna conversione in JsonNode
        // né alcuna deserializzazione verso i DTO applicativi.
        return _schema.Evaluate(document, options);
    }
}
