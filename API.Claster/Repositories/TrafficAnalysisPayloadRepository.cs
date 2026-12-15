// Importa i modelli di trasferimento dati di CLASTER
using API.Claster.DTOs;
// Importa i contratti applicativi di CLASTER
using API.Claster.Contracts;
// Importa le opzioni di serializzazione JSON delle Minimal API di ASP.NET Core
using HttpJsonOptions = Microsoft.AspNetCore.Http.Json.JsonOptions;
// Importa i componenti per l'accesso ai dati di SQL Server
using Microsoft.Data.SqlClient;
// Importa i componenti per l'accesso alle opzioni di configurazione
using Microsoft.Extensions.Options;
// Importa i tipi per la gestione dei parametri dei comandi SQL
using System.Data;
// Importa i tipi per la serializzazione e la deserializzazione JSON
using System.Text.Json;

// Dichiara lo spazio dei nomi dei repository di CLASTER
namespace API.Claster.Repositories;

/// <summary>
/// Repository per l'accesso ai payload di analisi del traffico CLASTER
/// memorizzati nella base dati SQL Server.
/// </summary>
/// <remarks>
/// Gestisce l'acquisizione, il recupero e la cancellazione dei payload nell'area di staging.
/// Gli errori di accesso ai dati e di deserializzazione vengono propagati
/// al livello applicativo per la gestione centralizzata delle eccezioni.
/// </remarks>
public sealed class TrafficAnalysisPayloadRepository
    : ITrafficAnalysisPayloadRepository
{
    // 1. Dipendenze e configurazione del repository

    // Stringa di connessione alla base dati SQL Server di CLASTER.
    private readonly string _connectionString;

    // Opzioni di serializzazione e deserializzazione JSON condivise
    // con le Minimal API dell'applicazione.
    private readonly JsonSerializerOptions _jsonOptions;

    // 2. Costruttore

    /// <summary>
    /// Inizializza il repository acquisendo la configurazione della
    /// connessione a SQL Server e le opzioni di serializzazione JSON.
    /// </summary>
    /// <param name="configuration">
    /// Configurazione dell'applicazione contenente la stringa di connessione.
    /// </param>
    /// <param name="jsonOptions">
    /// Opzioni JSON configurate per le Minimal API di ASP.NET Core.
    /// </param>
    /// <exception cref="InvalidOperationException">
    /// La stringa di connessione ClasterSqlServer non è configurata.
    /// </exception>
    public TrafficAnalysisPayloadRepository(
        IConfiguration configuration,
        IOptions<HttpJsonOptions> jsonOptions)
    {
        // Acquisisce la stringa di connessione dalla configurazione.
        _connectionString = configuration.GetConnectionString("ClasterSqlServer")
            ?? throw new InvalidOperationException(
                "ConnectionStrings:ClasterSqlServer mancante.");

        // Acquisisce le opzioni JSON condivise con gli endpoint HTTP.
        _jsonOptions = jsonOptions.Value.SerializerOptions;
    }

    // 3. Acquisizione del payload

    /// <inheritdoc />
    public async Task<TrafficAnalysisPayloadCreateOutcome> CreateAsync(
        TrafficAnalysisPayload payload,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(payload);
        cancellationToken.ThrowIfCancellationRequested();

        // Archivia la rappresentazione normalizzata del DTO validato,
        // non il documento HTTP originario byte per byte.
        string json = SerializePayload(payload);

        await using var connection = new SqlConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);

        // La transazione serializzabile e i lock sulla chiave impediscono
        // che due acquisizioni concorrenti inseriscano lo stesso UUID.
        // Il DDL deve garantire l'unicità della colonna id.
        await using var transaction = (SqlTransaction)
            await connection.BeginTransactionAsync(
                IsolationLevel.Serializable, cancellationToken);

        string? storedJson = await ReadStoredJsonAsync(
            connection, transaction, payload.Id, cancellationToken);

        TrafficAnalysisPayloadCreateOutcome outcome;

        if (storedJson is null)
        {
            const string sql = @"
INSERT INTO [claster].[PayloadJsonStaging] ([id], [PayloadJson])
VALUES (@id, @payloadJson);";

            using var command = new SqlCommand(sql, connection, transaction);
            AddIdParameter(command, payload.Id);
            command.Parameters.Add("@payloadJson", SqlDbType.NVarChar, -1).Value = json;

            await command.ExecuteNonQueryAsync(cancellationToken);
            outcome = TrafficAnalysisPayloadCreateOutcome.Created;
        }
        else
        {
            // Normalizza anche il documento già archiviato, evitando che
            // spaziatura, ordine delle proprietà o formati equivalenti
            // siano scambiati per una modifica del contenuto applicativo.
            TrafficAnalysisPayload storedPayload =
                DeserializeStoredPayload(storedJson, payload.Id);

            cancellationToken.ThrowIfCancellationRequested();

            outcome = string.Equals(
                SerializePayload(storedPayload), json, StringComparison.Ordinal)
                ? TrafficAnalysisPayloadCreateOutcome.AlreadyExists
                : TrafficAnalysisPayloadCreateOutcome.Conflict;
        }

        // Il risultato viene comunicato soltanto dopo il commit.
        // La dismissione della transazione non confermata determina
        // il rollback in caso di eccezione.
        await transaction.CommitAsync(cancellationToken);
        return outcome;
    }

    // 4. Recupero del payload

    /// <inheritdoc />
    public async Task<TrafficAnalysisPayload?> GetAsync(
        Guid id,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        await using var connection = new SqlConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);

        string? json = await ReadStoredJsonAsync(
            connection, null, id, cancellationToken);

        if (json is null)
            return null;

        cancellationToken.ThrowIfCancellationRequested();
        return DeserializeStoredPayload(json, id);
    }

    // 5. Consultazione dello stato del payload

    /// <summary>
    /// Recupera lo stato di acquisizione, validazione ed elaborazione
    /// del payload identificato dal relativo UUID v4.
    /// </summary>
    /// <param name="id">
    /// Identificativo globale e immutabile dell'elaborazione.
    /// </param>
    /// <param name="cancellationToken">
    /// Token per l'annullamento dell'operazione.
    /// </param>
    /// <returns>
    /// I metadati relativi allo stato dell'elaborazione,
    /// se presenti; null se l'elaborazione non esiste.
    /// </returns>
    /// <remarks>
    /// Interroga la vista di consultazione degli stati
    /// appartenente allo schema claster_serving.
    ///
    /// La vista consolida le informazioni provenienti
    /// dalle entità di ricezione e di gestione delle elaborazioni.
    ///
    /// Non recupera il documento JSON originario.
    ///
    /// Gli errori di accesso alla base dati vengono propagati
    /// al gestore centralizzato delle eccezioni.
    /// </remarks>
    public async Task<TrafficAnalysisPayloadStatusResponse?> GetStatusAsync(
        Guid id,
        CancellationToken cancellationToken)
    {
        // Interrompe l'elaborazione se la richiesta è stata annullata.
        cancellationToken.ThrowIfCancellationRequested();

        // Definisce la query SQL parametrizzata per il recupero
        // dei metadati relativi all'elaborazione richiesta.
        const string sql = @"
SELECT
    [RunId],
    [SchemaVersion],
    [ReceivedAt],
    [ValidatedAt],
    [StoredAt],
    [ProcessedAt],
    [ValidationStatus],
    [ProcessingStatus],
    [ReceptionCount],
    [ValidationDetails]
FROM [claster_serving].[vw_PayloadRunStatus]
WHERE [RunId] = @id;";

        // Inizializza la connessione a SQL Server,
        // garantendone il rilascio asincrono.
        await using var connection =
            new SqlConnection(_connectionString);

        // Apre la connessione in modalità asincrona.
        await connection.OpenAsync(cancellationToken);

        // Inizializza il comando SQL associato alla connessione.
        using var command = new SqlCommand(sql, connection);

        // Associa il parametro contenente l'identificativo
        // globale dell'elaborazione.
        AddIdParameter(command, id);

        // Esegue la query e acquisisce il data reader.
        await using var reader =
            await command.ExecuteReaderAsync(
                cancellationToken);

        // Se non viene restituito alcun record,
        // l'elaborazione richiesta non risulta registrata.
        if (!await reader.ReadAsync(cancellationToken))
            return null;

        // Acquisisce gli ordinali delle colonne.
        int runIdOrdinal =
            reader.GetOrdinal("RunId");

        int schemaVersionOrdinal =
            reader.GetOrdinal("SchemaVersion");

        int receivedAtOrdinal =
            reader.GetOrdinal("ReceivedAt");

        int validatedAtOrdinal =
            reader.GetOrdinal("ValidatedAt");

        int storedAtOrdinal =
            reader.GetOrdinal("StoredAt");

        int processedAtOrdinal =
            reader.GetOrdinal("ProcessedAt");

        int validationStatusOrdinal =
            reader.GetOrdinal("ValidationStatus");

        int processingStatusOrdinal =
            reader.GetOrdinal("ProcessingStatus");

        int receptionCountOrdinal =
            reader.GetOrdinal("ReceptionCount");

        int validationDetailsOrdinal =
            reader.GetOrdinal("ValidationDetails");

        // Acquisisce l'identificativo dell'elaborazione.
        Guid runId = reader.GetGuid(runIdOrdinal);

        // Acquisisce il numero delle ricezioni associate.
        long receptionCount =
            reader.GetInt64(receptionCountOrdinal);

        // Verifica la coerenza minima dei dati restituiti.
        if (runId != id || receptionCount < 1)
        {
            throw new InvalidOperationException(
                $"Stored payload status '{id:D}' is inconsistent.");
        }

        // Costruisce il DTO di risposta utilizzando
        // le informazioni recuperate dalla vista SQL Server.
        var status = new TrafficAnalysisPayloadStatusResponse(

            Id:
                runId,

            SchemaVersion:
                reader.GetString(schemaVersionOrdinal),

            ReceivedAt:
                ReadUtcDateTimeOffset(
                    reader,
                    receivedAtOrdinal),

            ValidatedAt:
                ReadNullableUtcDateTimeOffset(
                    reader,
                    validatedAtOrdinal),

            StoredAt:
                ReadNullableUtcDateTimeOffset(
                    reader,
                    storedAtOrdinal),

            ProcessedAt:
                ReadNullableUtcDateTimeOffset(
                    reader,
                    processedAtOrdinal),

            ValidationStatus:
                reader.GetString(validationStatusOrdinal),

            ProcessingStatus:
                reader.GetString(processingStatusOrdinal),

            ReceptionCount:
                receptionCount,

            ValidationDetails:
                reader.IsDBNull(validationDetailsOrdinal)
                    ? null
                    : reader.GetString(validationDetailsOrdinal)
        );

        // La vista deve restituire una sola riga
        // per ogni identificativo di elaborazione.
        if (await reader.ReadAsync(cancellationToken))
        {
            throw new InvalidOperationException(
                $"Multiple status records found for payload '{id:D}'.");
        }

        // Restituisce lo stato dell'elaborazione.
        return status;
    }

    // 6. Cancellazione del payload

    /// <summary>
    /// Cancella il payload di analisi del traffico identificato dal relativo UUID.
    /// </summary>
    /// <param name="id">
    /// Identificativo univoco UUID v4 del payload da cancellare.
    /// </param>
    /// <param name="cancellationToken">
    /// Token per l'annullamento dell'operazione.
    /// </param>
    /// <returns>
    /// True se il comando riporta una sola riga interessata; false altrimenti.
    /// </returns>
    /// <remarks>
    /// Presuppone l'unicità dell'identificativo nella tabella di staging.
    /// Gli errori di accesso alla base dati vengono propagati al chiamante.
    /// </remarks>
    public async Task<bool> DeleteAsync(
        Guid id,
        CancellationToken cancellationToken)
    {
        // Interrompe l'elaborazione se la richiesta è stata annullata.
        cancellationToken.ThrowIfCancellationRequested();

        // Definisce il comando SQL parametrizzato per cancellare
        // il record associato all'identificativo del payload.
        const string sql = @"
DELETE FROM [claster].[PayloadJsonStaging]
WHERE [id] = @id;";

        // Inizializza la connessione a SQL Server, garantendone
        // il rilascio asincrono al termine dell'operazione.
        await using var connection = new SqlConnection(_connectionString);

        // Apre la connessione in modalità asincrona.
        await connection.OpenAsync(cancellationToken);

        // Inizializza il comando SQL associato alla connessione.
        using var command = new SqlCommand(sql, connection);

        // Associa il parametro contenente l'identificativo del payload.
        AddIdParameter(command, id);

        // Esegue il comando e verifica che sia stata interessata una sola riga.
        return await command.ExecuteNonQueryAsync(cancellationToken) == 1;
    }

    // 7. Metodi ausiliari

    /// <summary>Legge integralmente il JSON dalla tabella di staging.</summary>
    /// <remarks>
    /// Nella transazione di acquisizione mantiene il lock sulla chiave
    /// esistente o sull'intervallo della chiave mancante fino al commit.
    /// Null indica esclusivamente l'assenza del record.
    /// </remarks>
    private static async Task<string?> ReadStoredJsonAsync(
        SqlConnection connection,
        SqlTransaction? transaction,
        Guid id,
        CancellationToken cancellationToken)
    {
        string sql = transaction is null
            ? @"
SELECT [PayloadJson]
FROM [claster].[PayloadJsonStaging]
WHERE [id] = @id;"
            : @"
SELECT [PayloadJson]
FROM [claster].[PayloadJsonStaging] WITH (UPDLOCK, HOLDLOCK)
WHERE [id] = @id;";

        using var command = new SqlCommand(sql, connection, transaction);
        AddIdParameter(command, id);

        // Il data reader consente di leggere anche documenti NVARCHAR(MAX).
        await using var reader = await command.ExecuteReaderAsync(
            CommandBehavior.SingleRow, cancellationToken);

        if (!await reader.ReadAsync(cancellationToken))
            return null;

        if (await reader.IsDBNullAsync(0, cancellationToken))
            throw new InvalidOperationException(
                $"Stored payload '{id:D}' does not contain valid JSON text.");

        string json = await reader.GetFieldValueAsync<string>(
            0, cancellationToken);

        if (string.IsNullOrWhiteSpace(json))
            throw new InvalidOperationException(
                $"Stored payload '{id:D}' does not contain valid JSON text.");

        return json;
    }

    /// <summary>Serializza il DTO con le opzioni JSON delle Minimal API.</summary>
    private string SerializePayload(TrafficAnalysisPayload payload)
    {
        try
        {
            return JsonSerializer.Serialize(payload, _jsonOptions);
        }
        catch (JsonException exception)
        {
            // Un errore di serializzazione di un DTO già validato è interno.
            throw new InvalidOperationException(
                $"Payload '{payload.Id:D}' cannot be serialized.", exception);
        }
    }

    /// <summary>Deserializza il JSON archiviato e ne verifica l'id.</summary>
    private TrafficAnalysisPayload DeserializeStoredPayload(string json, Guid id)
    {
        try
        {
            TrafficAnalysisPayload? payload =
                JsonSerializer.Deserialize<TrafficAnalysisPayload>(
                    json, _jsonOptions);

            if (payload is null || payload.Id != id)
                throw new InvalidOperationException(
                    $"Stored payload '{id:D}' is inconsistent.");

            return payload;
        }
        catch (JsonException exception)
        {
            // Un documento non deserializzabile già presente in SQL Server
            // deve produrre HTTP 500 e non HTTP 400.
            throw new InvalidOperationException(
                $"Stored payload '{id:D}' cannot be deserialized.", exception);
        }
    }

    /// <summary>
    /// Aggiunge al comando SQL il parametro @id di tipo UNIQUEIDENTIFIER.
    /// </summary>
    /// <param name="command">Comando SQL da parametrizzare.</param>
    /// <param name="id">Identificativo del payload.</param>
    private static void AddIdParameter(SqlCommand command, Guid id) =>
        command.Parameters.Add("@id", SqlDbType.UniqueIdentifier).Value = id;


    /// <summary>
    /// Legge un valore SQL Server DATETIME2 non nullo,
    /// interpretandolo esplicitamente come timestamp UTC.
    /// </summary>
    /// <param name="reader">
    /// Data reader associato al risultato della query.
    /// </param>
    /// <param name="ordinal">
    /// Posizione della colonna nel data reader.
    /// </param>
    /// <returns>
    /// Timestamp rappresentato mediante DateTimeOffset
    /// con offset UTC pari a zero.
    /// </returns>
    /// <remarks>
    /// Presuppone che il valore SQL Server sia stato
    /// originariamente memorizzato in UTC.
    ///
    /// Non effettua una conversione da un fuso orario locale.
    /// </remarks>
    private static DateTimeOffset ReadUtcDateTimeOffset(
        SqlDataReader reader,
        int ordinal)
    {
        // Acquisisce il valore DATETIME2 restituito da SQL Server.
        DateTime value = reader.GetDateTime(ordinal);

        // Attribuisce esplicitamente al valore la semantica UTC.
        DateTime utcValue =
            DateTime.SpecifyKind(value, DateTimeKind.Utc);

        // Costruisce il corrispondente DateTimeOffset.
        return new DateTimeOffset(utcValue);
    }

    /// <summary>
    /// Legge un valore SQL Server DATETIME2 nullable,
    /// interpretandolo come timestamp UTC quando presente.
    /// </summary>
    /// <param name="reader">
    /// Data reader associato al risultato della query.
    /// </param>
    /// <param name="ordinal">
    /// Posizione della colonna nel data reader.
    /// </param>
    /// <returns>
    /// Il timestamp UTC, se presente;
    /// null se il valore SQL è NULL.
    /// </returns>
    private static DateTimeOffset? ReadNullableUtcDateTimeOffset(
        SqlDataReader reader,
        int ordinal)
    {
        // Mantiene la distinzione tra timestamp presente
        // e fase del processo non ancora completata.
        if (reader.IsDBNull(ordinal))
            return null;

        // Delega la lettura al metodo comune.
        return ReadUtcDateTimeOffset(reader, ordinal);
    }

}
