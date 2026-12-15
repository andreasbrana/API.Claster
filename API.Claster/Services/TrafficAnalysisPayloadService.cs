// Importa i contratti applicativi di CLASTER
using API.Claster.Contracts;
using API.Claster.Constants;
// Importa i modelli di trasferimento dati di CLASTER
using API.Claster.DTOs;
// Importa i componenti di persistenza di CLASTER
using API.Claster.Repositories;
// Importa la validazione condivisa degli UUID
using API.Claster.Utilities;

namespace API.Claster.Services;

/// <summary>
/// Servizio applicativo per la validazione, l'acquisizione
/// e la gestione dei payload di analisi del traffico CLASTER.
/// </summary>
public sealed class TrafficAnalysisPayloadService
    : ITrafficAnalysisPayloadService
{
    // 1. Costanti di validazione

    /// <summary>Versione del JSON Schema supportata.</summary>
    private const string SupportedSchemaVersion = "1.0";

    /// <summary>Tolleranza assoluta della velocità media (km/h).</summary>
    private const double AbsoluteSpeedTolerance = 0.5;

    /// <summary>Tolleranza relativa della velocità media (5%).</summary>
    private const double RelativeSpeedTolerance = 0.05;

    /// <summary>Tolleranza numerica proposta per il rating complessivo.</summary>
    private const double RatingTolerance = 1e-9;

    // 2. Dipendenze applicative

    private readonly ITrafficAnalysisPayloadRepository _repository;

    // 3. Costruttore

    public TrafficAnalysisPayloadService(
        ITrafficAnalysisPayloadRepository repository)
    {
        ArgumentNullException.ThrowIfNull(repository);
        _repository = repository;
    }

    // 4. Validazione applicativa del payload

    /// <summary>
    /// Verifica l'integrità applicativa e la coerenza semantica
    /// del payload deserializzato.
    /// </summary>
    /// <remarks>
    /// Non effettua accessi alla base dati né modifica il payload.
    /// La validazione formale del JSON originario, inclusi i vincoli
    /// lessicali, compete al validatore JSON Schema o ai convertitori.
    /// I controlli contestuali, di persistenza e di idempotenza
    /// sono demandati al servizio di acquisizione e al repository.
    /// </remarks>
    /// <returns>Null se valido; altrimenti il primo errore (fail-fast).</returns>
    public string? Validate(TrafficAnalysisPayload? payload)
    {
        // 4.1 Integrità del payload principale

        if (payload is null)
            return "Payload is required.";

        if (!string.Equals(
                payload.SchemaVersion,
                SupportedSchemaVersion,
                StringComparison.Ordinal))
        {
            return $"schema_version must be '{SupportedSchemaVersion}'.";
        }

        // L'unicità globale e l'immutabilità competono alla persistenza.
        if (!UuidValidator.IsUuidV4(payload.Id))
            return "id must be a valid UUID v4.";

        if (payload.ReferencePeriod is null)
            return "reference_period is required.";

        if (payload.Place is null)
            return "place is required.";

        if (payload.Directions is null ||
            payload.Directions.Count == 0)
        {
            return "directions must contain at least one element.";
        }

        // 4.2 Validazione dell'area territoriale

        if (!UuidValidator.IsUuidV4(payload.Place.Id))
            return "place.id must be a valid UUID v4.";

        if (string.IsNullOrWhiteSpace(payload.Place.Name))
            return "place.name must not be empty or whitespace.";

        // L'esistenza nell'anagrafica comunale non viene verificata qui.

        // 4.3 Validazione temporale

        var period = payload.ReferencePeriod;
        DateTimeOffset utcNow = DateTimeOffset.UtcNow;

        // Il suffisso letterale 'Z' deve essere verificato sul JSON originario.
        if (payload.GeneratedAt.Offset != TimeSpan.Zero)
            return "generated_at must be in UTC.";

        if (period.Start.Offset != TimeSpan.Zero)
            return "reference_period.start must be in UTC.";

        if (period.End.Offset != TimeSpan.Zero)
            return "reference_period.end must be in UTC.";

        if (period.End <= period.Start)
        {
            return "reference_period.end must be greater " +
                   "than reference_period.start.";
        }

        if (period.End > payload.GeneratedAt)
        {
            return "reference_period.end must not exceed " +
                   "generated_at.";
        }

        if (payload.GeneratedAt > utcNow)
            return "generated_at must not be in the future.";

        // Durata esatta di un'ora e allineamento ai 15 minuti:
        // non imposti come vincoli bloccanti in questa implementazione.

        // 4.4 Inizializzazione delle strutture di controllo

        int directionCount = payload.Directions.Count;
        var directionIds = new HashSet<Guid>();
        var ranks = new HashSet<int>();

        // Rating indicizzati per rank, senza ordinare l'array originario.
        var overallByRank = new double[directionCount];

        // 4.5 Validazione delle singole direzioni di marcia

        for (int i = 0; i < directionCount; i++)
        {
            var direction = payload.Directions[i];
            string path = $"directions[{i}]";

            // 4.5.1 Integrità della direzione

            if (direction is null)
                return $"{path} must not be null.";

            if (!UuidValidator.IsUuidV4(direction.Id))
                return $"{path}.id must be a valid UUID v4.";

            if (!directionIds.Add(direction.Id))
                return $"{path}.id is duplicated: {direction.Id}.";

            if (string.IsNullOrWhiteSpace(direction.Name))
                return $"{path}.name must not be empty or whitespace.";

            // L'associazione all'area e alla direttrice richiede le anagrafiche.

            // 4.5.2 Dominio delle grandezze fisiche

            if (!IsPositiveFinite(direction.DistanceM))
                return $"{path}.distance_m must be positive and finite.";

            if (!IsPositiveFinite(direction.TravelTimeS))
                return $"{path}.travel_time_s must be positive and finite.";

            if (!IsPositiveFinite(direction.AverageSpeedKmh))
            {
                return $"{path}.average_speed_kmh must be " +
                       "positive and finite.";
            }

            // 4.5.3 Coerenza distanza / tempo / velocità

            double expectedSpeed =
                direction.DistanceM / direction.TravelTimeS * 3.6;

            if (!IsPositiveFinite(expectedSpeed))
            {
                return $"{path}: calculated average speed " +
                       "is not positive and finite.";
            }

            // Interpretazione proposta della tolleranza ARPAT:
            // maggiore tra 0.5 km/h e il 5% della velocità attesa.
            double speedTolerance = Math.Max(
                AbsoluteSpeedTolerance,
                expectedSpeed * RelativeSpeedTolerance);

            double speedDifference = Math.Abs(
                direction.AverageSpeedKmh - expectedSpeed);

            if (speedDifference > speedTolerance)
            {
                return FormattableString.Invariant(
                    $"{path}.average_speed_kmh is inconsistent with distance_m and travel_time_s. Expected: {expectedSpeed:F4} km/h; received: {direction.AverageSpeedKmh:F4} km/h; difference: {speedDifference:F4} km/h; tolerance: {speedTolerance:F4} km/h.");
            }

            // 4.5.4 Dominio del livello di congestione
            // Controllo difensivo anche per DTO costruiti programmaticamente.

            if (!Enum.IsDefined(direction.TrafficLevel))
                return $"{path}.traffic_level is invalid.";

            // Il ricalcolo esatto richiede lo speed factor del produttore.

            // 4.5.5 Integrità dell'oggetto Rating

            if (direction.Rating is null)
                return $"{path}.rating is required.";

            var rating = direction.Rating;

            // 4.5.6 Dominio dei rating

            if (!IsValidRating(rating.Overall))
            {
                return $"{path}.rating.overall must be " +
                       "finite and between 0 and 1.";
            }

            if (!IsValidRating(rating.TravelTime))
            {
                return $"{path}.rating.travel_time must be " +
                       "finite and between 0 and 1.";
            }

            if (!IsValidRating(rating.Noise))
            {
                return $"{path}.rating.noise must be " +
                       "finite and between 0 and 1.";
            }

            // Lo schema del 25/11/2026 ammette null oppure [0, 1].
            if (rating.Safety.HasValue &&
                !IsValidRating(rating.Safety.Value))
            {
                return $"{path}.rating.safety must be " +
                       "null or finite and between 0 and 1.";
            }

            // 4.5.7 Coerenza del rating complessivo
            // overall = w * travel_time + (1 - w) * noise, con w in [0, 1].
            // Non essendo noto il peso effettivo, si verifica soltanto
            // una condizione necessaria della combinazione convessa.

            double minimumRating = Math.Min(rating.TravelTime, rating.Noise);
            double maximumRating = Math.Max(rating.TravelTime, rating.Noise);

            if (rating.Overall < minimumRating - RatingTolerance ||
                rating.Overall > maximumRating + RatingTolerance)
            {
                return FormattableString.Invariant(
                    $"{path}.rating.overall is inconsistent with rating.travel_time and rating.noise. Expected range: [{minimumRating:G17}, {maximumRating:G17}]; received: {rating.Overall:G17}.");
            }

            // L'uguaglianza del rating acustico tra direzioni della stessa
            // direttrice richiede la relativa anagrafica.

            // 4.5.8 Validazione della posizione in classifica

            if (direction.Rank < 1 || direction.Rank > directionCount)
                return $"{path}.rank must be between 1 and {directionCount}.";

            if (!ranks.Add(direction.Rank))
                return $"{path}.rank is duplicated: {direction.Rank}.";

            overallByRank[direction.Rank - 1] = rating.Overall;
        }

        // 4.6 Validazione globale della classifica
        // n rank distinti in [1, n] costituiscono una permutazione completa.
        // I rating devono essere non crescenti rispetto al rank.
        // Sono ammessi rating uguali e array non ordinati fisicamente.

        for (int i = 1; i < directionCount; i++)
        {
            double previousRating = overallByRank[i - 1];
            double currentRating = overallByRank[i];

            if (currentRating > previousRating)
            {
                return FormattableString.Invariant(
                    $"Ranking is inconsistent with rating.overall: rank {i} has rating {previousRating:G17}, while rank {i + 1} has rating {currentRating:G17}.");
            }
        }

        // 4.7 Esito positivo
        return null;
    }

    // 5. Acquisizione, recupero, consultazione dello stato e cancellazione

    /// <summary>
    /// Gestisce l'acquisizione applicativa del payload già validato.
    /// </summary>
    /// <param name="payload">Payload non nullo, già validato, da acquisire.</param>
    /// <param name="cancellationToken">Token per l'annullamento dell'operazione.</param>
    /// <returns>
    /// Esito della persistenza nell'area di staging, con il messaggio applicativo.
    /// </returns>
    /// <remarks>
    /// Delega al repository la scrittura transazionale, il riconoscimento
    /// delle ritrasmissioni e il controllo dell'immutabilità dell'identificativo.
    /// Non effettua il popolamento dello schema relazionale normalizzato.
    /// Gli errori di accesso ai dati vengono propagati al gestore globale.
    /// </remarks>
    public async Task<TrafficAnalysisPayloadCreateResult> CreateAsync(
        TrafficAnalysisPayload payload,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(payload);
        cancellationToken.ThrowIfCancellationRequested();

        TrafficAnalysisPayloadCreateOutcome outcome =
            await _repository.CreateAsync(payload, cancellationToken);

        // Il messaggio riflette l'esito effettivo della transazione.
        string message = outcome switch
        {
            TrafficAnalysisPayloadCreateOutcome.Created =>
                TrafficAnalysisPayloadMessages.Created,

            TrafficAnalysisPayloadCreateOutcome.AlreadyExists =>
                TrafficAnalysisPayloadMessages.AlreadyExists,

            TrafficAnalysisPayloadCreateOutcome.Conflict =>
                $"A different payload already exists with id '{payload.Id:D}'.",

            _ => throw new InvalidOperationException(
                "Unexpected payload acquisition outcome.")
        };

        return new TrafficAnalysisPayloadCreateResult(
            outcome,
            new TrafficAnalysisPayloadWriteResponse(message));
    }

    /// <summary>
    /// Gestisce il recupero del payload identificato da id.
    /// </summary>
    /// <param name="id">
    /// Identificativo univoco UUID v4 del payload.
    /// </param>
    /// <param name="cancellationToken">
    /// Token per l'annullamento dell'operazione.
    /// </param>
    /// <returns>
    /// Il payload richiesto, se presente nella base dati;
    /// null in caso contrario.
    /// </returns>
    /// <remarks>
    /// Delega al repository l'accesso alla base dati
    /// e la deserializzazione del documento JSON.
    /// Gli eventuali errori di accesso ai dati vengono
    /// propagati al gestore centralizzato delle eccezioni.
    /// </remarks>
    public Task<TrafficAnalysisPayload?> GetAsync(
        Guid id,
        CancellationToken cancellationToken) =>
        _repository.GetAsync(id, cancellationToken);

    /// <summary>
    /// Recupera lo stato di acquisizione, validazione ed elaborazione
    /// del payload identificato dal relativo UUID v4.
    /// </summary>
    /// <param name="id">
    /// Identificativo globale e immutabile del payload,
    /// originariamente assegnato dal sistema produttore.
    /// </param>
    /// <param name="cancellationToken">
    /// Token per l'annullamento dell'operazione.
    /// </param>
    /// <returns>
    /// Le informazioni relative allo stato del payload,
    /// se l'elaborazione risulta registrata;
    /// null in caso contrario.
    /// </returns>
    /// <remarks>
    /// Delega al repository il recupero dei metadati relativi
    /// al ciclo di vita del payload e alle ricezioni associate.
    ///
    /// Non effettua il recupero o la deserializzazione
    /// del documento JSON originario.
    ///
    /// Gli eventuali errori di accesso ai dati vengono propagati
    /// al gestore centralizzato delle eccezioni.
    /// </remarks>
    public Task<TrafficAnalysisPayloadStatusResponse?> GetStatusAsync(
        Guid id,
        CancellationToken cancellationToken) =>
        _repository.GetStatusAsync(id, cancellationToken);

    /// <summary>
    /// Gestisce la cancellazione del payload identificato da id.
    /// </summary>
    /// <param name="id">Identificativo univoco UUID v4 del payload.</param>
    /// <param name="cancellationToken">Token per l'annullamento dell'operazione.</param>
    /// <returns>
    /// True se il repository ha cancellato una sola riga; false altrimenti.
    /// </returns>
    /// <remarks>
    /// Delega al repository la cancellazione fisica del payload nell'area
    /// di staging. Gli errori di accesso alla base dati vengono propagati
    /// al gestore centralizzato delle eccezioni.
    /// </remarks>
    public Task<bool> DeleteAsync(Guid id, CancellationToken cancellationToken) =>
        _repository.DeleteAsync(id, cancellationToken);

    // 6. Metodi ausiliari di validazione

    /// <summary>Verifica che il valore sia positivo e finito.</summary>
    private static bool IsPositiveFinite(double value)
    {
        return double.IsFinite(value) && value > 0.0;
    }

    /// <summary>Verifica che il rating sia finito e compreso in [0, 1].</summary>
    private static bool IsValidRating(double value)
    {
        return double.IsFinite(value) &&
               value >= 0.0 &&
               value <= 1.0;
    }
}
