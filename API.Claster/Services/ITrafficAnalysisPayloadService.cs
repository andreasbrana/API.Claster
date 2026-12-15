
// Importa i contratti applicativi di CLASTER
using API.Claster.Contracts;
// Importa i modelli di trasferimento dati di CLASTER
using API.Claster.DTOs;

// Dichiara lo spazio dei nomi dei servizi applicativi di CLASTER
namespace API.Claster.Services;

/// <summary>
/// Definisce il contratto del servizio applicativo per la gestione
/// dei payload di analisi del traffico CLASTER.
/// </summary>
public interface ITrafficAnalysisPayloadService
{
    /// <summary>
    /// Verifica l'integrità applicativa e la coerenza semantica
    /// del payload deserializzato.
    /// </summary>
    /// <param name="payload">
    /// Payload da sottoporre a validazione.
    /// </param>
    /// <returns>
    /// Null se il payload è valido;
    /// altrimenti il primo errore di validazione rilevato.
    /// </returns>
    string? Validate(TrafficAnalysisPayload? payload);

    /// <summary>
    /// Acquisisce un payload già validato e restituisce
    /// l'esito della persistenza.
    /// </summary>
    /// <param name="payload">
    /// Payload da acquisire.
    /// </param>
    /// <param name="cancellationToken">
    /// Token per l'annullamento dell'operazione.
    /// </param>
    /// <returns>
    /// Esito di creazione, ritrasmissione identica o conflitto.
    /// </returns>
    Task<TrafficAnalysisPayloadCreateResult> CreateAsync(
        TrafficAnalysisPayload payload,
        CancellationToken cancellationToken);

    /// <summary>
    /// Recupera il payload identificato dal relativo UUID v4.
    /// </summary>
    /// <param name="id">
    /// Identificativo univoco del payload.
    /// </param>
    /// <param name="cancellationToken">
    /// Token per l'annullamento dell'operazione.
    /// </param>
    /// <returns>
    /// Il payload richiesto, se presente;
    /// null in caso contrario.
    /// </returns>
    Task<TrafficAnalysisPayload?> GetAsync(
        Guid id,
        CancellationToken cancellationToken);

    /// <summary>
    /// Recupera lo stato di acquisizione, validazione ed elaborazione
    /// del payload identificato dal relativo UUID v4.
    /// </summary>
    /// <param name="id">
    /// Identificativo globale dell'elaborazione assegnato
    /// dal sistema produttore.
    /// </param>
    /// <param name="cancellationToken">
    /// Token per l'annullamento dell'operazione.
    /// </param>
    /// <returns>
    /// I metadati relativi allo stato del payload, se disponibili;
    /// null se l'elaborazione non risulta registrata.
    /// </returns>
    /// <remarks>
    /// Non restituisce il contenuto del documento JSON originario.
    /// Le informazioni riguardano il ciclo di vita dell'elaborazione
    /// e le ricezioni ad essa associate.
    /// </remarks>
    Task<TrafficAnalysisPayloadStatusResponse?> GetStatusAsync(
        Guid id,
        CancellationToken cancellationToken);

    /// <summary>
    /// Cancella il payload identificato dal relativo UUID v4.
    /// </summary>
    /// <param name="id">
    /// Identificativo univoco del payload.
    /// </param>
    /// <param name="cancellationToken">
    /// Token per l'annullamento dell'operazione.
    /// </param>
    /// <returns>
    /// True se l'operazione di cancellazione ha interessato
    /// una sola riga; false altrimenti.
    /// </returns>
    Task<bool> DeleteAsync(
        Guid id,
        CancellationToken cancellationToken);
}
