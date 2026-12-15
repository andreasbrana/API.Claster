// Importa i modelli di trasferimento dati di CLASTER
using API.Claster.DTOs;
// Importa i contratti applicativi di CLASTER
using API.Claster.Contracts;

// Dichiara lo spazio dei nomi dei repository di CLASTER
namespace API.Claster.Repositories;

/// <summary>
/// Definisce il contratto del repository per la persistenza
/// e la consultazione dei payload di analisi del traffico CLASTER.
/// </summary>
public interface ITrafficAnalysisPayloadRepository
{
    /// <summary>
    /// Memorizza un nuovo payload oppure verifica l'identità
    /// di quello esistente.
    /// </summary>
    /// <param name="payload">
    /// Payload già validato da acquisire.
    /// </param>
    /// <param name="cancellationToken">
    /// Token per l'annullamento dell'operazione.
    /// </param>
    /// <returns>
    /// Esito di creazione, ritrasmissione identica o conflitto.
    /// </returns>
    /// <remarks>
    /// L'operazione è atomica rispetto all'identificativo del payload.
    /// Il confronto avviene sulla rappresentazione JSON
    /// normalizzata dai DTO.
    /// Un payload esistente non viene sovrascritto.
    /// </remarks>
    Task<TrafficAnalysisPayloadCreateOutcome> CreateAsync(
        TrafficAnalysisPayload payload,
        CancellationToken cancellationToken);

    /// <summary>
    /// Recupera il payload identificato dal relativo UUID.
    /// </summary>
    /// <param name="id">
    /// Identificativo univoco UUID v4 del payload.
    /// </param>
    /// <param name="cancellationToken">
    /// Token per l'annullamento dell'operazione.
    /// </param>
    /// <returns>
    /// Il payload richiesto, se presente;
    /// null se il record non esiste.
    /// </returns>
    Task<TrafficAnalysisPayload?> GetAsync(
        Guid id,
        CancellationToken cancellationToken);

    /// <summary>
    /// Recupera i metadati relativi allo stato di acquisizione,
    /// validazione ed elaborazione del payload.
    /// </summary>
    /// <param name="id">
    /// Identificativo globale UUID v4 dell'elaborazione.
    /// </param>
    /// <param name="cancellationToken">
    /// Token per l'annullamento dell'operazione.
    /// </param>
    /// <returns>
    /// Lo stato dell'elaborazione e i metadati associati,
    /// se presenti; null in caso contrario.
    /// </returns>
    /// <remarks>
    /// Il risultato riguarda l'elaborazione nel suo complesso,
    /// e non una singola ricezione del payload.
    ///
    /// Il numero delle ricezioni è determinato sulla base
    /// delle registrazioni associate all'elaborazione.
    ///
    /// Gli errori di accesso ai dati e le eventuali anomalie
    /// di integrità non devono essere interpretati come
    /// assenza dell'elaborazione.
    /// </remarks>
    Task<TrafficAnalysisPayloadStatusResponse?> GetStatusAsync(
        Guid id,
        CancellationToken cancellationToken);

    /// <summary>
    /// Cancella il payload identificato dal relativo UUID.
    /// </summary>
    /// <param name="id">
    /// Identificativo univoco UUID v4 del payload.
    /// </param>
    /// <param name="cancellationToken">
    /// Token per l'annullamento dell'operazione.
    /// </param>
    /// <returns>
    /// True se il comando ha interessato una sola riga;
    /// false altrimenti.
    /// </returns>
    Task<bool> DeleteAsync(
        Guid id,
        CancellationToken cancellationToken);
}
