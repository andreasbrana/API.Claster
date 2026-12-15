# Sicurezza di API.Claster

API.Claster utilizza lo schema ASP.NET Core `ApiKey` e l'header HTTPS
`X-API-Key`. Tutti gli endpoint applicativi richiedono autenticazione;
le quattro operazioni richiedono inoltre uno specifico claim `permission`.
Non è richiesto un nuovo pacchetto NuGet.

| Operazione | Permesso |
| --- | --- |
| POST /traffic-analysis/payload | payload.write |
| GET /traffic-analysis/payload/{id} | payload.read |
| GET /traffic-analysis/payload/{id}/status | payload.status |
| DELETE /traffic-analysis/payload/{id} | payload.delete |

## Provisioning

Generare una credenziale distinta per applicazione e ambiente. Il formato
è `keyId.secret`, dove keyId è un identificativo pubblico ASCII (1-64
caratteri alfanumerici, trattino o underscore), secret è la rappresentazione
esadecimale di 32 byte casuali generati crittograficamente.
L'hash SHA-256 si calcola sull'intera stringa UTF-8, rispettando maiuscole
e minuscole. Conservare solo l'hash sul server. Esempio PowerShell 7
da eseguire su una postazione protetta, senza trascrizione o logging:

```powershell
$keyId = "arpat-01"
$secret = [Convert]::ToHexString([System.Security.Cryptography.RandomNumberGenerator]::GetBytes(32)).ToLowerInvariant()
$apiKey = "$keyId.$secret"
$hash = [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData([System.Text.Encoding]::UTF8.GetBytes($apiKey)))
```

Consegnare il valore di $apiKey esclusivamente mediante un canale sicuro;
configurare $hash lato server. Non inserire chiavi, anche di test,
nei file versionati, nei log o negli URL. Usare un archivio di segreti.

Configurazione esterna (esempio schematico, non utilizzabile senza sostituire
il digest e scegliere una scadenza futura):

```json
{
  "Security": {
    "ApiKeys": {
      "Credentials": [
        {
          "KeyId": "arpat-01",
          "ClientId": "arpat",
          "Sha256": "REPLACE_WITH_64_HEX_CHARACTERS",
          "Enabled": true,
          "ExpiresAtUtc": "2027-01-31T23:59:59Z",
          "Permissions": ["payload.write", "payload.read", "payload.status"]
        }
      ]
    }
  }
}
```

Per esempio, impostare le variabili d'ambiente del processo IIS:

```text
Security__ApiKeys__Credentials__0__KeyId=arpat-01
Security__ApiKeys__Credentials__0__ClientId=arpat
Security__ApiKeys__Credentials__0__Sha256=<digest>
Security__ApiKeys__Credentials__0__Enabled=true
Security__ApiKeys__Credentials__0__ExpiresAtUtc=<data UTC ISO 8601>
Security__ApiKeys__Credentials__0__Permissions__0=payload.write
Security__ApiKeys__Credentials__0__Permissions__1=payload.read
Security__ApiKeys__Credentials__0__Permissions__2=payload.status
```

Non assegnare payload.delete ai produttori salvo autorizzazione esplicita.
Definire chiavi diverse per lettori e amministratori. La configurazione
non contiene credenziali predefinite: se manca, ogni endpoint protetto
rifiuta le richieste. Configurazioni incomplete o ambigue bloccano l'avvio.
Le scadenze sono verificate a ogni richiesta. Per rotazione, aggiungere una
nuova voce con KeyId differente e stesso ClientId, riavviare, distribuire la
nuova chiave e poi disabilitare la precedente e riavviare. Per revoca urgente
disabilitare la voce e riavviare tutte le istanze.

## Pipeline e OpenAPI

UseRouting -> UseAuthentication -> UseAuthorization -> eventuale validazione
JSON Schema -> endpoint. La validazione formale già commentata resta
disabilitata come prima: non è modificato il contratto di validazione.
Swagger e file statici precedono la sicurezza applicativa; Swagger UI e
il documento OpenAPI restano accessibili se esplicitamente abilitati.
Disabilitarli in produzione oppure proteggerli separatamente sul gateway/IIS.
Il pulsante Authorize consente l'inserimento della chiave e Swagger invia
l'header per le operazioni protette.

Credenziali assenti, non valide, scadute o revocate producono 401 con
WWW-Authenticate; client autenticati ma privi del permesso producono 403.
UseStatusCodePages e AddProblemDetails gestiscono il corpo in base alla
negoziazione del contenuto. La fallback policy può produrre 401 anche per
URL non mappati prima dell'autenticazione.

Configurare IIS/reverse proxy per accettare soltanto HTTPS e preservare
correttamente lo schema HTTPS; il semplice redirect non protegge credenziali
trasmesse per errore in HTTP. Non registrare X-API-Key in IIS, proxy,
telemetria o strumenti di tracing. I log applicativi riportano identificativo
client verificato, esito di autenticazione/autorizzazione e trace ID, non la
chiave. Audit persistente, rate limiting, controllo di proprietà dei payload
e verifica AgID richiedono interventi ulteriori.

## Collaudo

Compilare API.Claster, configurare le credenziali di collaudo e utilizzare
Tests/ApiKeyAuthentication.http e Tests/TrafficAnalysisPayload.http su una
base dati di test. Verificare anche la presenza dello schema ApiKey in
swagger/v1/swagger.json e del pulsante Authorize.

## Configurazione riservata e bonifica ACQ.02

Non versionare password SQL, stringhe di connessione contenenti credenziali,
API Key originali o esportazioni degli User Secrets. La configurazione
Development versionata non fornisce una stringa di connessione di fallback:
configurare `ConnectionStrings:ClasterSqlServer` negli User Secrets del
progetto API.Claster con il principal SQL dedicato e a privilegi minimi.
Usare Visual Studio > Manage User Secrets o un meccanismo locale equivalente;
non passare segreti in chiaro nella cronologia della shell o nei log.
User Secrets è destinato allo sviluppo e non costituisce un vault cifrato.
In produzione usare un provider di segreti protetto e TLS con certificato
verificato. Non riutilizzare le password tra principal SQL diversi.

La chiave legacy `Security:ApiKey` non è utilizzata dal corrente schema
ApiKey, che legge `Security:ApiKeys:Credentials`. Configurare solo gli hash
SHA-256 delle credenziali, gli identificativi, le scadenze e i permessi.
Conservare le chiavi originali lato client in un gestore sicuro.

In caso di segreto versionato o altrimenti esposto: revocarlo o ruotarlo
coordinando i servizi dipendenti, aggiornare la configurazione esterna,
verificare il funzionamento e l'invalidità della vecchia credenziale.
La rimozione dal tree corrente non elimina il dato dai commit precedenti:
valutare la riscrittura coordinata della cronologia, delle copie locali e
dei riferimenti remoti secondo la procedura ufficiale GitHub. Non effettuare
force push non concordati. Non registrare segreti nelle evidenze di collaudo.

Riferimento: https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository
