# CLASTER – ACQ.02 – acquisizione documentale RAW (incremento 1)

## Perimetro
La ricezione è una registrazione per ogni POST autenticato e autorizzato all'endpoint
`CreateTrafficAnalysisPayload` con media type JSON e body completo fino a 1 MiB.
Fa eccezione il collaudo anonimo locale esplicitamente abilitato in Development.
L'UUID non è ancora interpretato. L'hash SHA-256 è calcolato in SQL sui byte
del body HTTP esposti ad ASP.NET Core, prima del parsing (non sui frame di rete).
Il commit RAW precede il binding e la persistenza legacy. Gli endpoint GET/DELETE
e la tabella di staging non cambiano. Il middleware JSON Schema preesistente
rimane disattivato: la sua riattivazione e il suo percorso sono oggetto di ACQ.03.
Le colonne di validazione/elaborazione restano PENDING, gli altri metadati NULL
anche se lo staging ha successo: non sono ancora esiti del nuovo sottosistema.

Il limite di 1 MiB è una scelta provvisoria da verificare con ARPAT; non vengono
registrati body incompleti, richieste non autorizzate, media type non JSON o
body eccedenti il limite. Non viene persistita una chiave API. L'identità del
mittente non è una colonna del DDL attuale e richiede valutazione separata.
L'istante ReceivedAt è rilevato dopo l'autorizzazione, prima della lettura.
In caso di errore SQL RAW il POST non raggiunge lo staging; in caso di esito
incerto del commit (timeout/disconnessione SQL), la ritrasmissione può generare
un'altra ricezione, come previsto dal modello. Non c'è garanzia di acquisizione
in caso di crash o body troncato prima del commit RAW.

## Installazione e abilitazione (solo collaudo isolato)
1. Verificare schema e tabella esistenti; non eseguire indiscriminatamente il DDL
   generale. Il DDL di riferimento è CreazioneTabelle.sql.
2. In SSMS, aprire CLASTER_claster_raw_StoredProcedures_ACQ02_v1.0.sql,
   impostare il nome esatto del database di collaudo e @ConfirmInstall=1.
   Eseguire come DBA. Nessuna autorizzazione è concessa automaticamente.
3. Il DBA individua il principal SQL effettivo usato da API.Claster, verifica
   ownership chaining (procedura e tabella con lo stesso owner effettivo) e
   concede EXECUTE sulla sola procedura al ruolo applicativo appropriato:
   `GRANT EXECUTE ON OBJECT::[claster_raw].[usp_RegisterPayloadReception] TO [RUOLO_VERIFICATO];`
   Non concedere SELECT/INSERT/UPDATE/DELETE diretti su claster_raw.
   Verificare i privilegi effettivi, incluse eventuali membership preesistenti.
   Non revocare privilegi legacy durante questo incremento.
4. Compilare il progetto .NET 8:
   `dotnet build API.Claster/API.Claster.csproj`
5. Impostare solo nel profilo Development isolato (User Secrets):
   `dotnet user-secrets set "RawAcquisition:Enabled" "true" --project API.Claster/API.Claster.csproj`
   Per i test di sicurezza, `Security:AllowAnonymousInDevelopment` deve essere false. Riavviare.
   Il flag è false per default. Non abilitarlo in produzione prima del collaudo.
6. Per ripristinare il comportamento legacy impostare il flag a false e riavviare;
   le ricezioni già registrate rimangono in SQL Server.

## Collaudo anonimo locale facoltativo (Development)

- Usare esclusivamente il profilo Kestrel diretto `https` (localhost:7001;
  localhost:5093 per HTTP). Verificare i listener effettivi nei log di avvio.
  Non usare IIS Express, reverse proxy, tunnel o port forwarding: un proxy
  locale può occultare l'origine remota.
- Impostare `RawAcquisition:Enabled=true` e
  `Security:AllowAnonymousInDevelopment=true` negli User Secrets. Riavviare.
  I flag sono letti all'avvio. Non cambiare API Key o configurazione SQL.
- I servizi di autenticazione e la validazione della configurazione API Key
  rimangono registrati; l'obbligo di autenticarsi è sospeso. Un middleware
  antecedente al routing rifiuta con 403 connessioni non loopback, Host non
  locale o header Forwarded/X-Forwarded-*. Il middleware RAW ricontrolla
  le condizioni per l'accesso anonimo. Il controllo non sostituisce un
  listener limitato a localhost.
- La modalità si applica a tutti gli endpoint del gruppo (GET e DELETE
  inclusi). Utilizzare soltanto dati sintetici e collaudo isolato.
- Verificare POST anonimo valido locale: HTTP 201 e una ricezione RAW;
  ritrasmissione: HTTP 200 e un'altra ricezione; JSON malformato: HTTP 400
  e una ricezione. Verificare dimensioni e SHA-256 come nella matrice.
- Verificare Host non locale e header di inoltro: 403, zero ricezioni.
  Verificare l'inaccessibilità da remoto: connessione rifiutata dal listener
  locale oppure 403 se raggiunge l'applicazione.
- Ripristinare `Security:AllowAnonymousInDevelopment=false` e riavviare:
  POST senza API Key 401, chiave errata 401, chiave senza permessi 403,
  nessuna ricezione. Fuori da Development il flag anonimo è ignorato.
- Le ricezioni sintetiche rimangono RAW PENDING, senza identità del mittente;
  registrare separatamente i ReceptionId del collaudo per escluderli
  dal futuro processing operativo.

## Matrice di collaudo (autenticazione obbligatoria)
Usare un payload v1.0 valido con UUID nuovo e una API Key di test autorizzata.
Non usare chiavi o payload reali di produzione. Trasmettere i file senza
riscriverli (es. curl --data-binary @payload.json); il valore atteso dell'hash
si ottiene con Get-FileHash -Algorithm SHA256 sul file.
La diagnostica CLASTER_claster_raw_Verifica_ACQ02_v1.0.sql mostra hash e dimensione.
Eseguire un caso alla volta e verificare la variazione delle ricezioni nel
periodo di collaudo. Non usare l'endpoint status per verificare RAW in questa fase.

| Caso | HTTP atteso | Nuove ricezioni RAW | Staging |
|---|---|---:|---|
| Chiave assente o errata | 401 | 0 | invariato |
| Chiave senza payload.write | 403 | 0 | invariato |
| Payload valido, UUID nuovo | 201 | 1 | +1 |
| Ritrasmissione esatta | 200 | 1 | invariato |
| Stesso UUID, contenuto valido differente | 409 | 1 | invariato |
| JSON sintatticamente malformato | 400 | 1 | invariato |
| JSON valido, regola di dominio violata | 400 | 1 | invariato |
| Media type non JSON | 415 | 0 | invariato |
| Body maggiore di 1 MiB (anche chunked) | 413, o rifiuto anticipato dell'host | 0 | invariato |
| Errore SQL RAW simulato in ambiente isolato | 500 | 0 se rollback certo | invariato |
| Errore SQL staging dopo commit RAW | 500 | 1 | nessuna nuova riga committata |
| GET/DELETE autorizzati | comportamento legacy | 0 | comportamento legacy |

Verificare per ogni ricezione: byte e hash corrispondenti al file, ID distinto,
stati PENDING, ReceivedAt UTC, campi di associazione NULL. Due invii identici
devono avere lo stesso hash e ReceptionId diversi. In caso di timeout SQL
l'esito può essere ambiguo: verificare nel database prima di concludere il test.

## Regressione RAW.ANON.04 – messaggio pubblico di errore JSON

Dopo l'affinamento del gestore centralizzato delle eccezioni, ripetere una
sola volta il POST del documento JSON sintatticamente malformato in modalità
di collaudo anonimo locale. La risposta HTTP 400 deve mantenere la struttura
preesistente e presentare un messaggio pubblico indipendente dal DTO e dal
parametro C# (nessun messaggio diagnostico dell'eccezione nel response body):

```json
{
  "title": "Invalid JSON request.",
  "status": 400,
  "detail": "The request body is empty or contains syntactically malformed JSON.",
  "instance": "/traffic-analysis/payload",
  "errors": {
    "$": [
      "The request body could not be deserialized as a valid JSON payload."
    ]
  }
}
```

Verificare inoltre una nuova ricezione RAW integra (SHA-256 coerente con i byte
inviati), stati PENDING e nessuna nuova riga nello staging. Annotare il
ReceptionId della prova aggiuntiva senza cancellare o rinumerare le ricezioni
precedenti. Per un body valido ma con una regola di dominio violata, il
messaggio di validazione applicativa deve rimanere invariato.

## Da completare negli incrementi successivi
- registrazione degli esiti di parsing, JSON Schema, dominio e processing;
- identificativo dichiarato, identità produttore, revisione schema e profilo;
- gestione di RunId e controllo di equivalenza applicativa nel modello core;
- recupero delle ricezioni PENDING, retention e limiti di capacità/rate;
- revisione del contratto OpenAPI (413/415) e dei test automatici integrati;
- migrazione e dismissione controllata dello staging.
