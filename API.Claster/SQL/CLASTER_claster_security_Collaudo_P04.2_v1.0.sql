/* CLASTER - P04.2 - Collaudo funzionale v1.0
   ATTENZIONE: scrive un nuovo client fittizio e il relativo audit. Nessuna API Key.
   Preferire un DB di collaudo isolato, con DDL 1.0 e P04.2 installati.
   Utilizzare soltanto un database autorizzato per il collaudo. Non in produzione.
   I dati sintetici restano come evidenza: nessun DELETE e nessun ripristino automatico.
   Il client viene disabilitato al termine del percorso positivo; se il test si
   interrompe prima, controllarne lo stato. Non ha credenziali associate.
   Eseguire come utente di collaudo con accesso alle procedure e SELECT sui dati
   di verifica (i privilegi finali saranno definiti in P05). Usare una sola sessione.
   I test di concorrenza reale e fault injection sono nell'appendice MANUALE.
   I result set delle chiamate riuscite sono visibili: verificare SUCCESS / NO_CHANGE.
*/
SET NOCOUNT ON;
-- Configurare esplicitamente l'ambiente autorizzato.
DECLARE @ExpectedDatabase sysname = NULL;
DECLARE @ExpectedServer sysname = NULL;
DECLARE @ConfirmSyntheticWrite bit = 0;

-- Interrompe l'esecuzione in assenza di configurazione.
IF NULLIF(LTRIM(RTRIM(@ExpectedDatabase)), N'') IS NULL
   OR NULLIF(LTRIM(RTRIM(@ExpectedServer)), N'') IS NULL
    THROW 53900, N'Server e database attesi non configurati.', 1;

-- Verifica la corrispondenza del server.
IF ISNULL(@@SERVERNAME, N'') COLLATE Latin1_General_100_BIN2
   <> @ExpectedServer COLLATE Latin1_General_100_BIN2
    THROW 53900, N'Server non corrispondente.', 1;
IF @@TRANCOUNT<>0 OR (@@OPTIONS & 2)=2
BEGIN
    RAISERROR(N'Usare una sessione senza transazioni aperte o implicite.',16,1);
    RETURN;
END;
IF ISNULL(@ConfirmSyntheticWrite,0)<>1 OR @ExpectedDatabase IS NULL OR @ExpectedDatabase=N'' OR DB_NAME() COLLATE Latin1_General_100_BIN2 <> @ExpectedDatabase COLLATE Latin1_General_100_BIN2
   OR DB_ID()<=4
    THROW 53900,N'Collaudo non autorizzato o database errato.',1;
IF OBJECT_ID(N'claster_security.usp_CreateApiClient',N'P') IS NULL
   OR OBJECT_ID(N'claster_security.usp_SetApiClientEnabled',N'P') IS NULL
   OR OBJECT_ID(N'claster_security.usp_UpdateApiClientMetadata',N'P') IS NULL
    THROW 53901,N'Installare prima P04.2.',1;
SET XACT_ABORT OFF;
DECLARE @Id nvarchar(64)=N'p042-'+REPLACE(CONVERT(nvarchar(36),NEWID()),N'-',N'');
DECLARE @Absent nvarchar(64)=N'p042-absent-'+REPLACE(CONVERT(nvarchar(36),NEWID()),N'-',N'');
DECLARE @Corr uniqueidentifier=NEWID(), @Zero uniqueidentifier='00000000-0000-0000-0000-000000000000';
DECLARE @Actor nvarchar(256)=ORIGINAL_LOGIN(), @RV0 binary(8), @RV1 binary(8), @RV2 binary(8), @RV3 binary(8);
DECLARE @TooLongId nvarchar(max)=REPLICATE(CONVERT(nvarchar(max),N'a'),65),
        @TooLongName nvarchar(max)=REPLICATE(CONVERT(nvarchar(max),N'a'),201),
        @TooLongDescription nvarchar(max)=REPLICATE(CONVERT(nvarchar(max),N'a'),1001),
        @BadUnicode nvarchar(64)=N'p042-'+NCHAR(0xFF21), @BadTrailing nvarchar(64)=N'p042-abc ',
        @Blank nvarchar(5)=NCHAR(9)+NCHAR(13)+N' ', @Err int;
DECLARE @Log TABLE (TestId varchar(30) PRIMARY KEY, Result varchar(8), Detail nvarchar(300));
SELECT @Id AS TestClientId, @Corr AS CorrelationId, DB_NAME() AS DatabaseName;
-- 01: creazione; verifica valori, audit, istante UTC, autore e correlazione.
EXEC [claster_security].[usp_CreateApiClient] @ClientId=@Id,@DisplayName=N'P04.2 Test',
     @Description=N'Fixture sintetica',@CorrelationId=@Corr;
SELECT @RV0=[RowVersion] FROM [claster_security].[ApiClient] WHERE ClientId=@Id COLLATE Latin1_General_100_BIN2;
IF @RV0 IS NULL OR NOT EXISTS (
    SELECT 1 FROM [claster_security].[ApiClient] c JOIN [claster_security].[ApiKeyAuditLog] a ON a.ClientId=c.ClientId
    WHERE c.ClientId=@Id COLLATE Latin1_General_100_BIN2 AND c.Enabled=0 AND c.DisplayName=N'P04.2 Test'
      AND c.[Description]=N'Fixture sintetica' AND c.ModifiedAtUtc IS NULL AND c.ModifiedBy IS NULL
      AND c.CreatedBy=@Actor AND DATEPART(TZOFFSET,c.CreatedAtUtc)=0
      AND a.EventType='CLIENT_CREATED' AND a.KeyId IS NULL AND a.EventAtUtc=c.CreatedAtUtc
      AND a.PerformedBy=@Actor AND a.CorrelationId=@Corr AND ISJSON(a.EventDetails)=1
      AND JSON_VALUE(a.EventDetails,'$.eventSchemaVersion')='1.0'
) OR (SELECT COUNT(*) FROM [claster_security].[ApiKeyAuditLog] WHERE ClientId=@Id COLLATE Latin1_General_100_BIN2)<>1
    THROW 53999,N'T01: creazione o audit non conforme.',1;
INSERT @Log VALUES ('T01','PASS',N'Creazione disabilitata e audit atomico: percorso positivo');
-- T02: Client duplicato
BEGIN TRY
    EXEC [claster_security].[usp_CreateApiClient] @ClientId=@Id,@DisplayName=N'Test',@Description=NULL,@CorrelationId=@Corr;
    THROW 53999,N'T02: operazione non rifiutata.',1;
END TRY
BEGIN CATCH
    IF ERROR_NUMBER()<>52102 THROW;
    IF @@TRANCOUNT<>0 THROW 53999,N'T02: transazione residua.',1;
    INSERT @Log VALUES ('T02','PASS',N'Client duplicato - errore 52102');
END CATCH;
-- T03: ID oltre 64 caratteri
BEGIN TRY
    EXEC [claster_security].[usp_CreateApiClient] @ClientId=@TooLongId,@DisplayName=N'Test',@Description=NULL,@CorrelationId=@Corr;
    THROW 53999,N'T03: operazione non rifiutata.',1;
END TRY
BEGIN CATCH
    IF ERROR_NUMBER()<>52001 THROW;
    IF @@TRANCOUNT<>0 THROW 53999,N'T03: transazione residua.',1;
    INSERT @Log VALUES ('T03','PASS',N'ID oltre 64 caratteri - errore 52001');
END CATCH;
-- T04: ID Unicode non ASCII
BEGIN TRY
    EXEC [claster_security].[usp_CreateApiClient] @ClientId=@BadUnicode,@DisplayName=N'Test',@Description=NULL,@CorrelationId=@Corr;
    THROW 53999,N'T04: operazione non rifiutata.',1;
END TRY
BEGIN CATCH
    IF ERROR_NUMBER()<>52001 THROW;
    IF @@TRANCOUNT<>0 THROW 53999,N'T04: transazione residua.',1;
    INSERT @Log VALUES ('T04','PASS',N'ID Unicode non ASCII - errore 52001');
END CATCH;
-- T05: ID con spazio finale
BEGIN TRY
    EXEC [claster_security].[usp_CreateApiClient] @ClientId=@BadTrailing,@DisplayName=N'Test',@Description=NULL,@CorrelationId=@Corr;
    THROW 53999,N'T05: operazione non rifiutata.',1;
END TRY
BEGIN CATCH
    IF ERROR_NUMBER()<>52001 THROW;
    IF @@TRANCOUNT<>0 THROW 53999,N'T05: transazione residua.',1;
    INSERT @Log VALUES ('T05','PASS',N'ID con spazio finale - errore 52001');
END CATCH;
-- T06: Denominazione vuota
BEGIN TRY
    EXEC [claster_security].[usp_CreateApiClient] @ClientId=@Absent,@DisplayName=@Blank,@Description=NULL,@CorrelationId=@Corr;
    THROW 53999,N'T06: operazione non rifiutata.',1;
END TRY
BEGIN CATCH
    IF ERROR_NUMBER()<>52002 THROW;
    IF @@TRANCOUNT<>0 THROW 53999,N'T06: transazione residua.',1;
    INSERT @Log VALUES ('T06','PASS',N'Denominazione vuota - errore 52002');
END CATCH;
-- T07: Denominazione sovradimensionata
BEGIN TRY
    EXEC [claster_security].[usp_CreateApiClient] @ClientId=@Absent,@DisplayName=@TooLongName,@Description=NULL,@CorrelationId=@Corr;
    THROW 53999,N'T07: operazione non rifiutata.',1;
END TRY
BEGIN CATCH
    IF ERROR_NUMBER()<>52002 THROW;
    IF @@TRANCOUNT<>0 THROW 53999,N'T07: transazione residua.',1;
    INSERT @Log VALUES ('T07','PASS',N'Denominazione sovradimensionata - errore 52002');
END CATCH;
-- T08: Descrizione sovradimensionata
BEGIN TRY
    EXEC [claster_security].[usp_CreateApiClient] @ClientId=@Absent,@DisplayName=N'Test',@Description=@TooLongDescription,@CorrelationId=@Corr;
    THROW 53999,N'T08: operazione non rifiutata.',1;
END TRY
BEGIN CATCH
    IF ERROR_NUMBER()<>52002 THROW;
    IF @@TRANCOUNT<>0 THROW 53999,N'T08: transazione residua.',1;
    INSERT @Log VALUES ('T08','PASS',N'Descrizione sovradimensionata - errore 52002');
END CATCH;
-- T09: CorrelationId vuoto
BEGIN TRY
    EXEC [claster_security].[usp_CreateApiClient] @ClientId=@Absent,@DisplayName=N'Test',@Description=NULL,@CorrelationId=@Zero;
    THROW 53999,N'T09: operazione non rifiutata.',1;
END TRY
BEGIN CATCH
    IF ERROR_NUMBER()<>52006 THROW;
    IF @@TRANCOUNT<>0 THROW 53999,N'T09: transazione residua.',1;
    INSERT @Log VALUES ('T09','PASS',N'CorrelationId vuoto - errore 52006');
END CATCH;
-- T10: Enabled non binario
BEGIN TRY
    EXEC [claster_security].[usp_SetApiClientEnabled] @ClientId=@Id,@Enabled=2,@ExpectedRowVersion=@RV0,@Reason=N'Test P04.2',@CorrelationId=@Corr;
    THROW 53999,N'T10: operazione non rifiutata.',1;
END TRY
BEGIN CATCH
    IF ERROR_NUMBER()<>52002 THROW;
    IF @@TRANCOUNT<>0 THROW 53999,N'T10: transazione residua.',1;
    INSERT @Log VALUES ('T10','PASS',N'Enabled non binario - errore 52002');
END CATCH;
-- T11: Motivazione vuota
BEGIN TRY
    EXEC [claster_security].[usp_SetApiClientEnabled] @ClientId=@Id,@Enabled=1,@ExpectedRowVersion=@RV0,@Reason=@Blank,@CorrelationId=@Corr;
    THROW 53999,N'T11: operazione non rifiutata.',1;
END TRY
BEGIN CATCH
    IF ERROR_NUMBER()<>52002 THROW;
    IF @@TRANCOUNT<>0 THROW 53999,N'T11: transazione residua.',1;
    INSERT @Log VALUES ('T11','PASS',N'Motivazione vuota - errore 52002');
END CATCH;
-- T12: RowVersion corta
BEGIN TRY
    EXEC [claster_security].[usp_SetApiClientEnabled] @ClientId=@Id,@Enabled=1,@ExpectedRowVersion=0x00,@Reason=N'Test P04.2',@CorrelationId=@Corr;
    THROW 53999,N'T12: operazione non rifiutata.',1;
END TRY
BEGIN CATCH
    IF ERROR_NUMBER()<>52007 THROW;
    IF @@TRANCOUNT<>0 THROW 53999,N'T12: transazione residua.',1;
    INSERT @Log VALUES ('T12','PASS',N'RowVersion corta - errore 52007');
END CATCH;
-- T13: RowVersion lunga
BEGIN TRY
    EXEC [claster_security].[usp_SetApiClientEnabled] @ClientId=@Id,@Enabled=1,@ExpectedRowVersion=0x010203040506070809,@Reason=N'Test P04.2',@CorrelationId=@Corr;
    THROW 53999,N'T13: operazione non rifiutata.',1;
END TRY
BEGIN CATCH
    IF ERROR_NUMBER()<>52007 THROW;
    IF @@TRANCOUNT<>0 THROW 53999,N'T13: transazione residua.',1;
    INSERT @Log VALUES ('T13','PASS',N'RowVersion lunga - errore 52007');
END CATCH;
-- T14: Client inesistente
BEGIN TRY
    EXEC [claster_security].[usp_SetApiClientEnabled] @ClientId=@Absent,@Enabled=1,@ExpectedRowVersion=@RV0,@Reason=N'Test P04.2',@CorrelationId=@Corr;
    THROW 53999,N'T14: operazione non rifiutata.',1;
END TRY
BEGIN CATCH
    IF ERROR_NUMBER()<>52101 THROW;
    IF @@TRANCOUNT<>0 THROW 53999,N'T14: transazione residua.',1;
    INSERT @Log VALUES ('T14','PASS',N'Client inesistente - errore 52101');
END CATCH;
-- T15: rifiuto del contesto esterno senza rollback del chiamante.
BEGIN TRANSACTION;
BEGIN TRY
    EXEC [claster_security].[usp_SetApiClientEnabled] @ClientId=@Id,@Enabled=1,
         @ExpectedRowVersion=@RV0,@Reason=N'Test contesto esterno',@CorrelationId=@Corr;
    THROW 53999,N'T15: contesto esterno accettato.',1;
END TRY
BEGIN CATCH
    SET @Err=ERROR_NUMBER();
    IF @Err<>52008 OR @@TRANCOUNT<>1 OR XACT_STATE()<>1
    BEGIN
        IF XACT_STATE()<>0 ROLLBACK TRANSACTION;
        THROW 53999,N'T15: contesto esterno non preservato.',1;
    END;
    ROLLBACK TRANSACTION;
    INSERT @Log VALUES ('T15','PASS',N'Transazione esterna rifiutata e preservata');
END CATCH;
IF NOT EXISTS (SELECT 1 FROM [claster_security].[ApiClient] WHERE ClientId=@Id COLLATE Latin1_General_100_BIN2
    AND Enabled=0 AND [RowVersion]=@RV0)
   OR (SELECT COUNT(*) FROM [claster_security].[ApiKeyAuditLog] WHERE ClientId=@Id COLLATE Latin1_General_100_BIN2)<>1
   OR EXISTS (SELECT 1 FROM [claster_security].[ApiClient] WHERE ClientId=@Absent COLLATE Latin1_General_100_BIN2)
    THROW 53999,N'T16: effetti indesiderati dopo errori di validazione.',1;
INSERT @Log VALUES ('T16','PASS',N'Nessuna modifica o audit dopo operazioni rifiutate');
-- T17: abilitazione
EXEC [claster_security].[usp_SetApiClientEnabled] @ClientId=@Id,@Enabled=1,@ExpectedRowVersion=@RV0,@Reason=N'Test P04.2',@CorrelationId=@Corr;
SELECT @RV1=[RowVersion] FROM [claster_security].[ApiClient] WHERE ClientId=@Id COLLATE Latin1_General_100_BIN2;
IF @RV1 IS NULL OR @RV1=@RV0 OR NOT EXISTS (
    SELECT 1 FROM [claster_security].[ApiClient] c JOIN [claster_security].[ApiKeyAuditLog] a ON a.ClientId=c.ClientId
    WHERE c.ClientId=@Id COLLATE Latin1_General_100_BIN2 AND c.Enabled=1 AND c.ModifiedBy=@Actor
      AND a.EventType='CLIENT_ENABLED' AND a.EventAtUtc=c.ModifiedAtUtc AND a.PerformedBy=@Actor
      AND a.CorrelationId=@Corr AND JSON_VALUE(a.EventDetails,'$.newEnabled')='true'
      AND JSON_VALUE(a.EventDetails,'$.previousEnabled')='false')
   OR (SELECT COUNT(*) FROM [claster_security].[ApiKeyAuditLog] WHERE ClientId=@Id COLLATE Latin1_General_100_BIN2)<>2
    THROW 53999,N'T17: abilitazione o audit non conforme.',1;
INSERT @Log VALUES ('T17','PASS',N'Abilitazione e nuova RowVersion');
-- T18: NO_CHANGE (il result set deve mostrare 1, NO_CHANGE, AuditId NULL).
EXEC [claster_security].[usp_SetApiClientEnabled] @ClientId=@Id,@Enabled=1,@ExpectedRowVersion=@RV1,@Reason=N'Test P04.2',@CorrelationId=@Corr;
IF NOT EXISTS (SELECT 1 FROM [claster_security].[ApiClient] WHERE ClientId=@Id COLLATE Latin1_General_100_BIN2 AND Enabled=1 AND [RowVersion]=@RV1)
   OR (SELECT COUNT(*) FROM [claster_security].[ApiKeyAuditLog] WHERE ClientId=@Id COLLATE Latin1_General_100_BIN2)<>2
    THROW 53999,N'T18: NO_CHANGE ha modificato dati o audit.',1;
INSERT @Log VALUES ('T18','PASS',N'NO_CHANGE: dati e audit invariati');
-- T19: RowVersion obsoleta su disabilitazione
BEGIN TRY
    EXEC [claster_security].[usp_SetApiClientEnabled] @ClientId=@Id,@Enabled=0,@ExpectedRowVersion=@RV0,@Reason=N'Test P04.2',@CorrelationId=@Corr;
    THROW 53999,N'T19: operazione non rifiutata.',1;
END TRY
BEGIN CATCH
    IF ERROR_NUMBER()<>52401 THROW;
    IF @@TRANCOUNT<>0 THROW 53999,N'T19: transazione residua.',1;
    INSERT @Log VALUES ('T19','PASS',N'RowVersion obsoleta su disabilitazione - errore 52401');
END CATCH;
-- T20: RowVersion obsoleta su metadati
BEGIN TRY
    EXEC [claster_security].[usp_UpdateApiClientMetadata] @ClientId=@Id,@DisplayName=N'P04.2 Test aggiornato',@Description=NULL,@ExpectedRowVersion=@RV0,@CorrelationId=@Corr;
    THROW 53999,N'T20: operazione non rifiutata.',1;
END TRY
BEGIN CATCH
    IF ERROR_NUMBER()<>52401 THROW;
    IF @@TRANCOUNT<>0 THROW 53999,N'T20: transazione residua.',1;
    INSERT @Log VALUES ('T20','PASS',N'RowVersion obsoleta su metadati - errore 52401');
END CATCH;
-- T21: modifica metadati e rimozione esplicita della descrizione.
EXEC [claster_security].[usp_UpdateApiClientMetadata] @ClientId=@Id,@DisplayName=N'P04.2 Test aggiornato',@Description=NULL,@ExpectedRowVersion=@RV1,@CorrelationId=@Corr;
SELECT @RV2=[RowVersion] FROM [claster_security].[ApiClient] WHERE ClientId=@Id COLLATE Latin1_General_100_BIN2;
IF @RV2 IS NULL OR @RV2=@RV1 OR NOT EXISTS (
    SELECT 1 FROM [claster_security].[ApiClient] c JOIN [claster_security].[ApiKeyAuditLog] a ON a.ClientId=c.ClientId
    WHERE c.ClientId=@Id COLLATE Latin1_General_100_BIN2 AND c.Enabled=1
      AND c.DisplayName=N'P04.2 Test aggiornato' AND c.[Description] IS NULL
      AND c.CreatedBy=@Actor AND c.ModifiedBy=@Actor AND a.EventType='CLIENT_UPDATED'
      AND a.EventAtUtc=c.ModifiedAtUtc AND a.PerformedBy=@Actor AND a.CorrelationId=@Corr
      AND JSON_VALUE(a.EventDetails,'$.displayNameChanged')='true'
      AND JSON_VALUE(a.EventDetails,'$.descriptionChanged')='true')
   OR (SELECT COUNT(*) FROM [claster_security].[ApiKeyAuditLog] WHERE ClientId=@Id COLLATE Latin1_General_100_BIN2)<>3
    THROW 53999,N'T21: aggiornamento metadati non conforme.',1;
INSERT @Log VALUES ('T21','PASS',N'Metadati aggiornati, descrizione NULL, Enabled invariato');
-- T22: NO_CHANGE su metadati.
EXEC [claster_security].[usp_UpdateApiClientMetadata] @ClientId=@Id,@DisplayName=N'P04.2 Test aggiornato',@Description=NULL,@ExpectedRowVersion=@RV2,@CorrelationId=@Corr;
IF NOT EXISTS (SELECT 1 FROM [claster_security].[ApiClient] WHERE ClientId=@Id COLLATE Latin1_General_100_BIN2 AND [RowVersion]=@RV2)
   OR (SELECT COUNT(*) FROM [claster_security].[ApiKeyAuditLog] WHERE ClientId=@Id COLLATE Latin1_General_100_BIN2)<>3
    THROW 53999,N'T22: NO_CHANGE ha modificato dati o audit.',1;
INSERT @Log VALUES ('T22','PASS',N'Metadati identici: dati e audit invariati');
-- T23: disabilitazione conclusiva.
EXEC [claster_security].[usp_SetApiClientEnabled] @ClientId=@Id,@Enabled=0,@ExpectedRowVersion=@RV2,@Reason=N'Test P04.2',@CorrelationId=@Corr;
SELECT @RV3=[RowVersion] FROM [claster_security].[ApiClient] WHERE ClientId=@Id COLLATE Latin1_General_100_BIN2;
IF @RV3 IS NULL OR @RV3=@RV2 OR NOT EXISTS (
    SELECT 1 FROM [claster_security].[ApiClient] c JOIN [claster_security].[ApiKeyAuditLog] a ON a.ClientId=c.ClientId
    WHERE c.ClientId=@Id COLLATE Latin1_General_100_BIN2 AND c.Enabled=0 AND a.EventType='CLIENT_DISABLED'
      AND a.EventAtUtc=c.ModifiedAtUtc AND a.PerformedBy=@Actor AND a.CorrelationId=@Corr
      AND JSON_VALUE(a.EventDetails,'$.newEnabled')='false')
   OR (SELECT COUNT(*) FROM [claster_security].[ApiKeyAuditLog] WHERE ClientId=@Id COLLATE Latin1_General_100_BIN2)<>4
    THROW 53999,N'T23: disabilitazione o audit non conforme.',1;
INSERT @Log VALUES ('T23','PASS',N'Client fittizio disabilitato');
-- T24: immutabilita dei dati di creazione, assenza di credenziali, audit completo.
IF EXISTS (SELECT 1 FROM [claster_security].[ApiKeyCredential] WHERE ClientId=@Id COLLATE Latin1_General_100_BIN2)
   OR NOT EXISTS (SELECT 1 FROM [claster_security].[ApiClient] c JOIN [claster_security].[ApiKeyAuditLog] a ON a.ClientId=c.ClientId
       WHERE c.ClientId=@Id COLLATE Latin1_General_100_BIN2 AND a.EventType='CLIENT_CREATED'
       AND c.CreatedAtUtc=a.EventAtUtc AND c.CreatedBy=a.PerformedBy)
   OR EXISTS (SELECT 1 FROM [claster_security].[ApiKeyAuditLog] WHERE ClientId=@Id COLLATE Latin1_General_100_BIN2
       AND (KeyId IS NOT NULL OR DATEPART(TZOFFSET,EventAtUtc)<>0 OR CorrelationId<>@Corr OR PerformedBy<>@Actor OR ISJSON(EventDetails)<>1))
   OR @@TRANCOUNT<>0
    THROW 53999,N'T24: integrita finale non conforme.',1;
INSERT @Log VALUES ('T24','PASS',N'Identita, audit, UTC, nessuna credenziale e nessuna transazione residua');
SELECT TestId,Result,Detail FROM @Log ORDER BY TestId;
SELECT COUNT(*) AS PassedChecks, @Id AS TestClientId, @Corr AS CorrelationId,
       N'Collaudo automatico completato; test concorrenti e fault injection ancora da eseguire' AS Result
FROM @Log WHERE Result='PASS';
SELECT ClientId,DisplayName,Enabled,CreatedAtUtc,CreatedBy,ModifiedAtUtc,ModifiedBy,[RowVersion]
FROM [claster_security].[ApiClient] WHERE ClientId=@Id COLLATE Latin1_General_100_BIN2;
SELECT AuditId,ClientId,EventType,EventAtUtc,PerformedBy,CorrelationId,EventDetails
FROM [claster_security].[ApiKeyAuditLog] WHERE ClientId=@Id COLLATE Latin1_General_100_BIN2 ORDER BY AuditId;

/* APPENDICE - TEST MANUALI, NON ESEGUITI DAL BATCH

M01 - Creazione concorrente (due connessioni, DB di collaudo isolato):
  Scegliere un ID fittizio nuovo uguale nelle due connessioni. Eseguire nello
  stesso intervallo temporale, in sessioni senza transazioni esterne:
    DECLARE @C uniqueidentifier=NEWID();
    EXEC claster_security.usp_CreateApiClient @ClientId=N'p042-concurrent-01',
      @DisplayName=N'Concorrenza', @CorrelationId=@C;
  Atteso: una sola creazione, una sola riga CLIENT_CREATED; l'altra chiamata
  ottiene 52102 (un eventuale deadlock va registrato, analizzato e riprovato).
  Verificare che il client sia disabilitato. Scegliere un nuovo ID per ogni ripetizione.

M02 - Aggiornamento concorrente (due connessioni):
  Usare un client di prova disabilitato, senza credenziali. Leggere in entrambe
  le sessioni lo stesso token RowVersion e conservarlo in una variabile binaria.
  Eseguire usp_UpdateApiClientMetadata con due descrizioni differenti e lo
  stesso token. Atteso: un SUCCESS, un 52401, un solo nuovo evento CLIENT_UPDATED.
  Non leggere nuovamente il token tra i due tentativi. Verificare anche la
  risposta a token obsoleto quando il valore richiesto e' gia' presente.

M03 - Atomicita in caso di errore di audit (SOLO copia isolata/disponibile,
  NON su un database condiviso, NON in produzione). Coordinarsi con il DBA.
  Verificare che il trigger di test non esista e che l'ID scelto sia assente.
  Creare in un batch separato il seguente trigger temporaneo di fault injection:

    CREATE TRIGGER [claster_security].[tr_P042_TestAuditFailure]
    ON [claster_security].[ApiKeyAuditLog] AFTER INSERT
    AS
    BEGIN
        SET NOCOUNT ON;
        IF EXISTS (SELECT 1 FROM inserted WHERE ClientId='p042-audit-fault-01')
            THROW 52990,N'P042 test audit failure',1;
    END;

  In un nuovo batch:
    DECLARE @C uniqueidentifier=NEWID();
    EXEC claster_security.usp_CreateApiClient @ClientId=N'p042-audit-fault-01',
      @DisplayName=N'Fault injection',@CorrelationId=@C;
  Atteso: 52501 con numero nativo 52990; nessuna riga client, nessun audit per
  l'ID, nessuna transazione residua. Verificare in una nuova interrogazione.
  Rimuovere SEMPRE il solo trigger di collaudo appena creato, anche in caso
  di esito anomalo, previa verifica del nome e del DB isolato:
    DROP TRIGGER [claster_security].[tr_P042_TestAuditFailure];
  Per estendere il test alle modifiche: creare il client prima del trigger,
  rilevare token e audit, installare il trigger, chiamare SetEnabled o
  UpdateMetadata, accertare 52501 e dati/token/audit invariati; rimuovere trigger.
  I buchi nei valori IDENTITY o ROWVERSION globali dopo rollback sono normali.

M04 - Contratto output: ispezionare i result set SUCCESS e NO_CHANGE. Attese
  8 colonne, AuditId non NULL per SUCCESS, NULL per NO_CHANGE. Confrontare
  NewRowVersion con la riga persistita subito dopo la chiamata (senza scritture
  concorrenti). Nessun result set di successo in caso di errore.

M05 - Effetti di disabilitazione su credenziali: rinviato a P04.3-P04.5 poiche'
  P04.2 non dispone ancora delle procedure di emissione e autenticazione.
  La segregazione effettiva dei privilegi e' rinviata a P05.
*/
