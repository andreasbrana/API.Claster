/* CLASTER - P04.3 - Collaudo automatico v1.0
   SOLO database di collaudo isolato. Impostare @ConfirmSyntheticWrite=1 consapevolmente.
   Crea due client disabilitati e due credenziali DRAFT sintetiche; nessuna chiave
   originale, nessuna attivazione, nessun accesso REST. I digest sono fixture
   da GUID casuali, NON credenziali reali. Nessun DELETE di evidenze (solo rimozione permessi tramite SP).
   Le chiamate EXEC restituiscono result set intermedi: leggere anche Messaggi,
   dove il riepilogo finale e' emesso con RAISERROR informativo. Non usare INSERT EXEC:
   le procedure possiedono la propria transazione. Non rieseguire in caso di esito incerto.
   I test su attivazione/revoca e concorrenza effettiva restano separati, vedi appendice. */
SET NOCOUNT ON;
-- Configurare esplicitamente l'ambiente autorizzato.
DECLARE @ExpectedDatabase sysname = NULL;
DECLARE @ExpectedServer sysname = NULL;
DECLARE @ConfirmSyntheticWrite bit = 0;

-- Interrompe l'esecuzione in assenza di configurazione.
IF NULLIF(LTRIM(RTRIM(@ExpectedDatabase)), N'') IS NULL
   OR NULLIF(LTRIM(RTRIM(@ExpectedServer)), N'') IS NULL
    THROW 53910, N'Server e database attesi non configurati.', 1;

-- Verifica la corrispondenza del server.
IF ISNULL(@@SERVERNAME, N'') COLLATE Latin1_General_100_BIN2
   <> @ExpectedServer COLLATE Latin1_General_100_BIN2
    THROW 53910, N'Server non corrispondente.', 1;
IF @@TRANCOUNT<>0 OR (@@OPTIONS & 2)=2
BEGIN
 RAISERROR(N'Usare una sessione senza transazioni aperte o implicite.',16,1);
 RETURN;
END;
IF ISNULL(@ConfirmSyntheticWrite,0)<>1 OR DB_NAME() COLLATE Latin1_General_100_BIN2<>@ExpectedDatabase COLLATE Latin1_General_100_BIN2
 OR DB_ID()<=4 THROW 53910,N'Collaudo non autorizzato o database errato.',1;
IF OBJECT_ID(N'claster_security.usp_CreateApiKeyCredential',N'P') IS NULL
 OR OBJECT_ID(N'claster_security.usp_AssignApiKeyPermission',N'P') IS NULL
 OR OBJECT_ID(N'claster_security.usp_RemoveApiKeyPermission',N'P') IS NULL
 OR OBJECT_ID(N'claster_security.usp_CreateApiClient',N'P') IS NULL THROW 53911,N'Installare prima P04.2 e P04.3.',1;
SET XACT_ABORT OFF;
DECLARE @Suffix nvarchar(32)=REPLACE(CONVERT(nvarchar(36),NEWID()),N'-',N'');
DECLARE @C1 nvarchar(64)=N'p043-c1-'+@Suffix,@C2 nvarchar(64)=N'p043-c2-'+@Suffix,
 @K1 nvarchar(64)=N'p043-k1-'+@Suffix,@K2 nvarchar(64)=N'p043-k2-'+@Suffix,
 @Absent nvarchar(64)=N'p043-abs-'+@Suffix;
DECLARE @Corr uniqueidentifier=NEWID(),@Zero uniqueidentifier='00000000-0000-0000-0000-000000000000';
DECLARE @H1 varbinary(32)=HASHBYTES('SHA2_256',CONVERT(varbinary(16),NEWID())),
 @H2 varbinary(32)=HASHBYTES('SHA2_256',CONVERT(varbinary(16),NEWID())),
 @BadHash varbinary(max)=0x0102,@LongHash varbinary(max)=CONVERT(varbinary(max),REPLICATE('x',33));
DECLARE @Expiry datetimeoffset(7)=TODATETIMEOFFSET(DATEADD(DAY,1,SYSUTCDATETIME()),'+00:00'),
 @Past datetimeoffset(7)=TODATETIMEOFFSET(DATEADD(DAY,-1,SYSUTCDATETIME()),'+00:00');
DECLARE @Offset datetimeoffset(7)=SWITCHOFFSET(@Expiry,'+01:00');
DECLARE @RV0 binary(8),@RV1 binary(8),@RV2 binary(8),@RV3 binary(8),@RV4 binary(8),@BadRV varbinary(max)=0x01;
DECLARE @LongId nvarchar(max)=REPLICATE(CONVERT(nvarchar(max),N'a'),65),@UnicodeId nvarchar(64)=N'p043-'+NCHAR(0xFF21),
 @LongDescription nvarchar(max)=REPLICATE(CONVERT(nvarchar(max),N'a'),501),@Actor nvarchar(256)=ORIGINAL_LOGIN();
DECLARE @TestId varchar(10)='SETUP',@Err int=0,@Failure nvarchar(2048)=NULL,@FailureNumber int=NULL;
DECLARE @Log TABLE (TestId varchar(10) PRIMARY KEY, Detail nvarchar(200));
-- Messaggio recuperabile anche se il client visualizza soltanto il primo result set.
DECLARE @CorrText varchar(36)=CONVERT(varchar(36),@Corr);
RAISERROR(N'P04.3 START: client=%s; key=%s; correlation=%s',10,1,@C1,@K1,@CorrText) WITH NOWAIT;
BEGIN TRY
    SET @TestId='T01';
    EXEC [claster_security].[usp_CreateApiClient] @ClientId=@C1,@DisplayName=N'P04.3 fixture 1',@Description=NULL,@CorrelationId=@Corr;
    EXEC [claster_security].[usp_CreateApiClient] @ClientId=@C2,@DisplayName=N'P04.3 fixture 2',@Description=NULL,@CorrelationId=@Corr;
    IF (SELECT COUNT(*) FROM [claster_security].[ApiClient] WHERE ClientId IN (@C1 COLLATE Latin1_General_100_BIN2,@C2 COLLATE Latin1_General_100_BIN2) AND Enabled=0)<>2
        THROW 53919,N'Condizione di collaudo non soddisfatta.',1;
    INSERT @Log VALUES (@TestId,N'Creazione dei due client disabilitati');
    SET @TestId='T02';
    EXEC [claster_security].[usp_CreateApiKeyCredential] @KeyId=@K1,@ClientId=@C1,@SecretHash=@H1,@Description=N'Fixture sintetica',@ExpiresAtUtc=@Expiry,@ReplacesKeyId=NULL,@CorrelationId=@Corr;
    SELECT @RV0=[RowVersion] FROM [claster_security].[ApiKeyCredential] WHERE KeyId=@K1 COLLATE Latin1_General_100_BIN2;
    IF @RV0 IS NULL OR NOT EXISTS (SELECT 1 FROM [claster_security].[ApiKeyCredential] k JOIN [claster_security].[ApiKeyAuditLog] a ON a.KeyId=k.KeyId AND a.ClientId=k.ClientId
     WHERE k.KeyId=@K1 COLLATE Latin1_General_100_BIN2 AND k.ClientId=@C1 COLLATE Latin1_General_100_BIN2 AND k.SecretHash=@H1
     AND k.Enabled=0 AND k.ActivatedAtUtc IS NULL AND k.RevokedAtUtc IS NULL AND k.ReplacesKeyId IS NULL
     AND k.ModifiedAtUtc IS NULL AND k.ModifiedBy IS NULL AND k.CreatedBy=@Actor AND k.ExpiresAtUtc=@Expiry
     AND DATEPART(TZOFFSET,k.CreatedAtUtc)=0 AND a.EventType='KEY_CREATED' AND a.EventAtUtc=k.CreatedAtUtc
     AND a.PerformedBy=@Actor AND a.CorrelationId=@Corr AND JSON_VALUE(a.EventDetails,'$.enabled')='false')
     OR EXISTS (SELECT 1 FROM [claster_security].[ApiKeyPermission] WHERE KeyId=@K1 COLLATE Latin1_General_100_BIN2)
        THROW 53919,N'Condizione di collaudo non soddisfatta.',1;
    INSERT @Log VALUES (@TestId,N'Emissione DRAFT con client disabilitato e audit coerente');
    SET @TestId='T03';
    SET @Err=0;
    BEGIN TRY
        EXEC [claster_security].[usp_CreateApiKeyCredential] @KeyId=@K1,@ClientId=@C1,@SecretHash=@H2,@Description=N'Fixture sintetica',@ExpiresAtUtc=@Expiry,@ReplacesKeyId=NULL,@CorrelationId=@Corr;
    END TRY
    BEGIN CATCH
        SET @Err=ERROR_NUMBER();
    END CATCH;
    IF @Err<>52202 OR @@TRANCOUNT<>0
        THROW 53919,N'Codice di errore o stato transazionale inatteso.',1;
    INSERT @Log VALUES (@TestId,N'KeyId duplicato');
    SET @TestId='T04';
    SET @Err=0;
    BEGIN TRY
        EXEC [claster_security].[usp_CreateApiKeyCredential] @KeyId=@K2,@ClientId=@C2,@SecretHash=@H1,@Description=N'Fixture sintetica',@ExpiresAtUtc=@Expiry,@ReplacesKeyId=NULL,@CorrelationId=@Corr;
    END TRY
    BEGIN CATCH
        SET @Err=ERROR_NUMBER();
    END CATCH;
    IF @Err<>52203 OR @@TRANCOUNT<>0
        THROW 53919,N'Codice di errore o stato transazionale inatteso.',1;
    INSERT @Log VALUES (@TestId,N'Digest duplicato fra client distinti');
    SET @TestId='T05';
    SET @Err=0;
    BEGIN TRY
        EXEC [claster_security].[usp_CreateApiKeyCredential] @KeyId=@K2,@ClientId=@Absent,@SecretHash=@H2,@Description=N'Fixture sintetica',@ExpiresAtUtc=@Expiry,@ReplacesKeyId=NULL,@CorrelationId=@Corr;
    END TRY
    BEGIN CATCH
        SET @Err=ERROR_NUMBER();
    END CATCH;
    IF @Err<>52101 OR @@TRANCOUNT<>0
        THROW 53919,N'Codice di errore o stato transazionale inatteso.',1;
    INSERT @Log VALUES (@TestId,N'Client inesistente');
    SET @TestId='T06';
    SET @Err=0;
    BEGIN TRY
        EXEC [claster_security].[usp_CreateApiKeyCredential] @KeyId=@LongId,@ClientId=@C1,@SecretHash=@H2,@Description=N'Fixture sintetica',@ExpiresAtUtc=@Expiry,@ReplacesKeyId=NULL,@CorrelationId=@Corr;
    END TRY
    BEGIN CATCH
        SET @Err=ERROR_NUMBER();
    END CATCH;
    IF @Err<>52001 OR @@TRANCOUNT<>0
        THROW 53919,N'Codice di errore o stato transazionale inatteso.',1;
    INSERT @Log VALUES (@TestId,N'KeyId oltre 64 caratteri');
    SET @TestId='T07';
    SET @Err=0;
    BEGIN TRY
        EXEC [claster_security].[usp_CreateApiKeyCredential] @KeyId=@UnicodeId,@ClientId=@C1,@SecretHash=@H2,@Description=N'Fixture sintetica',@ExpiresAtUtc=@Expiry,@ReplacesKeyId=NULL,@CorrelationId=@Corr;
    END TRY
    BEGIN CATCH
        SET @Err=ERROR_NUMBER();
    END CATCH;
    IF @Err<>52001 OR @@TRANCOUNT<>0
        THROW 53919,N'Codice di errore o stato transazionale inatteso.',1;
    INSERT @Log VALUES (@TestId,N'KeyId Unicode non ASCII');
    SET @TestId='T08';
    SET @Err=0;
    BEGIN TRY
        EXEC [claster_security].[usp_CreateApiKeyCredential] @KeyId=N'key ',@ClientId=@C1,@SecretHash=@H2,@Description=N'Fixture sintetica',@ExpiresAtUtc=@Expiry,@ReplacesKeyId=NULL,@CorrelationId=@Corr;
    END TRY
    BEGIN CATCH
        SET @Err=ERROR_NUMBER();
    END CATCH;
    IF @Err<>52001 OR @@TRANCOUNT<>0
        THROW 53919,N'Codice di errore o stato transazionale inatteso.',1;
    INSERT @Log VALUES (@TestId,N'KeyId con spazio finale');
    SET @TestId='T09';
    SET @Err=0;
    BEGIN TRY
        EXEC [claster_security].[usp_CreateApiKeyCredential] @KeyId=@K2,@ClientId=@C1,@SecretHash=@BadHash,@Description=N'Fixture sintetica',@ExpiresAtUtc=@Expiry,@ReplacesKeyId=NULL,@CorrelationId=@Corr;
    END TRY
    BEGIN CATCH
        SET @Err=ERROR_NUMBER();
    END CATCH;
    IF @Err<>52003 OR @@TRANCOUNT<>0
        THROW 53919,N'Codice di errore o stato transazionale inatteso.',1;
    INSERT @Log VALUES (@TestId,N'Digest troppo corto');
    SET @TestId='T10';
    SET @Err=0;
    BEGIN TRY
        EXEC [claster_security].[usp_CreateApiKeyCredential] @KeyId=@K2,@ClientId=@C1,@SecretHash=@LongHash,@Description=N'Fixture sintetica',@ExpiresAtUtc=@Expiry,@ReplacesKeyId=NULL,@CorrelationId=@Corr;
    END TRY
    BEGIN CATCH
        SET @Err=ERROR_NUMBER();
    END CATCH;
    IF @Err<>52003 OR @@TRANCOUNT<>0
        THROW 53919,N'Codice di errore o stato transazionale inatteso.',1;
    INSERT @Log VALUES (@TestId,N'Digest troppo lungo');
    SET @TestId='T11';
    SET @Err=0;
    BEGIN TRY
        EXEC [claster_security].[usp_CreateApiKeyCredential] @KeyId=@K2,@ClientId=@C1,@SecretHash=@H2,@Description=@LongDescription,@ExpiresAtUtc=@Expiry,@ReplacesKeyId=NULL,@CorrelationId=@Corr;
    END TRY
    BEGIN CATCH
        SET @Err=ERROR_NUMBER();
    END CATCH;
    IF @Err<>52002 OR @@TRANCOUNT<>0
        THROW 53919,N'Codice di errore o stato transazionale inatteso.',1;
    INSERT @Log VALUES (@TestId,N'Descrizione sovradimensionata');
    SET @TestId='T12';
    SET @Err=0;
    BEGIN TRY
        EXEC [claster_security].[usp_CreateApiKeyCredential] @KeyId=@K2,@ClientId=@C1,@SecretHash=@H2,@Description=N'Fixture sintetica',@ExpiresAtUtc=@Past,@ReplacesKeyId=NULL,@CorrelationId=@Corr;
    END TRY
    BEGIN CATCH
        SET @Err=ERROR_NUMBER();
    END CATCH;
    IF @Err<>52005 OR @@TRANCOUNT<>0
        THROW 53919,N'Codice di errore o stato transazionale inatteso.',1;
    INSERT @Log VALUES (@TestId,N'Scadenza passata');
    SET @TestId='T13';
    SET @Err=0;
    BEGIN TRY
        EXEC [claster_security].[usp_CreateApiKeyCredential] @KeyId=@K2,@ClientId=@C1,@SecretHash=@H2,@Description=N'Fixture sintetica',@ExpiresAtUtc=@Offset,@ReplacesKeyId=NULL,@CorrelationId=@Corr;
    END TRY
    BEGIN CATCH
        SET @Err=ERROR_NUMBER();
    END CATCH;
    IF @Err<>52004 OR @@TRANCOUNT<>0
        THROW 53919,N'Codice di errore o stato transazionale inatteso.',1;
    INSERT @Log VALUES (@TestId,N'Scadenza non UTC');
    SET @TestId='T14';
    SET @Err=0;
    BEGIN TRY
        EXEC [claster_security].[usp_CreateApiKeyCredential] @KeyId=@K2,@ClientId=@C1,@SecretHash=@H2,@Description=N'Fixture sintetica',@ExpiresAtUtc=@Expiry,@ReplacesKeyId=NULL,@CorrelationId=@Zero;
    END TRY
    BEGIN CATCH
        SET @Err=ERROR_NUMBER();
    END CATCH;
    IF @Err<>52006 OR @@TRANCOUNT<>0
        THROW 53919,N'Codice di errore o stato transazionale inatteso.',1;
    INSERT @Log VALUES (@TestId,N'CorrelationId vuoto');
    SET @TestId='T15';
    SET @Err=0;
    BEGIN TRY
        EXEC [claster_security].[usp_CreateApiKeyCredential] @KeyId=@K2,@ClientId=@C1,@SecretHash=@H2,@Description=N'Fixture sintetica',@ExpiresAtUtc=@Expiry,@ReplacesKeyId=@K2,@CorrelationId=@Corr;
    END TRY
    BEGIN CATCH
        SET @Err=ERROR_NUMBER();
    END CATCH;
    IF @Err<>52207 OR @@TRANCOUNT<>0
        THROW 53919,N'Codice di errore o stato transazionale inatteso.',1;
    INSERT @Log VALUES (@TestId,N'Sostituzione di se stessa');
    SET @TestId='T16';
    SET @Err=0;
    BEGIN TRY
        EXEC [claster_security].[usp_CreateApiKeyCredential] @KeyId=@K2,@ClientId=@C1,@SecretHash=@H2,@Description=N'Fixture sintetica',@ExpiresAtUtc=@Expiry,@ReplacesKeyId=@Absent,@CorrelationId=@Corr;
    END TRY
    BEGIN CATCH
        SET @Err=ERROR_NUMBER();
    END CATCH;
    IF @Err<>52207 OR @@TRANCOUNT<>0
        THROW 53919,N'Codice di errore o stato transazionale inatteso.',1;
    INSERT @Log VALUES (@TestId,N'Sostituzione inesistente');
    SET @TestId='T17';
    SET @Err=0;
    BEGIN TRY
        EXEC [claster_security].[usp_CreateApiKeyCredential] @KeyId=@K2,@ClientId=@C2,@SecretHash=@H2,@Description=N'Fixture sintetica',@ExpiresAtUtc=@Expiry,@ReplacesKeyId=@K1,@CorrelationId=@Corr;
    END TRY
    BEGIN CATCH
        SET @Err=ERROR_NUMBER();
    END CATCH;
    IF @Err<>52207 OR @@TRANCOUNT<>0
        THROW 53919,N'Codice di errore o stato transazionale inatteso.',1;
    INSERT @Log VALUES (@TestId,N'Sostituzione di altro client');
    SET @TestId='T18';
    EXEC [claster_security].[usp_CreateApiKeyCredential] @KeyId=@K2,@ClientId=@C1,@SecretHash=@H2,@Description=N'Fixture sintetica',@ExpiresAtUtc=@Expiry,@ReplacesKeyId=@K1,@CorrelationId=@Corr;
    IF NOT EXISTS(SELECT 1 FROM [claster_security].[ApiKeyCredential] WHERE KeyId=@K2 COLLATE Latin1_General_100_BIN2 AND ClientId=@C1 COLLATE Latin1_General_100_BIN2 AND ReplacesKeyId=@K1 COLLATE Latin1_General_100_BIN2 AND Enabled=0 AND ActivatedAtUtc IS NULL AND RevokedAtUtc IS NULL)
     OR NOT EXISTS(SELECT 1 FROM [claster_security].[ApiKeyCredential] WHERE KeyId=@K1 COLLATE Latin1_General_100_BIN2 AND [RowVersion]=@RV0 AND ReplacesKeyId IS NULL)
        THROW 53919,N'Condizione di collaudo non soddisfatta.',1;
    INSERT @Log VALUES (@TestId,N'Sostituzione valida; precedente invariata');
    SET @TestId='T19';
    SET @Err=0;
    BEGIN TRY
        EXEC [claster_security].[usp_AssignApiKeyPermission] @KeyId=@K1,@PermissionCode=N'payload.admin',@ExpectedRowVersion=@RV0,@CorrelationId=@Corr;
    END TRY
    BEGIN CATCH
        SET @Err=ERROR_NUMBER();
    END CATCH;
    IF @Err<>52301 OR @@TRANCOUNT<>0
        THROW 53919,N'Codice di errore o stato transazionale inatteso.',1;
    INSERT @Log VALUES (@TestId,N'Permesso sconosciuto');
    SET @TestId='T20';
    SET @Err=0;
    BEGIN TRY
        EXEC [claster_security].[usp_AssignApiKeyPermission] @KeyId=@K1,@PermissionCode=N'Payload.read',@ExpectedRowVersion=@RV0,@CorrelationId=@Corr;
    END TRY
    BEGIN CATCH
        SET @Err=ERROR_NUMBER();
    END CATCH;
    IF @Err<>52301 OR @@TRANCOUNT<>0
        THROW 53919,N'Codice di errore o stato transazionale inatteso.',1;
    INSERT @Log VALUES (@TestId,N'Permesso con capitalizzazione diversa');
    SET @TestId='T21';
    SET @Err=0;
    BEGIN TRY
        EXEC [claster_security].[usp_AssignApiKeyPermission] @KeyId=@K1,@PermissionCode=N'payload.read ',@ExpectedRowVersion=@RV0,@CorrelationId=@Corr;
    END TRY
    BEGIN CATCH
        SET @Err=ERROR_NUMBER();
    END CATCH;
    IF @Err<>52301 OR @@TRANCOUNT<>0
        THROW 53919,N'Codice di errore o stato transazionale inatteso.',1;
    INSERT @Log VALUES (@TestId,N'Permesso con spazio terminale');
    SET @TestId='T22';
    SET @Err=0;
    BEGIN TRY
        EXEC [claster_security].[usp_AssignApiKeyPermission] @KeyId=@K1,@PermissionCode=N'payload.read',@ExpectedRowVersion=@BadRV,@CorrelationId=@Corr;
    END TRY
    BEGIN CATCH
        SET @Err=ERROR_NUMBER();
    END CATCH;
    IF @Err<>52007 OR @@TRANCOUNT<>0
        THROW 53919,N'Codice di errore o stato transazionale inatteso.',1;
    INSERT @Log VALUES (@TestId,N'Token di lunghezza errata');
    SET @TestId='T23';
    SET @Err=0;
    BEGIN TRY
        EXEC [claster_security].[usp_AssignApiKeyPermission] @KeyId=@Absent,@PermissionCode=N'payload.read',@ExpectedRowVersion=@RV0,@CorrelationId=@Corr;
    END TRY
    BEGIN CATCH
        SET @Err=ERROR_NUMBER();
    END CATCH;
    IF @Err<>52201 OR @@TRANCOUNT<>0
        THROW 53919,N'Codice di errore o stato transazionale inatteso.',1;
    INSERT @Log VALUES (@TestId,N'Credenziale inesistente');
    SET @TestId='T24';
    EXEC [claster_security].[usp_AssignApiKeyPermission] @KeyId=@K1,@PermissionCode=N'payload.read',@ExpectedRowVersion=@RV0,@CorrelationId=@Corr;
    SELECT @RV1=[RowVersion] FROM [claster_security].[ApiKeyCredential] WHERE KeyId=@K1 COLLATE Latin1_General_100_BIN2;
    IF @RV1 IS NULL OR @RV1=@RV0 OR (SELECT COUNT(*) FROM [claster_security].[ApiKeyPermission] WHERE KeyId=@K1 COLLATE Latin1_General_100_BIN2 AND PermissionCode='payload.read')<>1
     OR NOT EXISTS(SELECT 1 FROM [claster_security].[ApiKeyCredential] k JOIN [claster_security].[ApiKeyAuditLog] a ON a.KeyId=k.KeyId AND a.ClientId=k.ClientId
     WHERE k.KeyId=@K1 COLLATE Latin1_General_100_BIN2 AND a.EventType='KEY_PERMISSION_ASSIGNED' AND a.EventAtUtc=k.ModifiedAtUtc
     AND a.PerformedBy=k.ModifiedBy AND a.PerformedBy=@Actor AND a.CorrelationId=@Corr AND JSON_VALUE(a.EventDetails,'$.permissionCode')='payload.read')
        THROW 53919,N'Condizione di collaudo non soddisfatta.',1;
    INSERT @Log VALUES (@TestId,N'Assegnazione read, RowVersion e audit aggiornati');
    SET @TestId='T25';
    EXEC [claster_security].[usp_AssignApiKeyPermission] @KeyId=@K1,@PermissionCode=N'payload.read',@ExpectedRowVersion=@RV1,@CorrelationId=@Corr;
    IF NOT EXISTS(SELECT 1 FROM [claster_security].[ApiKeyCredential] WHERE KeyId=@K1 COLLATE Latin1_General_100_BIN2 AND [RowVersion]=@RV1)
     OR (SELECT COUNT(*) FROM [claster_security].[ApiKeyAuditLog] WHERE KeyId=@K1 COLLATE Latin1_General_100_BIN2)<>2
        THROW 53919,N'Condizione di collaudo non soddisfatta.',1;
    INSERT @Log VALUES (@TestId,N'Assegnazione ripetuta: nessuna scrittura');
    SET @TestId='T26';
    SET @Err=0;
    BEGIN TRY
        EXEC [claster_security].[usp_AssignApiKeyPermission] @KeyId=@K1,@PermissionCode=N'payload.read',@ExpectedRowVersion=@RV0,@CorrelationId=@Corr;
    END TRY
    BEGIN CATCH
        SET @Err=ERROR_NUMBER();
    END CATCH;
    IF @Err<>52401 OR @@TRANCOUNT<>0
        THROW 53919,N'Codice di errore o stato transazionale inatteso.',1;
    INSERT @Log VALUES (@TestId,N'Assegnazione gia presente con token obsoleto');
    SET @TestId='T27';
    SET @Err=0;
    BEGIN TRY
        EXEC [claster_security].[usp_RemoveApiKeyPermission] @KeyId=@K1,@PermissionCode=N'payload.read',@ExpectedRowVersion=@RV0,@CorrelationId=@Corr;
    END TRY
    BEGIN CATCH
        SET @Err=ERROR_NUMBER();
    END CATCH;
    IF @Err<>52401 OR @@TRANCOUNT<>0
        THROW 53919,N'Codice di errore o stato transazionale inatteso.',1;
    INSERT @Log VALUES (@TestId,N'Rimozione con token obsoleto');
    SET @TestId='T28';
    EXEC [claster_security].[usp_AssignApiKeyPermission] @KeyId=@K1,@PermissionCode=N'payload.write',@ExpectedRowVersion=@RV1,@CorrelationId=@Corr;
    SELECT @RV2=[RowVersion] FROM [claster_security].[ApiKeyCredential] WHERE KeyId=@K1 COLLATE Latin1_General_100_BIN2;
    IF @RV2 IS NULL OR @RV2=@RV1 OR (SELECT COUNT(*) FROM [claster_security].[ApiKeyPermission] WHERE KeyId=@K1 COLLATE Latin1_General_100_BIN2 AND PermissionCode='payload.write')<>1
     OR NOT EXISTS(SELECT 1 FROM [claster_security].[ApiKeyCredential] k JOIN [claster_security].[ApiKeyAuditLog] a ON a.KeyId=k.KeyId AND a.ClientId=k.ClientId
     WHERE k.KeyId=@K1 COLLATE Latin1_General_100_BIN2 AND a.EventType='KEY_PERMISSION_ASSIGNED' AND a.EventAtUtc=k.ModifiedAtUtc
     AND a.PerformedBy=k.ModifiedBy AND a.PerformedBy=@Actor AND a.CorrelationId=@Corr AND JSON_VALUE(a.EventDetails,'$.permissionCode')='payload.write')
        THROW 53919,N'Condizione di collaudo non soddisfatta.',1;
    INSERT @Log VALUES (@TestId,N'Assegnazione write');
    SET @TestId='T29';
    EXEC [claster_security].[usp_RemoveApiKeyPermission] @KeyId=@K1,@PermissionCode=N'payload.read',@ExpectedRowVersion=@RV2,@CorrelationId=@Corr;
    SELECT @RV3=[RowVersion] FROM [claster_security].[ApiKeyCredential] WHERE KeyId=@K1 COLLATE Latin1_General_100_BIN2;
    IF @RV3 IS NULL OR @RV3=@RV2 OR (SELECT COUNT(*) FROM [claster_security].[ApiKeyPermission] WHERE KeyId=@K1 COLLATE Latin1_General_100_BIN2 AND PermissionCode='payload.read')<>0
     OR NOT EXISTS(SELECT 1 FROM [claster_security].[ApiKeyCredential] k JOIN [claster_security].[ApiKeyAuditLog] a ON a.KeyId=k.KeyId AND a.ClientId=k.ClientId
     WHERE k.KeyId=@K1 COLLATE Latin1_General_100_BIN2 AND a.EventType='KEY_PERMISSION_REMOVED' AND a.EventAtUtc=k.ModifiedAtUtc
     AND a.PerformedBy=k.ModifiedBy AND a.PerformedBy=@Actor AND a.CorrelationId=@Corr AND JSON_VALUE(a.EventDetails,'$.permissionCode')='payload.read')
        THROW 53919,N'Condizione di collaudo non soddisfatta.',1;
    INSERT @Log VALUES (@TestId,N'Rimozione read');
    SET @TestId='T30';
    EXEC [claster_security].[usp_RemoveApiKeyPermission] @KeyId=@K1,@PermissionCode=N'payload.read',@ExpectedRowVersion=@RV3,@CorrelationId=@Corr;
    IF NOT EXISTS(SELECT 1 FROM [claster_security].[ApiKeyCredential] WHERE KeyId=@K1 COLLATE Latin1_General_100_BIN2 AND [RowVersion]=@RV3)
     OR (SELECT COUNT(*) FROM [claster_security].[ApiKeyAuditLog] WHERE KeyId=@K1 COLLATE Latin1_General_100_BIN2)<>4
        THROW 53919,N'Condizione di collaudo non soddisfatta.',1;
    INSERT @Log VALUES (@TestId,N'Rimozione ripetuta: nessuna scrittura');
    SET @TestId='T31';
    EXEC [claster_security].[usp_RemoveApiKeyPermission] @KeyId=@K1,@PermissionCode=N'payload.write',@ExpectedRowVersion=@RV3,@CorrelationId=@Corr;
    SELECT @RV4=[RowVersion] FROM [claster_security].[ApiKeyCredential] WHERE KeyId=@K1 COLLATE Latin1_General_100_BIN2;
    IF @RV4 IS NULL OR @RV4=@RV3 OR (SELECT COUNT(*) FROM [claster_security].[ApiKeyPermission] WHERE KeyId=@K1 COLLATE Latin1_General_100_BIN2 AND PermissionCode='payload.write')<>0
     OR NOT EXISTS(SELECT 1 FROM [claster_security].[ApiKeyCredential] k JOIN [claster_security].[ApiKeyAuditLog] a ON a.KeyId=k.KeyId AND a.ClientId=k.ClientId
     WHERE k.KeyId=@K1 COLLATE Latin1_General_100_BIN2 AND a.EventType='KEY_PERMISSION_REMOVED' AND a.EventAtUtc=k.ModifiedAtUtc
     AND a.PerformedBy=k.ModifiedBy AND a.PerformedBy=@Actor AND a.CorrelationId=@Corr AND JSON_VALUE(a.EventDetails,'$.permissionCode')='payload.write')
        THROW 53919,N'Condizione di collaudo non soddisfatta.',1;
    INSERT @Log VALUES (@TestId,N'Rimozione ultimo permesso DRAFT');
    SET @TestId='T32';
    SET @Err=0;
    BEGIN TRY
        EXEC [claster_security].[usp_RemoveApiKeyPermission] @KeyId=@K1,@PermissionCode=N'payload.read',@ExpectedRowVersion=@RV3,@CorrelationId=@Corr;
    END TRY
    BEGIN CATCH
        SET @Err=ERROR_NUMBER();
    END CATCH;
    IF @Err<>52401 OR @@TRANCOUNT<>0
        THROW 53919,N'Codice di errore o stato transazionale inatteso.',1;
    INSERT @Log VALUES (@TestId,N'Rimozione assente con token obsoleto');
    SET @TestId='T33';
    SET @Err=0;
    BEGIN TRANSACTION;
    BEGIN TRY
        EXEC [claster_security].[usp_AssignApiKeyPermission] @KeyId=@K1,@PermissionCode=N'payload.read',@ExpectedRowVersion=@RV4,@CorrelationId=@Corr;
    END TRY
    BEGIN CATCH
        SET @Err=ERROR_NUMBER();
    END CATCH;
    IF @Err<>52008 OR @@TRANCOUNT<>1 OR XACT_STATE()<>1
        THROW 53919,N'Contesto esterno non preservato.',1;
    ROLLBACK TRANSACTION;
    INSERT @Log VALUES (@TestId,N'Rifiuto contesto transazionale esterno');
    SET @TestId='T34';
    IF (SELECT COUNT(*) FROM [claster_security].[ApiKeyCredential] WHERE ClientId IN (@C1 COLLATE Latin1_General_100_BIN2,@C2 COLLATE Latin1_General_100_BIN2))<>2
     OR (SELECT COUNT(*) FROM [claster_security].[ApiKeyCredential] WHERE ClientId=@C1 COLLATE Latin1_General_100_BIN2 AND Enabled=0 AND ActivatedAtUtc IS NULL AND RevokedAtUtc IS NULL)<>2
     OR (SELECT COUNT(*) FROM [claster_security].[ApiClient] WHERE ClientId IN (@C1 COLLATE Latin1_General_100_BIN2,@C2 COLLATE Latin1_General_100_BIN2) AND Enabled=0)<>2
     OR EXISTS(SELECT 1 FROM [claster_security].[ApiKeyPermission] WHERE KeyId IN (@K1 COLLATE Latin1_General_100_BIN2,@K2 COLLATE Latin1_General_100_BIN2))
     OR (SELECT COUNT(*) FROM [claster_security].[ApiKeyAuditLog] WHERE ClientId IN (@C1 COLLATE Latin1_General_100_BIN2,@C2 COLLATE Latin1_General_100_BIN2))<>8
     OR (SELECT COUNT(*) FROM [claster_security].[ApiKeyAuditLog] WHERE KeyId=@K1 COLLATE Latin1_General_100_BIN2 AND EventType='KEY_PERMISSION_ASSIGNED')<>2
     OR (SELECT COUNT(*) FROM [claster_security].[ApiKeyAuditLog] WHERE KeyId=@K1 COLLATE Latin1_General_100_BIN2 AND EventType='KEY_PERMISSION_REMOVED')<>2
     OR EXISTS(SELECT 1 FROM [claster_security].[ApiKeyAuditLog] WHERE ClientId IN (@C1 COLLATE Latin1_General_100_BIN2,@C2 COLLATE Latin1_General_100_BIN2) AND (CorrelationId<>@Corr OR PerformedBy<>@Actor OR DATEPART(TZOFFSET,EventAtUtc)<>0 OR ISNULL(ISJSON(EventDetails),0)<>1))
     OR @@TRANCOUNT<>0
        THROW 53919,N'Condizione di collaudo non soddisfatta.',1;
    INSERT @Log VALUES (@TestId,N'Integrita finale: due client, due DRAFT, otto eventi, nessun permesso');
END TRY
BEGIN CATCH
    SET @FailureNumber=ERROR_NUMBER();
    IF XACT_STATE()<>0 ROLLBACK TRANSACTION;
    -- Non riportare il messaggio nativo, che in casi anomali potrebbe includere digest.
    SET @Failure=CONCAT(N'Test ',@TestId,N'; codice SQL ',@FailureNumber,N'; ultimo errore atteso rilevato ',@Err);
END CATCH;
DECLARE @Passed int=(SELECT COUNT(*) FROM @Log),@Total int=34;
DECLARE @Result varchar(4)=CASE WHEN @Passed=@Total AND @FailureNumber IS NULL THEN 'PASS' ELSE 'FAIL' END;
RAISERROR(N'P04.3 FINAL: %s; PassedChecks=%d/%d; correlation=%s',10,1,@Result,@Passed,@Total,@CorrText) WITH NOWAIT;
SELECT DB_NAME() AS DatabaseName,@C1 AS TestClientId,@C2 AS SecondClientId,@K1 AS TestKeyId,@K2 AS ReplacementKeyId,
 @Corr AS CorrelationId,@Passed AS PassedChecks,@Total AS TotalChecks,@Result AS Result,
 CASE WHEN @FailureNumber IS NULL THEN NULL ELSE @TestId END AS FailedTest,@FailureNumber AS ErrorNumber,@Failure AS FailureDetail,
 @@TRANCOUNT AS OpenTransactions,(SELECT TestId,Detail FROM @Log ORDER BY TestId FOR JSON PATH) AS PassedDetails;
IF @Result='FAIL' THROW 53919,N'Collaudo P04.3 interrotto: consultare riepilogo e messaggi.',1;
/* APPENDICE - NON ESEGUITA AUTOMATICAMENTE
 M01 - Collisione KeyId fra client diversi e collisione digest fra KeyId diversi:
 due sessioni, stessa ora, identificativi sintetici nuovi; attesi un SUCCESS e un 52202/52203;
 acquisire tempi effettivi, SPID, errori, audit, transazioni residue. Deadlock non equivale a PASS.
 M02 - Assegnazioni/rimozioni con stessa RowVersion, due sessioni: una modifica e un 52401.
 M03 - Fault injection audit per emissione e modifica permessi, SOLO copia isolata:
 trigger circoscritto alle fixture e rimosso dopo prova; verificare 52501, assenza modifica e audit,
 RowVersion persistita invariata per le modifiche annullate (il contatore globale puo avanzare).
 M04 - Contratto runtime 8 colonne, SUCCESS/NO_CHANGE e token binario; usare client che legga
 tutti i result set; confrontare token con lettura esadecimale dalla tabella. Non usare INSERT EXEC.
 M05 - Scadenza naturale di una DRAFT: emettere con scadenza breve futura, attendere il limite,
 verificare 52205 per entrambe le procedure, senza modifiche e audit aggiuntivi.
 P04.4/P06 - Rifiuto modifica permessi su ACTIVE/SUSPENDED/REVOKED, concorrenza con attivazione,
 immutabilita dopo prima attivazione, verifica min un permesso: differiti finche le SP esistono.
 Non modificare direttamente le tabelle per simulare stati. Nessuna prova autorizza il rilascio. */
