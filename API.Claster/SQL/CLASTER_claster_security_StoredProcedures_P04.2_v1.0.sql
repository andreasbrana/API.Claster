/* CLASTER - P04.2 - Installazione stored procedure v1.0
   SQL Server 2017 / compatibility 140; DDL 1.0; DA e DI-SP approvate.
   Eseguire TUTTO il file in una nuova sessione nel DB di sviluppo/collaudo.
   NON eseguire in produzione. Nessuna modifica alle tabelle o ai dati.
   Prima installazione: non sovrascrive procedure esistenti. No GO.
   Nessun GRANT, nessuna chiave, nessuna modifica al codice C#.
   Validazione statica; esecuzione su SQL Server non effettuata. */
SET NOCOUNT ON;
-- Configurare esplicitamente l'ambiente autorizzato.
DECLARE @ExpectedDatabase sysname = NULL;
DECLARE @ExpectedServer sysname = NULL;

-- Interrompe l'esecuzione in assenza di configurazione.
IF NULLIF(LTRIM(RTRIM(@ExpectedDatabase)), N'') IS NULL
   OR NULLIF(LTRIM(RTRIM(@ExpectedServer)), N'') IS NULL
    THROW 53000, N'Server e database attesi non configurati.', 1;

-- Verifica la corrispondenza del server.
IF ISNULL(@@SERVERNAME, N'') COLLATE Latin1_General_100_BIN2
   <> @ExpectedServer COLLATE Latin1_General_100_BIN2
    THROW 53000, N'Server non corrispondente.', 1;
IF @@TRANCOUNT <> 0 OR (@@OPTIONS & 2) = 2
BEGIN
    RAISERROR(N'Usare una nuova sessione senza transazioni aperte o implicite.',16,1);
    RETURN;
END;
IF @ExpectedDatabase IS NULL OR @ExpectedDatabase = N''
   OR DB_NAME() COLLATE Latin1_General_100_BIN2 <> @ExpectedDatabase COLLATE Latin1_General_100_BIN2
   OR DB_ID() <= 4 OR COALESCE(CONVERT(nvarchar(60),DATABASEPROPERTYEX(DB_NAME(),'Updateability')),N'') <> N'READ_WRITE'
    THROW 53000, N'Database non corrispondente o non scrivibile.', 1;
IF TRY_CONVERT(int,SERVERPROPERTY('ProductMajorVersion')) < 14
   OR (SELECT compatibility_level FROM sys.databases WHERE database_id=DB_ID()) < 140
    THROW 53001, N'Richiesto SQL Server 2017 o successivo, compatibility >=140.', 1;
DECLARE @SchemaId int = SCHEMA_ID(N'claster_security');
IF @SchemaId IS NULL OR NOT EXISTS (SELECT 1 FROM sys.extended_properties
    WHERE class=3 AND major_id=@SchemaId AND minor_id=0 AND name=N'CLASTER_DDL_Revision'
      AND CONVERT(nvarchar(30),value)=N'1.0')
    THROW 53002, N'Schema claster_security DDL 1.0 non identificato.', 1;
IF OBJECT_ID(N'claster_security.ApiClient',N'U') IS NULL
   OR OBJECT_ID(N'claster_security.ApiKeyAuditLog',N'U') IS NULL
   OR OBJECT_ID(N'claster_security.fn_IsApiIdentifier',N'FN') IS NULL
   OR NOT EXISTS (SELECT 1 FROM sys.indexes WHERE object_id=OBJECT_ID(N'claster_security.ApiClient')
      AND name=N'PK_ApiClient' AND is_primary_key=1 AND is_disabled=0)
    THROW 53003, N'Oggetti DDL propedeutici mancanti.', 1;
IF EXISTS (SELECT 1 FROM sys.objects WHERE schema_id=@SchemaId AND name IN
    (N'usp_CreateApiClient',N'usp_SetApiClientEnabled',N'usp_UpdateApiClientMetadata'))
    THROW 53004, N'Almeno una procedura esiste gia: nessun aggiornamento automatico.', 1;
SET ANSI_NULLS ON;
SET QUOTED_IDENTIFIER ON;
SET ANSI_PADDING ON;
SET ANSI_WARNINGS ON;
SET ARITHABORT ON;
SET CONCAT_NULL_YIELDS_NULL ON;
SET NUMERIC_ROUNDABORT OFF;
SET XACT_ABORT ON;
BEGIN TRY
    BEGIN TRANSACTION;

    -- usp_CreateApiClient
    EXEC sys.sp_executesql N'CREATE PROCEDURE [claster_security].[usp_CreateApiClient]
    @ClientId nvarchar(max),
    @DisplayName nvarchar(max),
    @Description nvarchar(max) = NULL,
    @CorrelationId uniqueidentifier
AS
BEGIN
    SET NOCOUNT ON;
    -- Non alterare una transazione del chiamante. THROW con XACT_ABORT OFF
    -- in questa sola fase; le impostazioni SET locali sono ripristinate al ritorno.
    SET XACT_ABORT OFF;
    IF @@TRANCOUNT <> 0 OR (@@OPTIONS & 2) = 2
        THROW 52008, N''INVALID_TRANSACTION_CONTEXT'', 1;
    SET XACT_ABORT ON;
    SET TRANSACTION ISOLATION LEVEL READ COMMITTED;
    SET ANSI_WARNINGS ON;
    SET ARITHABORT ON;
    SET CONCAT_NULL_YIELDS_NULL ON;
    SET NUMERIC_ROUNDABORT OFF;

    IF @ClientId IS NULL OR DATALENGTH(@ClientId) NOT BETWEEN 2 AND 128
        THROW 52001, N''INVALID_IDENTIFIER'', 1;
    -- Verifica UTF-16 prima della conversione a VARCHAR: nessuna best-fit conversion.
    DECLARE @i int = 1, @cp int;
    WHILE @i <= DATALENGTH(@ClientId) / 2
    BEGIN
        SET @cp = UNICODE(SUBSTRING(@ClientId COLLATE Latin1_General_100_BIN2, @i, 1));
        IF @cp IS NULL OR NOT (@cp BETWEEN 48 AND 57 OR @cp BETWEEN 65 AND 90
                              OR @cp BETWEEN 97 AND 122 OR @cp IN (45,95))
            THROW 52001, N''INVALID_IDENTIFIER'', 1;
        SET @i += 1;
    END;
    DECLARE @Id varchar(64) = CONVERT(varchar(64), @ClientId);
    IF [claster_security].[fn_IsApiIdentifier](CONVERT(varbinary(64), @Id)) <> 1
        THROW 52001, N''INVALID_IDENTIFIER'', 1;
    IF @CorrelationId IS NULL OR @CorrelationId = ''00000000-0000-0000-0000-000000000000''
        THROW 52006, N''INVALID_CORRELATION_ID'', 1;
    DECLARE @Actor nvarchar(256) = ORIGINAL_LOGIN();
    IF @Actor IS NULL OR LEN(LTRIM(RTRIM(@Actor))) = 0
        THROW 52002, N''INVALID_PARAMETER: identita operatore non disponibile.'', 1;
    IF @DisplayName IS NULL OR DATALENGTH(@DisplayName) > 400
       OR LEN(LTRIM(RTRIM(REPLACE(REPLACE(REPLACE(REPLACE(REPLACE(REPLACE(@DisplayName, NCHAR(9), N'' ''), NCHAR(10), N'' ''), NCHAR(11), N'' ''), NCHAR(12), N'' ''), NCHAR(13), N'' ''), NCHAR(160), N'' '')))) = 0
       OR DATALENGTH(@Description) > 2000
        THROW 52002, N''INVALID_PARAMETER: metadati non validi.'', 1;
    DECLARE @NowUtc datetimeoffset(7), @NewRowVersion binary(8),
            @AuditId bigint = NULL, @AuditPending bit = 0,
            @ResultCode int = 0, @EventType varchar(40), @EventDetails nvarchar(max);
    BEGIN TRY
        BEGIN TRANSACTION;
        -- Range lock sulla PK: serializza anche creazioni dello stesso ID assente.
        IF EXISTS (SELECT 1 FROM [claster_security].[ApiClient]
                   WITH (UPDLOCK, HOLDLOCK, INDEX([PK_ApiClient]))
                   WHERE ClientId = @Id COLLATE Latin1_General_100_BIN2)
            THROW 52102, N''CLIENT_ALREADY_EXISTS'', 1;
        SET @NowUtc = TODATETIMEOFFSET(SYSUTCDATETIME(), ''+00:00'');
        INSERT INTO [claster_security].[ApiClient]
            (ClientId, DisplayName, [Description], Enabled, CreatedAtUtc, CreatedBy)
        VALUES (@Id, @DisplayName, @Description, 0, @NowUtc, @Actor);
        SELECT @NewRowVersion = [RowVersion] FROM [claster_security].[ApiClient]
        WHERE ClientId = @Id COLLATE Latin1_General_100_BIN2;
        SET @EventType = ''CLIENT_CREATED'';
        SET @EventDetails = (SELECT ''1.0'' AS eventSchemaVersion, CONVERT(bit,0) AS enabled
                             FOR JSON PATH, WITHOUT_ARRAY_WRAPPER);
            SET @AuditPending = 1;
            INSERT INTO [claster_security].[ApiKeyAuditLog]
                (ClientId, KeyId, EventType, EventAtUtc, PerformedBy, CorrelationId, EventDetails)
            VALUES (@Id, NULL, @EventType, @NowUtc, @Actor, @CorrelationId, @EventDetails);
            SET @AuditId = CONVERT(bigint, SCOPE_IDENTITY());
            SET @AuditPending = 0;
        COMMIT TRANSACTION;
    END TRY
    BEGIN CATCH
        DECLARE @NativeError int = ERROR_NUMBER();
        IF XACT_STATE() <> 0 ROLLBACK TRANSACTION;
        -- Errori di audit: codice di dominio e numero nativo, senza valori riservati.
        -- Deadlock/timeout e altri errori infrastrutturali non sono errori di dominio.
        IF @AuditPending = 1 AND (@NativeError IN (229,230,515,547,2601,2627,8152,2628)
                                  OR @NativeError >= 50000)
        BEGIN
            DECLARE @AuditError nvarchar(2048) = CONCAT(N''AUDIT_WRITE_FAILED; SQL error '', @NativeError);
            THROW 52501, @AuditError, 1;
        END;
        THROW;
    END CATCH;
    -- Mai restituire SUCCESS prima del COMMIT; versione catturata sotto lock.
    SELECT @ResultCode AS ResultCode,
           CONVERT(varchar(30), CASE WHEN @ResultCode = 0 THEN ''SUCCESS'' ELSE ''NO_CHANGE'' END) AS ResultName,
           @Id AS ClientId, CONVERT(varchar(64), NULL) AS KeyId,
           @CorrelationId AS CorrelationId, @NowUtc AS OperationAtUtc,
           @NewRowVersion AS NewRowVersion, @AuditId AS AuditId;
END;';
    EXEC sys.sp_addextendedproperty @name=N'MS_Description', @value=N'SP-SEC-01: crea un client disabilitato e registra CLIENT_CREATED nella stessa transazione.',
        @level0type=N'SCHEMA', @level0name=N'claster_security',
        @level1type=N'PROCEDURE', @level1name=N'usp_CreateApiClient';
    EXEC sys.sp_addextendedproperty @name=N'CLASTER_SP_Revision', @value=N'1.0',
        @level0type=N'SCHEMA', @level0name=N'claster_security',
        @level1type=N'PROCEDURE', @level1name=N'usp_CreateApiClient';

    -- usp_SetApiClientEnabled
    EXEC sys.sp_executesql N'CREATE PROCEDURE [claster_security].[usp_SetApiClientEnabled]
    @ClientId nvarchar(max),
    @Enabled int,
    @ExpectedRowVersion varbinary(max),
    @Reason nvarchar(max),
    @CorrelationId uniqueidentifier
AS
BEGIN
    SET NOCOUNT ON;
    -- Non alterare una transazione del chiamante. THROW con XACT_ABORT OFF
    -- in questa sola fase; le impostazioni SET locali sono ripristinate al ritorno.
    SET XACT_ABORT OFF;
    IF @@TRANCOUNT <> 0 OR (@@OPTIONS & 2) = 2
        THROW 52008, N''INVALID_TRANSACTION_CONTEXT'', 1;
    SET XACT_ABORT ON;
    SET TRANSACTION ISOLATION LEVEL READ COMMITTED;
    SET ANSI_WARNINGS ON;
    SET ARITHABORT ON;
    SET CONCAT_NULL_YIELDS_NULL ON;
    SET NUMERIC_ROUNDABORT OFF;

    IF @ClientId IS NULL OR DATALENGTH(@ClientId) NOT BETWEEN 2 AND 128
        THROW 52001, N''INVALID_IDENTIFIER'', 1;
    -- Verifica UTF-16 prima della conversione a VARCHAR: nessuna best-fit conversion.
    DECLARE @i int = 1, @cp int;
    WHILE @i <= DATALENGTH(@ClientId) / 2
    BEGIN
        SET @cp = UNICODE(SUBSTRING(@ClientId COLLATE Latin1_General_100_BIN2, @i, 1));
        IF @cp IS NULL OR NOT (@cp BETWEEN 48 AND 57 OR @cp BETWEEN 65 AND 90
                              OR @cp BETWEEN 97 AND 122 OR @cp IN (45,95))
            THROW 52001, N''INVALID_IDENTIFIER'', 1;
        SET @i += 1;
    END;
    DECLARE @Id varchar(64) = CONVERT(varchar(64), @ClientId);
    IF [claster_security].[fn_IsApiIdentifier](CONVERT(varbinary(64), @Id)) <> 1
        THROW 52001, N''INVALID_IDENTIFIER'', 1;
    IF @CorrelationId IS NULL OR @CorrelationId = ''00000000-0000-0000-0000-000000000000''
        THROW 52006, N''INVALID_CORRELATION_ID'', 1;
    DECLARE @Actor nvarchar(256) = ORIGINAL_LOGIN();
    IF @Actor IS NULL OR LEN(LTRIM(RTRIM(@Actor))) = 0
        THROW 52002, N''INVALID_PARAMETER: identita operatore non disponibile.'', 1;
    IF @Enabled IS NULL OR @Enabled NOT IN (0,1)
       OR @Reason IS NULL OR DATALENGTH(@Reason) > 1000
       OR LEN(LTRIM(RTRIM(REPLACE(REPLACE(REPLACE(REPLACE(REPLACE(REPLACE(@Reason, NCHAR(9), N'' ''), NCHAR(10), N'' ''), NCHAR(11), N'' ''), NCHAR(12), N'' ''), NCHAR(13), N'' ''), NCHAR(160), N'' '')))) = 0
        THROW 52002, N''INVALID_PARAMETER: abilitazione o motivazione non valida.'', 1;
    IF @ExpectedRowVersion IS NULL OR DATALENGTH(@ExpectedRowVersion) <> 8
        THROW 52007, N''INVALID_ROWVERSION'', 1;
    DECLARE @NowUtc datetimeoffset(7), @NewRowVersion binary(8),
            @AuditId bigint = NULL, @AuditPending bit = 0,
            @ResultCode int = 0, @EventType varchar(40), @EventDetails nvarchar(max);
    DECLARE @CurrentRowVersion binary(8), @Created datetimeoffset(7),
            @Modified datetimeoffset(7), @OldEnabled bit,
            @OldName nvarchar(200), @OldDescription nvarchar(1000);
    BEGIN TRY
        BEGIN TRANSACTION;
        -- Stesso indice PK e stessa barriera per tutti gli aggiornamenti del client.
        -- Le future procedure sulle chiavi dovranno rispettare questo protocollo.
        SELECT @CurrentRowVersion = [RowVersion], @Created = CreatedAtUtc,
               @Modified = ModifiedAtUtc, @OldEnabled = Enabled,
               @OldName = DisplayName, @OldDescription = [Description]
        FROM [claster_security].[ApiClient] WITH (XLOCK, HOLDLOCK, INDEX([PK_ApiClient]))
        WHERE ClientId = @Id COLLATE Latin1_General_100_BIN2;
        IF @CurrentRowVersion IS NULL
            THROW 52101, N''CLIENT_NOT_FOUND'', 1;
        SET @NowUtc = TODATETIMEOFFSET(SYSUTCDATETIME(), ''+00:00'');
        IF @NowUtc < @Created OR (@Modified IS NOT NULL AND @NowUtc < @Modified)
            THROW 52009, N''CLOCK_INCONSISTENCY'', 1;
        IF @CurrentRowVersion <> CONVERT(binary(8), @ExpectedRowVersion)
            THROW 52401, N''CONCURRENCY_CONFLICT'', 1;
        SET @NewRowVersion = @CurrentRowVersion;
        IF @OldEnabled = @Enabled
            SET @ResultCode = 1;
        ELSE
        BEGIN
            UPDATE [claster_security].[ApiClient]
            SET Enabled = CONVERT(bit,@Enabled), ModifiedAtUtc = @NowUtc, ModifiedBy = @Actor
            WHERE ClientId = @Id COLLATE Latin1_General_100_BIN2;
            SELECT @NewRowVersion = [RowVersion] FROM [claster_security].[ApiClient]
            WHERE ClientId = @Id COLLATE Latin1_General_100_BIN2;
            SET @EventType = CASE WHEN @Enabled = 1 THEN ''CLIENT_ENABLED'' ELSE ''CLIENT_DISABLED'' END;
            SET @EventDetails = (SELECT ''1.0'' AS eventSchemaVersion, @OldEnabled AS previousEnabled,
                                 CONVERT(bit,@Enabled) AS newEnabled, @Reason AS reason
                                 FOR JSON PATH, WITHOUT_ARRAY_WRAPPER);
            SET @AuditPending = 1;
            INSERT INTO [claster_security].[ApiKeyAuditLog]
                (ClientId, KeyId, EventType, EventAtUtc, PerformedBy, CorrelationId, EventDetails)
            VALUES (@Id, NULL, @EventType, @NowUtc, @Actor, @CorrelationId, @EventDetails);
            SET @AuditId = CONVERT(bigint, SCOPE_IDENTITY());
            SET @AuditPending = 0;
        END;
        COMMIT TRANSACTION;
    END TRY
    BEGIN CATCH
        DECLARE @NativeError int = ERROR_NUMBER();
        IF XACT_STATE() <> 0 ROLLBACK TRANSACTION;
        -- Errori di audit: codice di dominio e numero nativo, senza valori riservati.
        -- Deadlock/timeout e altri errori infrastrutturali non sono errori di dominio.
        IF @AuditPending = 1 AND (@NativeError IN (229,230,515,547,2601,2627,8152,2628)
                                  OR @NativeError >= 50000)
        BEGIN
            DECLARE @AuditError nvarchar(2048) = CONCAT(N''AUDIT_WRITE_FAILED; SQL error '', @NativeError);
            THROW 52501, @AuditError, 1;
        END;
        THROW;
    END CATCH;
    -- Mai restituire SUCCESS prima del COMMIT; versione catturata sotto lock.
    SELECT @ResultCode AS ResultCode,
           CONVERT(varchar(30), CASE WHEN @ResultCode = 0 THEN ''SUCCESS'' ELSE ''NO_CHANGE'' END) AS ResultName,
           @Id AS ClientId, CONVERT(varchar(64), NULL) AS KeyId,
           @CorrelationId AS CorrelationId, @NowUtc AS OperationAtUtc,
           @NewRowVersion AS NewRowVersion, @AuditId AS AuditId;
END;';
    EXEC sys.sp_addextendedproperty @name=N'MS_Description', @value=N'SP-SEC-02: abilita/disabilita il client con RowVersion e audit atomico; non modifica le credenziali.',
        @level0type=N'SCHEMA', @level0name=N'claster_security',
        @level1type=N'PROCEDURE', @level1name=N'usp_SetApiClientEnabled';
    EXEC sys.sp_addextendedproperty @name=N'CLASTER_SP_Revision', @value=N'1.0',
        @level0type=N'SCHEMA', @level0name=N'claster_security',
        @level1type=N'PROCEDURE', @level1name=N'usp_SetApiClientEnabled';

    -- usp_UpdateApiClientMetadata
    EXEC sys.sp_executesql N'CREATE PROCEDURE [claster_security].[usp_UpdateApiClientMetadata]
    @ClientId nvarchar(max),
    @DisplayName nvarchar(max),
    @Description nvarchar(max), -- NULL esplicito: elimina la descrizione
    @ExpectedRowVersion varbinary(max),
    @CorrelationId uniqueidentifier
AS
BEGIN
    SET NOCOUNT ON;
    -- Non alterare una transazione del chiamante. THROW con XACT_ABORT OFF
    -- in questa sola fase; le impostazioni SET locali sono ripristinate al ritorno.
    SET XACT_ABORT OFF;
    IF @@TRANCOUNT <> 0 OR (@@OPTIONS & 2) = 2
        THROW 52008, N''INVALID_TRANSACTION_CONTEXT'', 1;
    SET XACT_ABORT ON;
    SET TRANSACTION ISOLATION LEVEL READ COMMITTED;
    SET ANSI_WARNINGS ON;
    SET ARITHABORT ON;
    SET CONCAT_NULL_YIELDS_NULL ON;
    SET NUMERIC_ROUNDABORT OFF;

    IF @ClientId IS NULL OR DATALENGTH(@ClientId) NOT BETWEEN 2 AND 128
        THROW 52001, N''INVALID_IDENTIFIER'', 1;
    -- Verifica UTF-16 prima della conversione a VARCHAR: nessuna best-fit conversion.
    DECLARE @i int = 1, @cp int;
    WHILE @i <= DATALENGTH(@ClientId) / 2
    BEGIN
        SET @cp = UNICODE(SUBSTRING(@ClientId COLLATE Latin1_General_100_BIN2, @i, 1));
        IF @cp IS NULL OR NOT (@cp BETWEEN 48 AND 57 OR @cp BETWEEN 65 AND 90
                              OR @cp BETWEEN 97 AND 122 OR @cp IN (45,95))
            THROW 52001, N''INVALID_IDENTIFIER'', 1;
        SET @i += 1;
    END;
    DECLARE @Id varchar(64) = CONVERT(varchar(64), @ClientId);
    IF [claster_security].[fn_IsApiIdentifier](CONVERT(varbinary(64), @Id)) <> 1
        THROW 52001, N''INVALID_IDENTIFIER'', 1;
    IF @CorrelationId IS NULL OR @CorrelationId = ''00000000-0000-0000-0000-000000000000''
        THROW 52006, N''INVALID_CORRELATION_ID'', 1;
    DECLARE @Actor nvarchar(256) = ORIGINAL_LOGIN();
    IF @Actor IS NULL OR LEN(LTRIM(RTRIM(@Actor))) = 0
        THROW 52002, N''INVALID_PARAMETER: identita operatore non disponibile.'', 1;
    IF @DisplayName IS NULL OR DATALENGTH(@DisplayName) > 400
       OR LEN(LTRIM(RTRIM(REPLACE(REPLACE(REPLACE(REPLACE(REPLACE(REPLACE(@DisplayName, NCHAR(9), N'' ''), NCHAR(10), N'' ''), NCHAR(11), N'' ''), NCHAR(12), N'' ''), NCHAR(13), N'' ''), NCHAR(160), N'' '')))) = 0
       OR DATALENGTH(@Description) > 2000
        THROW 52002, N''INVALID_PARAMETER: metadati non validi.'', 1;
    IF @ExpectedRowVersion IS NULL OR DATALENGTH(@ExpectedRowVersion) <> 8
        THROW 52007, N''INVALID_ROWVERSION'', 1;
    DECLARE @NowUtc datetimeoffset(7), @NewRowVersion binary(8),
            @AuditId bigint = NULL, @AuditPending bit = 0,
            @ResultCode int = 0, @EventType varchar(40), @EventDetails nvarchar(max);
    DECLARE @CurrentRowVersion binary(8), @Created datetimeoffset(7),
            @Modified datetimeoffset(7), @OldEnabled bit,
            @OldName nvarchar(200), @OldDescription nvarchar(1000);
    DECLARE @NameChanged bit, @DescriptionChanged bit;
    BEGIN TRY
        BEGIN TRANSACTION;
        -- Stesso indice PK e stessa barriera per tutti gli aggiornamenti del client.
        -- Le future procedure sulle chiavi dovranno rispettare questo protocollo.
        SELECT @CurrentRowVersion = [RowVersion], @Created = CreatedAtUtc,
               @Modified = ModifiedAtUtc, @OldEnabled = Enabled,
               @OldName = DisplayName, @OldDescription = [Description]
        FROM [claster_security].[ApiClient] WITH (XLOCK, HOLDLOCK, INDEX([PK_ApiClient]))
        WHERE ClientId = @Id COLLATE Latin1_General_100_BIN2;
        IF @CurrentRowVersion IS NULL
            THROW 52101, N''CLIENT_NOT_FOUND'', 1;
        SET @NowUtc = TODATETIMEOFFSET(SYSUTCDATETIME(), ''+00:00'');
        IF @NowUtc < @Created OR (@Modified IS NOT NULL AND @NowUtc < @Modified)
            THROW 52009, N''CLOCK_INCONSISTENCY'', 1;
        IF @CurrentRowVersion <> CONVERT(binary(8), @ExpectedRowVersion)
            THROW 52401, N''CONCURRENCY_CONFLICT'', 1;
        SET @NewRowVersion = @CurrentRowVersion;
        -- Confronto esatto (anche spazi terminali, maiuscole, NULL vs stringa vuota).
        SET @NameChanged = CASE WHEN DATALENGTH(@OldName) = DATALENGTH(@DisplayName)
            AND CONVERT(varbinary(max),@OldName) = CONVERT(varbinary(max),@DisplayName)
            THEN 0 ELSE 1 END;
        SET @DescriptionChanged = CASE WHEN @OldDescription IS NULL AND @Description IS NULL THEN 0
            WHEN @OldDescription IS NOT NULL AND @Description IS NOT NULL
             AND DATALENGTH(@OldDescription) = DATALENGTH(@Description)
             AND CONVERT(varbinary(max),@OldDescription) = CONVERT(varbinary(max),@Description)
            THEN 0 ELSE 1 END;
        IF @NameChanged = 0 AND @DescriptionChanged = 0
            SET @ResultCode = 1;
        ELSE
        BEGIN
            UPDATE [claster_security].[ApiClient]
            SET DisplayName = @DisplayName, [Description] = @Description,
                ModifiedAtUtc = @NowUtc, ModifiedBy = @Actor
            WHERE ClientId = @Id COLLATE Latin1_General_100_BIN2;
            SELECT @NewRowVersion = [RowVersion] FROM [claster_security].[ApiClient]
            WHERE ClientId = @Id COLLATE Latin1_General_100_BIN2;
            SET @EventType = ''CLIENT_UPDATED'';
            -- Minimizzazione: traccia i campi modificati, non duplica testi liberi.
            SET @EventDetails = (SELECT ''1.0'' AS eventSchemaVersion, @NameChanged AS displayNameChanged,
                                 @DescriptionChanged AS descriptionChanged
                                 FOR JSON PATH, WITHOUT_ARRAY_WRAPPER);
            SET @AuditPending = 1;
            INSERT INTO [claster_security].[ApiKeyAuditLog]
                (ClientId, KeyId, EventType, EventAtUtc, PerformedBy, CorrelationId, EventDetails)
            VALUES (@Id, NULL, @EventType, @NowUtc, @Actor, @CorrelationId, @EventDetails);
            SET @AuditId = CONVERT(bigint, SCOPE_IDENTITY());
            SET @AuditPending = 0;
        END;
        COMMIT TRANSACTION;
    END TRY
    BEGIN CATCH
        DECLARE @NativeError int = ERROR_NUMBER();
        IF XACT_STATE() <> 0 ROLLBACK TRANSACTION;
        -- Errori di audit: codice di dominio e numero nativo, senza valori riservati.
        -- Deadlock/timeout e altri errori infrastrutturali non sono errori di dominio.
        IF @AuditPending = 1 AND (@NativeError IN (229,230,515,547,2601,2627,8152,2628)
                                  OR @NativeError >= 50000)
        BEGIN
            DECLARE @AuditError nvarchar(2048) = CONCAT(N''AUDIT_WRITE_FAILED; SQL error '', @NativeError);
            THROW 52501, @AuditError, 1;
        END;
        THROW;
    END CATCH;
    -- Mai restituire SUCCESS prima del COMMIT; versione catturata sotto lock.
    SELECT @ResultCode AS ResultCode,
           CONVERT(varchar(30), CASE WHEN @ResultCode = 0 THEN ''SUCCESS'' ELSE ''NO_CHANGE'' END) AS ResultName,
           @Id AS ClientId, CONVERT(varchar(64), NULL) AS KeyId,
           @CorrelationId AS CorrelationId, @NowUtc AS OperationAtUtc,
           @NewRowVersion AS NewRowVersion, @AuditId AS AuditId;
END;';
    EXEC sys.sp_addextendedproperty @name=N'MS_Description', @value=N'SP-SEC-03: sostituisce i soli metadati descrittivi con RowVersion e audit atomico.',
        @level0type=N'SCHEMA', @level0name=N'claster_security',
        @level1type=N'PROCEDURE', @level1name=N'usp_UpdateApiClientMetadata';
    EXEC sys.sp_addextendedproperty @name=N'CLASTER_SP_Revision', @value=N'1.0',
        @level0type=N'SCHEMA', @level0name=N'claster_security',
        @level1type=N'PROCEDURE', @level1name=N'usp_UpdateApiClientMetadata';
    COMMIT TRANSACTION;
END TRY
BEGIN CATCH
    IF XACT_STATE() <> 0 ROLLBACK TRANSACTION;
    THROW;
END CATCH;
SELECT DB_NAME() AS DatabaseName, N'claster_security' AS SchemaName,
       N'P04.2' AS Phase, N'1.0' AS Revision, 3 AS ProceduresInstalled,
       N'OK - Installazione completata' AS Result;
