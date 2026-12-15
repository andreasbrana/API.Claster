/* CLASTER - P04.3 - Installazione v1.0 - 06/12/2026
   SQL Server 2017 / compatibility 140; DDL 1.0, P04.2 1.0.
   Solo sviluppo/collaudo isolato, intero batch senza GO. Non sovrascrive oggetti.
   Nessuna scrittura nelle tabelle applicative, nessuna chiave, nessun GRANT.
   P04.2 accettata con riserve: non equivale ad autorizzazione alla produzione.
   I parametri digest non devono essere acquisiti da log o tracing non protetti.
   52910: errore tecnico UNIQUE inatteso, numero nativo nel messaggio, digest omesso.
   Validazione statica; esecuzione su SQL Server da effettuare. */
SET NOCOUNT ON;
-- Configurare esplicitamente l'ambiente autorizzato.
DECLARE @ExpectedDatabase sysname = NULL;
DECLARE @ExpectedServer sysname = NULL;

-- Interrompe l'esecuzione in assenza di configurazione.
IF NULLIF(LTRIM(RTRIM(@ExpectedDatabase)), N'') IS NULL
   OR NULLIF(LTRIM(RTRIM(@ExpectedServer)), N'') IS NULL
    THROW 53100, N'Server e database attesi non configurati.', 1;

-- Verifica la corrispondenza del server.
IF ISNULL(@@SERVERNAME, N'') COLLATE Latin1_General_100_BIN2
   <> @ExpectedServer COLLATE Latin1_General_100_BIN2
    THROW 53100, N'Server non corrispondente.', 1;
IF @@TRANCOUNT <> 0 OR (@@OPTIONS & 2) = 2
BEGIN
    RAISERROR(N'Usare una nuova sessione senza transazioni aperte o implicite.',16,1);
    RETURN;
END;
IF @ExpectedDatabase IS NULL OR @ExpectedDatabase = N''
   OR DB_NAME() COLLATE Latin1_General_100_BIN2 <> @ExpectedDatabase COLLATE Latin1_General_100_BIN2
   OR DB_ID() <= 4 OR COALESCE(CONVERT(nvarchar(60),DATABASEPROPERTYEX(DB_NAME(),'Updateability')),N'') <> N'READ_WRITE'
    THROW 53100, N'Database non corrispondente o non scrivibile.', 1;
IF TRY_CONVERT(int,SERVERPROPERTY('ProductMajorVersion')) < 14
   OR (SELECT compatibility_level FROM sys.databases WHERE database_id=DB_ID()) < 140
    THROW 53101, N'Richiesto SQL Server 2017 o successivo, compatibility >=140.', 1;
DECLARE @SchemaId int=SCHEMA_ID(N'claster_security');
IF @SchemaId IS NULL OR NOT EXISTS (SELECT 1 FROM sys.extended_properties
 WHERE class=3 AND major_id=@SchemaId AND minor_id=0 AND name=N'CLASTER_DDL_Revision'
 AND CONVERT(nvarchar(30),value)=N'1.0')
    THROW 53102,N'DDL 1.0 non identificato.',1;
IF (SELECT COUNT(*) FROM sys.tables WHERE schema_id=@SchemaId)<>5
 OR (SELECT COUNT(*) FROM sys.columns c JOIN sys.tables t ON t.object_id=c.object_id WHERE t.schema_id=@SchemaId)<>40
 OR OBJECT_ID(N'claster_security.fn_IsApiIdentifier',N'FN') IS NULL
 OR EXISTS (SELECT 1 FROM sys.check_constraints WHERE schema_id=@SchemaId AND (is_disabled=1 OR is_not_trusted=1))
 OR EXISTS (SELECT 1 FROM sys.foreign_keys WHERE schema_id=@SchemaId AND (is_disabled=1 OR is_not_trusted=1))
    THROW 53103,N'DDL propedeutico non conforme.',1;
IF EXISTS (SELECT 1 FROM (VALUES
 (N'ApiClient',N'PK_ApiClient'),(N'ApiKeyCredential',N'PK_ApiKeyCredential'),
 (N'ApiKeyCredential',N'UQ_ApiKeyCredential_SecretHash'),
 (N'ApiKeyPermission',N'PK_ApiKeyPermission'),(N'Permission',N'PK_Permission')) e(Tbl,Idx)
 WHERE NOT EXISTS (SELECT 1 FROM sys.indexes i WHERE i.object_id=OBJECT_ID(N'claster_security.'+e.Tbl,N'U')
 AND i.name=e.Idx AND i.is_unique=1 AND i.is_disabled=0 AND i.is_hypothetical=0))
 OR OBJECT_ID(N'claster_security.ApiKeyAuditLog',N'U') IS NULL
    THROW 53104,N'Oggetti o indici propedeutici mancanti.',1;
IF (SELECT COUNT(*) FROM [claster_security].[Permission])<>4
 OR (SELECT COUNT(*) FROM [claster_security].[Permission] WHERE PermissionCode IN ('payload.read','payload.write','payload.status','payload.delete'))<>4
    THROW 53105,N'Catalogo permessi non conforme.',1;
IF EXISTS (SELECT 1 FROM (VALUES(N'usp_CreateApiClient'),(N'usp_SetApiClientEnabled'),(N'usp_UpdateApiClientMetadata')) e(ProcName)
 WHERE NOT EXISTS (SELECT 1 FROM sys.procedures p JOIN sys.extended_properties ep ON ep.class=1 AND ep.major_id=p.object_id AND ep.minor_id=0
 WHERE p.schema_id=@SchemaId AND p.name=e.ProcName AND p.type='P' AND ep.name=N'CLASTER_SP_Revision' AND CONVERT(nvarchar(30),ep.value)=N'1.0'))
    THROW 53106,N'Installare prima P04.2 revisione 1.0.',1;
IF EXISTS (SELECT 1 FROM sys.objects WHERE schema_id=@SchemaId AND name IN
 (N'usp_CreateApiKeyCredential',N'usp_AssignApiKeyPermission',N'usp_RemoveApiKeyPermission'))
    THROW 53107,N'Almeno una procedura esiste gia: nessuna sovrascrittura.',1;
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
    EXEC sys.sp_executesql N'CREATE PROCEDURE [claster_security].[usp_CreateApiKeyCredential]
    @KeyId nvarchar(max),
    @ClientId nvarchar(max),
    @SecretHash varbinary(max),
    @Description nvarchar(max)=NULL,
    @ExpiresAtUtc datetimeoffset(7),
    @ReplacesKeyId nvarchar(max)=NULL,
    @CorrelationId uniqueidentifier
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT OFF;
    IF @@TRANCOUNT<>0 OR (@@OPTIONS & 2)=2
        THROW 52008,N''INVALID_TRANSACTION_CONTEXT'',1;
    SET XACT_ABORT ON;
    SET TRANSACTION ISOLATION LEVEL READ COMMITTED;
    SET ANSI_WARNINGS ON;
    SET ARITHABORT ON;
    SET CONCAT_NULL_YIELDS_NULL ON;
    SET NUMERIC_ROUNDABORT OFF;
    DECLARE @i int, @cp int;
    DECLARE @Id varchar(64),@Parent varchar(64),@Predecessor varchar(64)=NULL;
    IF @KeyId IS NULL OR DATALENGTH(@KeyId) NOT BETWEEN 2 AND 128
        THROW 52001,N''INVALID_IDENTIFIER'',1;
    SET @i=1;
    WHILE @i<=DATALENGTH(@KeyId)/2
    BEGIN
        SET @cp=UNICODE(SUBSTRING(@KeyId COLLATE Latin1_General_100_BIN2,@i,1));
        IF @cp IS NULL OR NOT (@cp BETWEEN 48 AND 57 OR @cp BETWEEN 65 AND 90 OR @cp BETWEEN 97 AND 122 OR @cp IN (45,95))
            THROW 52001,N''INVALID_IDENTIFIER'',1;
        SET @i+=1;
    END;
    SET @Id=CONVERT(varchar(64),@KeyId);
    IF [claster_security].[fn_IsApiIdentifier](CONVERT(varbinary(64),@Id))<>1
        THROW 52001,N''INVALID_IDENTIFIER'',1;
    IF @ClientId IS NULL OR DATALENGTH(@ClientId) NOT BETWEEN 2 AND 128
        THROW 52001,N''INVALID_IDENTIFIER'',1;
    SET @i=1;
    WHILE @i<=DATALENGTH(@ClientId)/2
    BEGIN
        SET @cp=UNICODE(SUBSTRING(@ClientId COLLATE Latin1_General_100_BIN2,@i,1));
        IF @cp IS NULL OR NOT (@cp BETWEEN 48 AND 57 OR @cp BETWEEN 65 AND 90 OR @cp BETWEEN 97 AND 122 OR @cp IN (45,95))
            THROW 52001,N''INVALID_IDENTIFIER'',1;
        SET @i+=1;
    END;
    SET @Parent=CONVERT(varchar(64),@ClientId);
    IF [claster_security].[fn_IsApiIdentifier](CONVERT(varbinary(64),@Parent))<>1
        THROW 52001,N''INVALID_IDENTIFIER'',1;
    IF @ReplacesKeyId IS NOT NULL
    BEGIN
        IF @ReplacesKeyId IS NULL OR DATALENGTH(@ReplacesKeyId) NOT BETWEEN 2 AND 128
            THROW 52001,N''INVALID_IDENTIFIER'',1;
        SET @i=1;
        WHILE @i<=DATALENGTH(@ReplacesKeyId)/2
        BEGIN
            SET @cp=UNICODE(SUBSTRING(@ReplacesKeyId COLLATE Latin1_General_100_BIN2,@i,1));
            IF @cp IS NULL OR NOT (@cp BETWEEN 48 AND 57 OR @cp BETWEEN 65 AND 90 OR @cp BETWEEN 97 AND 122 OR @cp IN (45,95))
                THROW 52001,N''INVALID_IDENTIFIER'',1;
            SET @i+=1;
        END;
        SET @Predecessor=CONVERT(varchar(64),@ReplacesKeyId);
        IF [claster_security].[fn_IsApiIdentifier](CONVERT(varbinary(64),@Predecessor))<>1
            THROW 52001,N''INVALID_IDENTIFIER'',1;
    END;
    IF @CorrelationId IS NULL OR @CorrelationId=''00000000-0000-0000-0000-000000000000''
        THROW 52006,N''INVALID_CORRELATION_ID'',1;
    DECLARE @Actor nvarchar(256)=ORIGINAL_LOGIN();
    IF @Actor IS NULL OR LEN(LTRIM(RTRIM(@Actor)))=0
        THROW 52002,N''INVALID_PARAMETER: operatore non disponibile.'',1;
    DECLARE @NowUtc datetimeoffset(7), @NewRowVersion binary(8), @AuditId bigint=NULL,
            @AuditPending bit=0, @ResultCode int=0, @EventDetails nvarchar(max),
            @ClientCreated datetimeoffset(7), @ClientModified datetimeoffset(7);
    IF @SecretHash IS NULL OR DATALENGTH(@SecretHash)<>32
        THROW 52003,N''INVALID_HASH'',1;
    IF DATALENGTH(@Description)>1000 OR @ExpiresAtUtc IS NULL
        THROW 52002,N''INVALID_PARAMETER'',1;
    IF DATEPART(TZOFFSET,@ExpiresAtUtc)<>0 THROW 52004,N''INVALID_UTC_TIMESTAMP'',1;
    IF @Predecessor COLLATE Latin1_General_100_BIN2=@Id COLLATE Latin1_General_100_BIN2
        THROW 52207,N''INVALID_REPLACEMENT'',1;
    DECLARE @Digest varbinary(32)=CONVERT(varbinary(32),@SecretHash),@PreviousCreated datetimeoffset(7);
    BEGIN TRY
        BEGIN TRANSACTION;
        -- Stessa barriera di P04.2: lock sul client prima della credenziale.
        SELECT @ClientCreated=CreatedAtUtc,@ClientModified=ModifiedAtUtc
        FROM [claster_security].[ApiClient] WITH (XLOCK,HOLDLOCK,INDEX([PK_ApiClient]))
        WHERE ClientId=@Parent COLLATE Latin1_General_100_BIN2;
        IF @ClientCreated IS NULL THROW 52101,N''CLIENT_NOT_FOUND'',1;
        -- Controllo globale delle due chiavi univoche, nello stesso ordine.
        IF EXISTS (SELECT 1 FROM [claster_security].[ApiKeyCredential] WITH (UPDLOCK,HOLDLOCK,INDEX([PK_ApiKeyCredential]))
                   WHERE KeyId=@Id COLLATE Latin1_General_100_BIN2)
            THROW 52202,N''KEY_ALREADY_EXISTS'',1;
        IF EXISTS (SELECT 1 FROM [claster_security].[ApiKeyCredential] WITH (UPDLOCK,HOLDLOCK,INDEX([UQ_ApiKeyCredential_SecretHash]))
                   WHERE SecretHash=@Digest)
            THROW 52203,N''HASH_ALREADY_EXISTS'',1;
        IF @Predecessor IS NOT NULL
        BEGIN
            SELECT @PreviousCreated=CreatedAtUtc FROM [claster_security].[ApiKeyCredential] WITH (HOLDLOCK,INDEX([PK_ApiKeyCredential]))
            WHERE KeyId=@Predecessor COLLATE Latin1_General_100_BIN2 AND ClientId=@Parent COLLATE Latin1_General_100_BIN2;
            IF @PreviousCreated IS NULL THROW 52207,N''INVALID_REPLACEMENT'',1;
        END;
        SET @NowUtc=TODATETIMEOFFSET(SYSUTCDATETIME(),''+00:00'');
        IF @NowUtc<@ClientCreated OR (@ClientModified IS NOT NULL AND @NowUtc<@ClientModified)
            THROW 52009,N''CLOCK_INCONSISTENCY'',1;
        IF @PreviousCreated IS NOT NULL AND @NowUtc<@PreviousCreated THROW 52009,N''CLOCK_INCONSISTENCY'',1;
        IF @ExpiresAtUtc<=@NowUtc THROW 52005,N''INVALID_EXPIRY'',1;
        INSERT [claster_security].[ApiKeyCredential]
            (KeyId,ClientId,SecretHash,[Description],Enabled,CreatedAtUtc,CreatedBy,ExpiresAtUtc,ReplacesKeyId)
        VALUES (@Id,@Parent,@Digest,@Description,0,@NowUtc,@Actor,@ExpiresAtUtc,@Predecessor);
        SELECT @NewRowVersion=[RowVersion] FROM [claster_security].[ApiKeyCredential]
        WHERE KeyId=@Id COLLATE Latin1_General_100_BIN2;
        SET @EventDetails=(SELECT ''1.0'' AS eventSchemaVersion,@Predecessor AS replacesKeyId,
            @ExpiresAtUtc AS expiresAtUtc,CONVERT(bit,0) AS enabled FOR JSON PATH,INCLUDE_NULL_VALUES,WITHOUT_ARRAY_WRAPPER);
            SET @AuditPending=1;
            INSERT [claster_security].[ApiKeyAuditLog]
                (ClientId,KeyId,EventType,EventAtUtc,PerformedBy,CorrelationId,EventDetails)
            VALUES (@Parent,@Id,''KEY_CREATED'',@NowUtc,@Actor,@CorrelationId,@EventDetails);
            SET @AuditId=CONVERT(bigint,SCOPE_IDENTITY());
            SET @AuditPending=0;
        COMMIT TRANSACTION;
    END TRY
    BEGIN CATCH
        DECLARE @NativeError int=ERROR_NUMBER();
        IF XACT_STATE()<>0 ROLLBACK TRANSACTION;
        IF @AuditPending=1 AND (@NativeError IN (229,230,515,547,2601,2627,8152,2628) OR @NativeError>=50000)
        BEGIN
            DECLARE @AuditError nvarchar(2048)=CONCAT(N''AUDIT_WRITE_FAILED; SQL error '',@NativeError);
            THROW 52501,@AuditError,1;
        END;
        -- Una violazione UNIQUE inattesa puo contenere il digest nel messaggio SQL.
        -- Le collisioni ordinarie sono gia gestite con 52202/52203 sotto lock.
        IF @NativeError IN (2601,2627)
        BEGIN
            DECLARE @UniqueError nvarchar(2048)=CONCAT(N''UNEXPECTED_UNIQUE_CONFLICT; SQL error '',@NativeError);
            THROW 52910,@UniqueError,1;
        END;
        THROW;
    END CATCH;
    SELECT @ResultCode AS ResultCode,
           CONVERT(varchar(30),CASE WHEN @ResultCode=0 THEN ''SUCCESS'' ELSE ''NO_CHANGE'' END) AS ResultName,
           @Parent AS ClientId,@Id AS KeyId,@CorrelationId AS CorrelationId,
           @NowUtc AS OperationAtUtc,@NewRowVersion AS NewRowVersion,@AuditId AS AuditId;
END;';
    EXEC sys.sp_addextendedproperty @name=N'MS_Description',@value=N'SP-SEC-04: emissione DRAFT, digest SHA-256, audit KEY_CREATED.',
        @level0type=N'SCHEMA',@level0name=N'claster_security',@level1type=N'PROCEDURE',@level1name=N'usp_CreateApiKeyCredential';
    EXEC sys.sp_addextendedproperty @name=N'CLASTER_SP_Revision',@value=N'1.0',
        @level0type=N'SCHEMA',@level0name=N'claster_security',@level1type=N'PROCEDURE',@level1name=N'usp_CreateApiKeyCredential';
    EXEC sys.sp_executesql N'CREATE PROCEDURE [claster_security].[usp_AssignApiKeyPermission]
    @KeyId nvarchar(max),
    @PermissionCode nvarchar(max),
    @ExpectedRowVersion varbinary(max),
    @CorrelationId uniqueidentifier
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT OFF;
    IF @@TRANCOUNT<>0 OR (@@OPTIONS & 2)=2
        THROW 52008,N''INVALID_TRANSACTION_CONTEXT'',1;
    SET XACT_ABORT ON;
    SET TRANSACTION ISOLATION LEVEL READ COMMITTED;
    SET ANSI_WARNINGS ON;
    SET ARITHABORT ON;
    SET CONCAT_NULL_YIELDS_NULL ON;
    SET NUMERIC_ROUNDABORT OFF;
    DECLARE @i int, @cp int;
    DECLARE @Id varchar(64),@Parent varchar(64),@VerifiedParent varchar(64),@Code varchar(64);
    IF @KeyId IS NULL OR DATALENGTH(@KeyId) NOT BETWEEN 2 AND 128
        THROW 52001,N''INVALID_IDENTIFIER'',1;
    SET @i=1;
    WHILE @i<=DATALENGTH(@KeyId)/2
    BEGIN
        SET @cp=UNICODE(SUBSTRING(@KeyId COLLATE Latin1_General_100_BIN2,@i,1));
        IF @cp IS NULL OR NOT (@cp BETWEEN 48 AND 57 OR @cp BETWEEN 65 AND 90 OR @cp BETWEEN 97 AND 122 OR @cp IN (45,95))
            THROW 52001,N''INVALID_IDENTIFIER'',1;
        SET @i+=1;
    END;
    SET @Id=CONVERT(varchar(64),@KeyId);
    IF [claster_security].[fn_IsApiIdentifier](CONVERT(varbinary(64),@Id))<>1
        THROW 52001,N''INVALID_IDENTIFIER'',1;
    IF @CorrelationId IS NULL OR @CorrelationId=''00000000-0000-0000-0000-000000000000''
        THROW 52006,N''INVALID_CORRELATION_ID'',1;
    DECLARE @Actor nvarchar(256)=ORIGINAL_LOGIN();
    IF @Actor IS NULL OR LEN(LTRIM(RTRIM(@Actor)))=0
        THROW 52002,N''INVALID_PARAMETER: operatore non disponibile.'',1;
    DECLARE @NowUtc datetimeoffset(7), @NewRowVersion binary(8), @AuditId bigint=NULL,
            @AuditPending bit=0, @ResultCode int=0, @EventDetails nvarchar(max),
            @ClientCreated datetimeoffset(7), @ClientModified datetimeoffset(7);
    IF @ExpectedRowVersion IS NULL OR DATALENGTH(@ExpectedRowVersion)<>8
        THROW 52007,N''INVALID_ROWVERSION'',1;
    IF @PermissionCode IS NULL THROW 52002,N''INVALID_PARAMETER'',1;
    -- Confronto esatto UTF-16, inclusa lunghezza: i codici contengono un punto.
    -- Non usare fn_IsApiIdentifier per PermissionCode; il catalogo 1.0 e chiuso.
    IF NOT EXISTS (SELECT 1 FROM (VALUES(N''payload.read''),(N''payload.write''),(N''payload.status''),(N''payload.delete'')) v(Code)
       WHERE DATALENGTH(@PermissionCode)=DATALENGTH(v.Code)
       AND CONVERT(varbinary(max),@PermissionCode)=CONVERT(varbinary(max),v.Code))
        THROW 52301,N''PERMISSION_NOT_FOUND'',1;
    SET @Code=CONVERT(varchar(64),@PermissionCode);
    DECLARE @CurrentRowVersion binary(8),@Created datetimeoffset(7),@Modified datetimeoffset(7),
            @Activated datetimeoffset(7),@Expires datetimeoffset(7),@Revoked datetimeoffset(7),@Enabled bit,
            @Exists bit=0,@Assigned datetimeoffset(7),@LatestAssigned datetimeoffset(7);
    BEGIN TRY
        BEGIN TRANSACTION;
        -- Lookup preliminare senza lock mantenuto: ClientId e immutabile.
        -- Rilettura sotto lock dopo la barriera del client, anche con RCSI attivo.
        SELECT @Parent=ClientId FROM [claster_security].[ApiKeyCredential] WITH (READCOMMITTEDLOCK,INDEX([PK_ApiKeyCredential]))
        WHERE KeyId=@Id COLLATE Latin1_General_100_BIN2;
        IF @Parent IS NULL THROW 52201,N''KEY_NOT_FOUND'',1;
        -- Stessa barriera di P04.2: lock sul client prima della credenziale.
        SELECT @ClientCreated=CreatedAtUtc,@ClientModified=ModifiedAtUtc
        FROM [claster_security].[ApiClient] WITH (XLOCK,HOLDLOCK,INDEX([PK_ApiClient]))
        WHERE ClientId=@Parent COLLATE Latin1_General_100_BIN2;
        IF @ClientCreated IS NULL THROW 52101,N''CLIENT_NOT_FOUND'',1;
        SELECT @VerifiedParent=ClientId,@CurrentRowVersion=[RowVersion],@Created=CreatedAtUtc,@Modified=ModifiedAtUtc,
               @Activated=ActivatedAtUtc,@Expires=ExpiresAtUtc,@Revoked=RevokedAtUtc,@Enabled=Enabled
        FROM [claster_security].[ApiKeyCredential] WITH (XLOCK,HOLDLOCK,INDEX([PK_ApiKeyCredential]))
        WHERE KeyId=@Id COLLATE Latin1_General_100_BIN2;
        IF @CurrentRowVersion IS NULL THROW 52201,N''KEY_NOT_FOUND'',1;
        IF @VerifiedParent COLLATE Latin1_General_100_BIN2<>@Parent COLLATE Latin1_General_100_BIN2
            THROW 52206,N''INVALID_KEY_STATE'',1;
        IF NOT EXISTS (SELECT 1 FROM [claster_security].[Permission] WITH (HOLDLOCK,INDEX([PK_Permission]))
            WHERE PermissionCode=@Code COLLATE Latin1_General_100_BIN2)
            THROW 52301,N''PERMISSION_NOT_FOUND'',1;
        SELECT @Assigned=AssignedAtUtc FROM [claster_security].[ApiKeyPermission] WITH (UPDLOCK,HOLDLOCK,INDEX([PK_ApiKeyPermission]))
        WHERE KeyId=@Id COLLATE Latin1_General_100_BIN2 AND PermissionCode=@Code COLLATE Latin1_General_100_BIN2;
        IF @Assigned IS NOT NULL SET @Exists=1;
        SELECT @LatestAssigned=MAX(AssignedAtUtc) FROM [claster_security].[ApiKeyPermission] WITH (HOLDLOCK,INDEX([PK_ApiKeyPermission]))
        WHERE KeyId=@Id COLLATE Latin1_General_100_BIN2;
        SET @NowUtc=TODATETIMEOFFSET(SYSUTCDATETIME(),''+00:00'');
        IF @NowUtc<@ClientCreated OR (@ClientModified IS NOT NULL AND @NowUtc<@ClientModified)
            THROW 52009,N''CLOCK_INCONSISTENCY'',1;
        IF @NowUtc<@Created OR (@Modified IS NOT NULL AND @NowUtc<@Modified)
           OR (@LatestAssigned IS NOT NULL AND @NowUtc<@LatestAssigned)
            THROW 52009,N''CLOCK_INCONSISTENCY'',1;
        IF @Revoked IS NOT NULL THROW 52204,N''KEY_REVOKED'',1;
        IF @Expires<=@NowUtc THROW 52205,N''KEY_EXPIRED'',1;
        IF @Activated IS NOT NULL THROW 52303,N''PERMISSIONS_IMMUTABLE'',1;
        IF @Enabled<>0 THROW 52206,N''INVALID_KEY_STATE'',1;
        IF @CurrentRowVersion<>CONVERT(binary(8),@ExpectedRowVersion) THROW 52401,N''CONCURRENCY_CONFLICT'',1;
        SET @NewRowVersion=@CurrentRowVersion;
        IF @Exists=1
            SET @ResultCode=1;
        ELSE
        BEGIN
            INSERT [claster_security].[ApiKeyPermission](KeyId,PermissionCode,AssignedAtUtc,AssignedBy)
            VALUES (@Id,@Code,@NowUtc,@Actor);
            -- RowVersion rappresenta l''intero aggregato credenziale-permessi.
            UPDATE [claster_security].[ApiKeyCredential] SET ModifiedAtUtc=@NowUtc,ModifiedBy=@Actor
            WHERE KeyId=@Id COLLATE Latin1_General_100_BIN2;
            SELECT @NewRowVersion=[RowVersion] FROM [claster_security].[ApiKeyCredential]
            WHERE KeyId=@Id COLLATE Latin1_General_100_BIN2;
            SET @EventDetails=(SELECT ''1.0'' AS eventSchemaVersion,@Code AS permissionCode FOR JSON PATH,WITHOUT_ARRAY_WRAPPER);
            SET @AuditPending=1;
            INSERT [claster_security].[ApiKeyAuditLog]
                (ClientId,KeyId,EventType,EventAtUtc,PerformedBy,CorrelationId,EventDetails)
            VALUES (@Parent,@Id,''KEY_PERMISSION_ASSIGNED'',@NowUtc,@Actor,@CorrelationId,@EventDetails);
            SET @AuditId=CONVERT(bigint,SCOPE_IDENTITY());
            SET @AuditPending=0;
        END;
        COMMIT TRANSACTION;
    END TRY
    BEGIN CATCH
        DECLARE @NativeError int=ERROR_NUMBER();
        IF XACT_STATE()<>0 ROLLBACK TRANSACTION;
        IF @AuditPending=1 AND (@NativeError IN (229,230,515,547,2601,2627,8152,2628) OR @NativeError>=50000)
        BEGIN
            DECLARE @AuditError nvarchar(2048)=CONCAT(N''AUDIT_WRITE_FAILED; SQL error '',@NativeError);
            THROW 52501,@AuditError,1;
        END;
        THROW;
    END CATCH;
    SELECT @ResultCode AS ResultCode,
           CONVERT(varchar(30),CASE WHEN @ResultCode=0 THEN ''SUCCESS'' ELSE ''NO_CHANGE'' END) AS ResultName,
           @Parent AS ClientId,@Id AS KeyId,@CorrelationId AS CorrelationId,
           @NowUtc AS OperationAtUtc,@NewRowVersion AS NewRowVersion,@AuditId AS AuditId;
END;';
    EXEC sys.sp_addextendedproperty @name=N'MS_Description',@value=N'SP-SEC-05: assegna permesso DRAFT e aggiorna RowVersion con audit atomico.',
        @level0type=N'SCHEMA',@level0name=N'claster_security',@level1type=N'PROCEDURE',@level1name=N'usp_AssignApiKeyPermission';
    EXEC sys.sp_addextendedproperty @name=N'CLASTER_SP_Revision',@value=N'1.0',
        @level0type=N'SCHEMA',@level0name=N'claster_security',@level1type=N'PROCEDURE',@level1name=N'usp_AssignApiKeyPermission';
    EXEC sys.sp_executesql N'CREATE PROCEDURE [claster_security].[usp_RemoveApiKeyPermission]
    @KeyId nvarchar(max),
    @PermissionCode nvarchar(max),
    @ExpectedRowVersion varbinary(max),
    @CorrelationId uniqueidentifier
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT OFF;
    IF @@TRANCOUNT<>0 OR (@@OPTIONS & 2)=2
        THROW 52008,N''INVALID_TRANSACTION_CONTEXT'',1;
    SET XACT_ABORT ON;
    SET TRANSACTION ISOLATION LEVEL READ COMMITTED;
    SET ANSI_WARNINGS ON;
    SET ARITHABORT ON;
    SET CONCAT_NULL_YIELDS_NULL ON;
    SET NUMERIC_ROUNDABORT OFF;
    DECLARE @i int, @cp int;
    DECLARE @Id varchar(64),@Parent varchar(64),@VerifiedParent varchar(64),@Code varchar(64);
    IF @KeyId IS NULL OR DATALENGTH(@KeyId) NOT BETWEEN 2 AND 128
        THROW 52001,N''INVALID_IDENTIFIER'',1;
    SET @i=1;
    WHILE @i<=DATALENGTH(@KeyId)/2
    BEGIN
        SET @cp=UNICODE(SUBSTRING(@KeyId COLLATE Latin1_General_100_BIN2,@i,1));
        IF @cp IS NULL OR NOT (@cp BETWEEN 48 AND 57 OR @cp BETWEEN 65 AND 90 OR @cp BETWEEN 97 AND 122 OR @cp IN (45,95))
            THROW 52001,N''INVALID_IDENTIFIER'',1;
        SET @i+=1;
    END;
    SET @Id=CONVERT(varchar(64),@KeyId);
    IF [claster_security].[fn_IsApiIdentifier](CONVERT(varbinary(64),@Id))<>1
        THROW 52001,N''INVALID_IDENTIFIER'',1;
    IF @CorrelationId IS NULL OR @CorrelationId=''00000000-0000-0000-0000-000000000000''
        THROW 52006,N''INVALID_CORRELATION_ID'',1;
    DECLARE @Actor nvarchar(256)=ORIGINAL_LOGIN();
    IF @Actor IS NULL OR LEN(LTRIM(RTRIM(@Actor)))=0
        THROW 52002,N''INVALID_PARAMETER: operatore non disponibile.'',1;
    DECLARE @NowUtc datetimeoffset(7), @NewRowVersion binary(8), @AuditId bigint=NULL,
            @AuditPending bit=0, @ResultCode int=0, @EventDetails nvarchar(max),
            @ClientCreated datetimeoffset(7), @ClientModified datetimeoffset(7);
    IF @ExpectedRowVersion IS NULL OR DATALENGTH(@ExpectedRowVersion)<>8
        THROW 52007,N''INVALID_ROWVERSION'',1;
    IF @PermissionCode IS NULL THROW 52002,N''INVALID_PARAMETER'',1;
    -- Confronto esatto UTF-16, inclusa lunghezza: i codici contengono un punto.
    -- Non usare fn_IsApiIdentifier per PermissionCode; il catalogo 1.0 e chiuso.
    IF NOT EXISTS (SELECT 1 FROM (VALUES(N''payload.read''),(N''payload.write''),(N''payload.status''),(N''payload.delete'')) v(Code)
       WHERE DATALENGTH(@PermissionCode)=DATALENGTH(v.Code)
       AND CONVERT(varbinary(max),@PermissionCode)=CONVERT(varbinary(max),v.Code))
        THROW 52301,N''PERMISSION_NOT_FOUND'',1;
    SET @Code=CONVERT(varchar(64),@PermissionCode);
    DECLARE @CurrentRowVersion binary(8),@Created datetimeoffset(7),@Modified datetimeoffset(7),
            @Activated datetimeoffset(7),@Expires datetimeoffset(7),@Revoked datetimeoffset(7),@Enabled bit,
            @Exists bit=0,@Assigned datetimeoffset(7),@LatestAssigned datetimeoffset(7);
    BEGIN TRY
        BEGIN TRANSACTION;
        -- Lookup preliminare senza lock mantenuto: ClientId e immutabile.
        -- Rilettura sotto lock dopo la barriera del client, anche con RCSI attivo.
        SELECT @Parent=ClientId FROM [claster_security].[ApiKeyCredential] WITH (READCOMMITTEDLOCK,INDEX([PK_ApiKeyCredential]))
        WHERE KeyId=@Id COLLATE Latin1_General_100_BIN2;
        IF @Parent IS NULL THROW 52201,N''KEY_NOT_FOUND'',1;
        -- Stessa barriera di P04.2: lock sul client prima della credenziale.
        SELECT @ClientCreated=CreatedAtUtc,@ClientModified=ModifiedAtUtc
        FROM [claster_security].[ApiClient] WITH (XLOCK,HOLDLOCK,INDEX([PK_ApiClient]))
        WHERE ClientId=@Parent COLLATE Latin1_General_100_BIN2;
        IF @ClientCreated IS NULL THROW 52101,N''CLIENT_NOT_FOUND'',1;
        SELECT @VerifiedParent=ClientId,@CurrentRowVersion=[RowVersion],@Created=CreatedAtUtc,@Modified=ModifiedAtUtc,
               @Activated=ActivatedAtUtc,@Expires=ExpiresAtUtc,@Revoked=RevokedAtUtc,@Enabled=Enabled
        FROM [claster_security].[ApiKeyCredential] WITH (XLOCK,HOLDLOCK,INDEX([PK_ApiKeyCredential]))
        WHERE KeyId=@Id COLLATE Latin1_General_100_BIN2;
        IF @CurrentRowVersion IS NULL THROW 52201,N''KEY_NOT_FOUND'',1;
        IF @VerifiedParent COLLATE Latin1_General_100_BIN2<>@Parent COLLATE Latin1_General_100_BIN2
            THROW 52206,N''INVALID_KEY_STATE'',1;
        IF NOT EXISTS (SELECT 1 FROM [claster_security].[Permission] WITH (HOLDLOCK,INDEX([PK_Permission]))
            WHERE PermissionCode=@Code COLLATE Latin1_General_100_BIN2)
            THROW 52301,N''PERMISSION_NOT_FOUND'',1;
        SELECT @Assigned=AssignedAtUtc FROM [claster_security].[ApiKeyPermission] WITH (UPDLOCK,HOLDLOCK,INDEX([PK_ApiKeyPermission]))
        WHERE KeyId=@Id COLLATE Latin1_General_100_BIN2 AND PermissionCode=@Code COLLATE Latin1_General_100_BIN2;
        IF @Assigned IS NOT NULL SET @Exists=1;
        SELECT @LatestAssigned=MAX(AssignedAtUtc) FROM [claster_security].[ApiKeyPermission] WITH (HOLDLOCK,INDEX([PK_ApiKeyPermission]))
        WHERE KeyId=@Id COLLATE Latin1_General_100_BIN2;
        SET @NowUtc=TODATETIMEOFFSET(SYSUTCDATETIME(),''+00:00'');
        IF @NowUtc<@ClientCreated OR (@ClientModified IS NOT NULL AND @NowUtc<@ClientModified)
            THROW 52009,N''CLOCK_INCONSISTENCY'',1;
        IF @NowUtc<@Created OR (@Modified IS NOT NULL AND @NowUtc<@Modified)
           OR (@LatestAssigned IS NOT NULL AND @NowUtc<@LatestAssigned)
            THROW 52009,N''CLOCK_INCONSISTENCY'',1;
        IF @Revoked IS NOT NULL THROW 52204,N''KEY_REVOKED'',1;
        IF @Expires<=@NowUtc THROW 52205,N''KEY_EXPIRED'',1;
        IF @Activated IS NOT NULL THROW 52303,N''PERMISSIONS_IMMUTABLE'',1;
        IF @Enabled<>0 THROW 52206,N''INVALID_KEY_STATE'',1;
        IF @CurrentRowVersion<>CONVERT(binary(8),@ExpectedRowVersion) THROW 52401,N''CONCURRENCY_CONFLICT'',1;
        SET @NewRowVersion=@CurrentRowVersion;
        IF @Exists=0
            SET @ResultCode=1;
        ELSE
        BEGIN
            DELETE FROM [claster_security].[ApiKeyPermission]
            WHERE KeyId=@Id COLLATE Latin1_General_100_BIN2 AND PermissionCode=@Code COLLATE Latin1_General_100_BIN2;
            -- RowVersion rappresenta l''intero aggregato credenziale-permessi.
            UPDATE [claster_security].[ApiKeyCredential] SET ModifiedAtUtc=@NowUtc,ModifiedBy=@Actor
            WHERE KeyId=@Id COLLATE Latin1_General_100_BIN2;
            SELECT @NewRowVersion=[RowVersion] FROM [claster_security].[ApiKeyCredential]
            WHERE KeyId=@Id COLLATE Latin1_General_100_BIN2;
            SET @EventDetails=(SELECT ''1.0'' AS eventSchemaVersion,@Code AS permissionCode FOR JSON PATH,WITHOUT_ARRAY_WRAPPER);
            SET @AuditPending=1;
            INSERT [claster_security].[ApiKeyAuditLog]
                (ClientId,KeyId,EventType,EventAtUtc,PerformedBy,CorrelationId,EventDetails)
            VALUES (@Parent,@Id,''KEY_PERMISSION_REMOVED'',@NowUtc,@Actor,@CorrelationId,@EventDetails);
            SET @AuditId=CONVERT(bigint,SCOPE_IDENTITY());
            SET @AuditPending=0;
        END;
        COMMIT TRANSACTION;
    END TRY
    BEGIN CATCH
        DECLARE @NativeError int=ERROR_NUMBER();
        IF XACT_STATE()<>0 ROLLBACK TRANSACTION;
        IF @AuditPending=1 AND (@NativeError IN (229,230,515,547,2601,2627,8152,2628) OR @NativeError>=50000)
        BEGIN
            DECLARE @AuditError nvarchar(2048)=CONCAT(N''AUDIT_WRITE_FAILED; SQL error '',@NativeError);
            THROW 52501,@AuditError,1;
        END;
        THROW;
    END CATCH;
    SELECT @ResultCode AS ResultCode,
           CONVERT(varchar(30),CASE WHEN @ResultCode=0 THEN ''SUCCESS'' ELSE ''NO_CHANGE'' END) AS ResultName,
           @Parent AS ClientId,@Id AS KeyId,@CorrelationId AS CorrelationId,
           @NowUtc AS OperationAtUtc,@NewRowVersion AS NewRowVersion,@AuditId AS AuditId;
END;';
    EXEC sys.sp_addextendedproperty @name=N'MS_Description',@value=N'SP-SEC-06: rimuove permesso DRAFT e aggiorna RowVersion con audit atomico.',
        @level0type=N'SCHEMA',@level0name=N'claster_security',@level1type=N'PROCEDURE',@level1name=N'usp_RemoveApiKeyPermission';
    EXEC sys.sp_addextendedproperty @name=N'CLASTER_SP_Revision',@value=N'1.0',
        @level0type=N'SCHEMA',@level0name=N'claster_security',@level1type=N'PROCEDURE',@level1name=N'usp_RemoveApiKeyPermission';
    COMMIT TRANSACTION;
END TRY
BEGIN CATCH
    IF XACT_STATE()<>0 ROLLBACK TRANSACTION;
    THROW;
END CATCH;
SELECT DB_NAME() AS DatabaseName,N'claster_security' AS SchemaName,N'P04.3' AS Phase,
       N'1.0' AS Revision,3 AS ProceduresInstalled,N'OK - Installazione completata' AS Result;
