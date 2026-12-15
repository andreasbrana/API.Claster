/* CLASTER - P04.4 - Installazione candidata v1.0 - 10/12/2026
   SQL Server 2017 / compatibility 140; DDL 1.0, P04.2 e P04.3 1.0.
   Solo sviluppo/collaudo isolato, intero batch senza GO. Non sovrascrive oggetti.
   Nessuna scrittura nelle tabelle applicative, nessuna chiave, nessun GRANT.
   Eseguire soltanto in P04.4.2 dopo preflight e approvazione esplicita.
   Non inserire chiavi, digest o altri dati riservati nelle motivazioni.
   Validazione statica; compilazione ed esecuzione su SQL Server da effettuare. */
DECLARE @ConfirmInstall bit=0; -- impostare a 1 soltanto in P04.4.2
IF ISNULL(@ConfirmInstall, 0) <> 1 THROW 53113,N'Installazione non autorizzata.',1;
SET NOCOUNT ON;
-- Configurare esplicitamente l'ambiente autorizzato.
DECLARE @ExpectedDatabase sysname = NULL;
DECLARE @ExpectedServer sysname = NULL;

-- Interrompe l'esecuzione in assenza di configurazione.
IF NULLIF(LTRIM(RTRIM(@ExpectedDatabase)), N'') IS NULL
   OR NULLIF(LTRIM(RTRIM(@ExpectedServer)), N'') IS NULL
    THROW 53100, N'Server e database attesi non configurati.', 1;

IF ISNULL(@@SERVERNAME,N'') COLLATE Latin1_General_100_BIN2<>@ExpectedServer COLLATE Latin1_General_100_BIN2
    THROW 53100,N'Server non corrispondente.',1;
IF @@TRANCOUNT <> 0 OR (@@OPTIONS & 2) = 2
BEGIN
    THROW 53100,N'Usare una nuova sessione senza transazioni aperte o implicite.',1;
END;
IF @ExpectedDatabase IS NULL OR @ExpectedDatabase = N''
   OR DB_NAME() COLLATE Latin1_General_100_BIN2 <> @ExpectedDatabase COLLATE Latin1_General_100_BIN2
   OR DB_ID() <= 4 OR COALESCE(CONVERT(nvarchar(60),DATABASEPROPERTYEX(DB_NAME(),'Updateability')),N'') <> N'READ_WRITE'
    THROW 53100, N'Database non corrispondente o non scrivibile.', 1;
IF ISNULL(TRY_CONVERT(int,SERVERPROPERTY('ProductMajorVersion')),0) < 14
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
 AND i.name COLLATE DATABASE_DEFAULT=e.Idx AND i.is_unique=1 AND i.is_disabled=0 AND i.is_hypothetical=0))
 OR OBJECT_ID(N'claster_security.ApiKeyAuditLog',N'U') IS NULL
    THROW 53104,N'Oggetti o indici propedeutici mancanti.',1;
IF (SELECT COUNT(*) FROM [claster_security].[Permission])<>4
 OR (SELECT COUNT(*) FROM [claster_security].[Permission] WHERE PermissionCode IN ('payload.read','payload.write','payload.status','payload.delete'))<>4
    THROW 53105,N'Catalogo permessi non conforme.',1;
IF EXISTS (SELECT 1 FROM (VALUES(N'usp_CreateApiClient'),(N'usp_SetApiClientEnabled'),(N'usp_UpdateApiClientMetadata')) e(ProcName)
 WHERE NOT EXISTS (SELECT 1 FROM sys.procedures p JOIN sys.extended_properties ep ON ep.class=1 AND ep.major_id=p.object_id AND ep.minor_id=0
 WHERE p.schema_id=@SchemaId AND p.name COLLATE DATABASE_DEFAULT=e.ProcName AND p.type='P' AND ep.name=N'CLASTER_SP_Revision' AND CONVERT(nvarchar(30),ep.value)=N'1.0'))
    THROW 53106,N'Installare prima P04.2 revisione 1.0.',1;
IF EXISTS (SELECT 1 FROM (VALUES(N'usp_CreateApiKeyCredential'),(N'usp_AssignApiKeyPermission'),(N'usp_RemoveApiKeyPermission')) e(ProcName)
 WHERE NOT EXISTS (SELECT 1 FROM sys.procedures p JOIN sys.extended_properties ep ON ep.class=1 AND ep.major_id=p.object_id AND ep.minor_id=0
 WHERE p.schema_id=@SchemaId AND p.name COLLATE DATABASE_DEFAULT=e.ProcName AND p.type='P' AND ep.name=N'CLASTER_SP_Revision' AND CONVERT(nvarchar(30),ep.value)=N'1.0'))
    THROW 53108,N'Installare prima P04.3 revisione 1.0.',1;
IF EXISTS (SELECT 1 FROM sys.objects WHERE schema_id=@SchemaId AND name IN (N'usp_ActivateApiKeyCredential',N'usp_SuspendApiKeyCredential',N'usp_ReactivateApiKeyCredential',N'usp_RevokeApiKeyCredential',N'usp_ShortenApiKeyExpiry',N'usp_UpdateApiKeyMetadata'))
    THROW 53109,N'Almeno una procedura P04.4 esiste gia: nessuna sovrascrittura.',1;
IF EXISTS (SELECT 1 FROM sys.triggers tr JOIN sys.tables t ON t.object_id=tr.parent_id
    WHERE t.schema_id=@SchemaId AND tr.is_disabled=0)
    THROW 53110,N'Trigger attivi sulle tabelle di sicurezza: verificare prima di procedere.',1;
IF NOT EXISTS (SELECT 1 FROM sys.check_constraints WHERE parent_object_id=OBJECT_ID(N'claster_security.ApiKeyAuditLog',N'U')
    AND name=N'CK_ApiKeyAuditLog_EventType' AND is_disabled=0 AND is_not_trusted=0
    AND definition LIKE N'%KEY_ACTIVATED%' AND definition LIKE N'%KEY_SUSPENDED%'
    AND definition LIKE N'%KEY_REACTIVATED%' AND definition LIKE N'%KEY_REVOKED%'
    AND definition LIKE N'%KEY_EXPIRY_SHORTENED%' AND definition LIKE N'%KEY_METADATA_UPDATED%')
    THROW 53111,N'Catalogo eventi audit non conforme.',1;
IF (SELECT COUNT(*) FROM sys.columns WHERE object_id=OBJECT_ID(N'claster_security.ApiKeyCredential',N'U')
    AND name IN (N'KeyId',N'ClientId',N'SecretHash',N'Description',N'Enabled',N'CreatedAtUtc',N'CreatedBy',N'ActivatedAtUtc',
                 N'ExpiresAtUtc',N'RevokedAtUtc',N'RevokedBy',N'RevocationReason',N'ReplacesKeyId',N'ModifiedAtUtc',N'ModifiedBy',N'RowVersion'))<>16
 OR NOT EXISTS (SELECT 1 FROM sys.columns WHERE object_id=OBJECT_ID(N'claster_security.ApiKeyCredential',N'U')
     AND name=N'RowVersion' AND system_type_id=189 AND max_length=8)
    THROW 53112,N'Colonne della credenziale non conformi.',1;
-- Confronto delle 40 colonne con DDL 1.0: tipi, dimensioni, nullabilita,
-- identity e collations esplicite; non e una prova di equivalenza semantica dei CHECK.
DECLARE @ExpectedColumns TABLE (Tbl sysname, Col sysname, Typ int, Bytes int, Scale int,
    Nullable bit, IsIdentity bit, CollationName sysname NULL);
INSERT @ExpectedColumns VALUES
(N'ApiClient',N'ClientId',167,64,0,0,0,N'Latin1_General_100_BIN2'),
(N'ApiClient',N'DisplayName',231,400,0,0,0,N'*'),
(N'ApiClient',N'Description',231,2000,0,1,0,N'*'),
(N'ApiClient',N'Enabled',104,1,0,0,0,NULL),
(N'ApiClient',N'CreatedAtUtc',43,10,7,0,0,NULL),
(N'ApiClient',N'CreatedBy',231,512,0,0,0,N'*'),
(N'ApiClient',N'ModifiedAtUtc',43,10,7,1,0,NULL),
(N'ApiClient',N'ModifiedBy',231,512,0,1,0,N'*'),
(N'ApiClient',N'RowVersion',189,8,0,0,0,NULL),
(N'ApiKeyCredential',N'KeyId',167,64,0,0,0,N'Latin1_General_100_BIN2'),
(N'ApiKeyCredential',N'ClientId',167,64,0,0,0,N'Latin1_General_100_BIN2'),
(N'ApiKeyCredential',N'SecretHash',165,32,0,0,0,NULL),
(N'ApiKeyCredential',N'Description',231,1000,0,1,0,N'*'),
(N'ApiKeyCredential',N'Enabled',104,1,0,0,0,NULL),
(N'ApiKeyCredential',N'CreatedAtUtc',43,10,7,0,0,NULL),
(N'ApiKeyCredential',N'CreatedBy',231,512,0,0,0,N'*'),
(N'ApiKeyCredential',N'ActivatedAtUtc',43,10,7,1,0,NULL),
(N'ApiKeyCredential',N'ExpiresAtUtc',43,10,7,0,0,NULL),
(N'ApiKeyCredential',N'RevokedAtUtc',43,10,7,1,0,NULL),
(N'ApiKeyCredential',N'RevokedBy',231,512,0,1,0,N'*'),
(N'ApiKeyCredential',N'RevocationReason',231,1000,0,1,0,N'*'),
(N'ApiKeyCredential',N'ReplacesKeyId',167,64,0,1,0,N'Latin1_General_100_BIN2'),
(N'ApiKeyCredential',N'ModifiedAtUtc',43,10,7,1,0,NULL),
(N'ApiKeyCredential',N'ModifiedBy',231,512,0,1,0,N'*'),
(N'ApiKeyCredential',N'RowVersion',189,8,0,0,0,NULL),
(N'Permission',N'PermissionCode',167,64,0,0,0,N'Latin1_General_100_BIN2'),
(N'Permission',N'DisplayName',231,400,0,0,0,N'*'),
(N'Permission',N'Description',231,1000,0,1,0,N'*'),
(N'ApiKeyPermission',N'KeyId',167,64,0,0,0,N'Latin1_General_100_BIN2'),
(N'ApiKeyPermission',N'PermissionCode',167,64,0,0,0,N'Latin1_General_100_BIN2'),
(N'ApiKeyPermission',N'AssignedAtUtc',43,10,7,0,0,NULL),
(N'ApiKeyPermission',N'AssignedBy',231,512,0,0,0,N'*'),
(N'ApiKeyAuditLog',N'AuditId',127,8,0,0,1,NULL),
(N'ApiKeyAuditLog',N'ClientId',167,64,0,0,0,N'Latin1_General_100_BIN2'),
(N'ApiKeyAuditLog',N'KeyId',167,64,0,1,0,N'Latin1_General_100_BIN2'),
(N'ApiKeyAuditLog',N'EventType',167,40,0,0,0,N'Latin1_General_100_BIN2'),
(N'ApiKeyAuditLog',N'EventAtUtc',43,10,7,0,0,NULL),
(N'ApiKeyAuditLog',N'PerformedBy',231,512,0,0,0,N'*'),
(N'ApiKeyAuditLog',N'CorrelationId',36,16,0,0,0,NULL),
(N'ApiKeyAuditLog',N'EventDetails',231,-1,0,1,0,N'*');
IF EXISTS (SELECT 1 FROM @ExpectedColumns e
    LEFT JOIN sys.columns c ON c.object_id=OBJECT_ID(N'claster_security.'+e.Tbl,N'U')
        AND c.name COLLATE DATABASE_DEFAULT=e.Col
    WHERE c.column_id IS NULL OR c.system_type_id<>e.Typ OR c.user_type_id<>e.Typ
       OR c.max_length<>e.Bytes OR c.scale<>e.Scale OR c.is_nullable<>e.Nullable OR c.is_identity<>e.IsIdentity
       OR c.is_computed=1
       OR (e.CollationName IS NULL AND c.collation_name IS NOT NULL)
       OR (e.CollationName IS NOT NULL AND (c.collation_name IS NULL OR
           (e.CollationName<>N'*' AND c.collation_name COLLATE DATABASE_DEFAULT<>e.CollationName))))
    THROW 53115,N'Metadati delle colonne non conformi al DDL 1.0.',1;
IF (SELECT COUNT(*) FROM sys.check_constraints WHERE schema_id=@SchemaId)<>30
 OR (SELECT COUNT(*) FROM sys.foreign_keys WHERE schema_id=@SchemaId)<>6
 OR (SELECT COUNT(*) FROM sys.procedures WHERE schema_id=@SchemaId)<>6
    THROW 53116,N'Numero di vincoli o procedure propedeutiche non conforme.',1;
IF ISNULL(HAS_PERMS_BY_NAME(DB_NAME(),'DATABASE','CREATE PROCEDURE'),0)<>1
 OR ISNULL(HAS_PERMS_BY_NAME(N'claster_security','SCHEMA','ALTER'),0)<>1
    THROW 53114,N'Privilegi di installazione insufficienti.',1;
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
    EXEC sys.sp_executesql N'CREATE PROCEDURE [claster_security].[usp_ActivateApiKeyCredential]
    @KeyId nvarchar(max),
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
    DECLARE @Id varchar(64),@Parent varchar(64),@VerifiedParent varchar(64);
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
    IF @ExpectedRowVersion IS NULL OR DATALENGTH(@ExpectedRowVersion)<>8
        THROW 52007,N''INVALID_ROWVERSION'',1;
    DECLARE @NowUtc datetimeoffset(7), @NewRowVersion binary(8), @AuditId bigint=NULL,
            @AuditPending bit=0, @ResultCode int=0, @EventDetails nvarchar(max),
            @ClientCreated datetimeoffset(7), @ClientModified datetimeoffset(7), @ClientEnabled bit,
            @CurrentRowVersion binary(8), @Created datetimeoffset(7), @Modified datetimeoffset(7),
            @Activated datetimeoffset(7), @Expires datetimeoffset(7), @Revoked datetimeoffset(7),
            @Enabled bit, @OldDescription nvarchar(500);
    DECLARE @KnownCatalogCount int,@PermissionCount int,@KnownPermissionCount int,@LatestAssigned datetimeoffset(7);
    BEGIN TRY
        BEGIN TRANSACTION;
        -- Lookup preliminare: ClientId immutabile; rilettura sotto lock.
        SELECT @Parent=ClientId FROM [claster_security].[ApiKeyCredential]
            WITH (READCOMMITTEDLOCK,INDEX([PK_ApiKeyCredential]))
        WHERE KeyId=@Id COLLATE Latin1_General_100_BIN2;
        IF @Parent IS NULL THROW 52201,N''KEY_NOT_FOUND'',1;
        -- Medesima barriera di serializzazione utilizzata in P04.2/P04.3.
        SELECT @ClientCreated=CreatedAtUtc,@ClientModified=ModifiedAtUtc,@ClientEnabled=Enabled
        FROM [claster_security].[ApiClient] WITH (XLOCK,HOLDLOCK,INDEX([PK_ApiClient]))
        WHERE ClientId=@Parent COLLATE Latin1_General_100_BIN2;
        IF @ClientCreated IS NULL THROW 52101,N''CLIENT_NOT_FOUND'',1;
        SELECT @VerifiedParent=ClientId,@CurrentRowVersion=[RowVersion],@Created=CreatedAtUtc,
               @Modified=ModifiedAtUtc,@Activated=ActivatedAtUtc,@Expires=ExpiresAtUtc,
               @Revoked=RevokedAtUtc,@Enabled=Enabled,@OldDescription=[Description]
        FROM [claster_security].[ApiKeyCredential] WITH (XLOCK,HOLDLOCK,INDEX([PK_ApiKeyCredential]))
        WHERE KeyId=@Id COLLATE Latin1_General_100_BIN2;
        IF @CurrentRowVersion IS NULL THROW 52201,N''KEY_NOT_FOUND'',1;
        IF @VerifiedParent COLLATE Latin1_General_100_BIN2<>@Parent COLLATE Latin1_General_100_BIN2
            THROW 52206,N''INVALID_KEY_STATE'',1;
        -- Ordine: client -> credenziale -> catalogo -> associazioni.
        SELECT @KnownCatalogCount=COUNT(*) FROM [claster_security].[Permission]
            WITH (HOLDLOCK,INDEX([PK_Permission]))
        WHERE PermissionCode IN (''payload.read'',''payload.write'',''payload.status'',''payload.delete'');
        SELECT @PermissionCount=COUNT(*),
               @KnownPermissionCount=COALESCE(SUM(CASE WHEN PermissionCode IN
                  (''payload.read'',''payload.write'',''payload.status'',''payload.delete'') THEN 1 ELSE 0 END),0),
               @LatestAssigned=MAX(AssignedAtUtc)
        FROM [claster_security].[ApiKeyPermission] WITH (HOLDLOCK,INDEX([PK_ApiKeyPermission]))
        WHERE KeyId=@Id COLLATE Latin1_General_100_BIN2;
        -- Unico istante di valutazione dopo i lock necessari.
        SET @NowUtc=TODATETIMEOFFSET(SYSUTCDATETIME(),''+00:00'');
        IF @NowUtc<@ClientCreated OR (@ClientModified IS NOT NULL AND @NowUtc<@ClientModified)
           OR @NowUtc<@Created OR (@Modified IS NOT NULL AND @NowUtc<@Modified)
           OR (@Activated IS NOT NULL AND @NowUtc<@Activated)
           OR (@Revoked IS NOT NULL AND @NowUtc<@Revoked)
           OR (@LatestAssigned IS NOT NULL AND @NowUtc<@LatestAssigned)
            THROW 52009,N''CLOCK_INCONSISTENCY'',1;
        IF @Revoked IS NOT NULL THROW 52204,N''KEY_REVOKED'',1;
        IF @Expires<=@NowUtc THROW 52205,N''KEY_EXPIRED'',1;
        IF @Activated IS NOT NULL AND @Enabled=0 THROW 52206,N''INVALID_KEY_STATE'',1;
        IF @ClientEnabled<>1 THROW 52103,N''CLIENT_DISABLED'',1;
        IF @PermissionCount=0 THROW 52302,N''KEY_HAS_NO_PERMISSIONS'',1;
        IF @KnownCatalogCount<>4 OR @KnownPermissionCount<>@PermissionCount
            THROW 52301,N''PERMISSION_NOT_FOUND'',1;
        IF @CurrentRowVersion<>CONVERT(binary(8),@ExpectedRowVersion) THROW 52401,N''CONCURRENCY_CONFLICT'',1;
        SET @NewRowVersion=@CurrentRowVersion;
        IF @Activated IS NOT NULL AND @Enabled=1
            SET @ResultCode=1;
        ELSE
        BEGIN
            UPDATE [claster_security].[ApiKeyCredential]
            SET Enabled=1,ActivatedAtUtc=@NowUtc,ModifiedAtUtc=@NowUtc,ModifiedBy=@Actor
            WHERE KeyId=@Id COLLATE Latin1_General_100_BIN2;
            SELECT @NewRowVersion=[RowVersion] FROM [claster_security].[ApiKeyCredential]
            WHERE KeyId=@Id COLLATE Latin1_General_100_BIN2;
            SET @EventDetails=(SELECT ''1.0'' AS eventSchemaVersion,@Enabled AS previousEnabled,CONVERT(bit,1) AS newEnabled,@NowUtc AS activatedAtUtc
                FOR JSON PATH,WITHOUT_ARRAY_WRAPPER);
            SET @AuditPending=1;
            INSERT [claster_security].[ApiKeyAuditLog]
                (ClientId,KeyId,EventType,EventAtUtc,PerformedBy,CorrelationId,EventDetails)
            VALUES (@Parent,@Id,''KEY_ACTIVATED'',@NowUtc,@Actor,@CorrelationId,@EventDetails);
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
    EXEC sys.sp_addextendedproperty @name=N'MS_Description',@value=N'SP-SEC-07: Prima attivazione; permessi noti, client abilitato.',
        @level0type=N'SCHEMA',@level0name=N'claster_security',@level1type=N'PROCEDURE',@level1name=N'usp_ActivateApiKeyCredential';
    EXEC sys.sp_addextendedproperty @name=N'CLASTER_SP_Revision',@value=N'1.0',
        @level0type=N'SCHEMA',@level0name=N'claster_security',@level1type=N'PROCEDURE',@level1name=N'usp_ActivateApiKeyCredential';
    EXEC sys.sp_executesql N'CREATE PROCEDURE [claster_security].[usp_SuspendApiKeyCredential]
    @KeyId nvarchar(max),
    @ExpectedRowVersion varbinary(max),
    @Reason nvarchar(max),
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
    DECLARE @Id varchar(64),@Parent varchar(64),@VerifiedParent varchar(64);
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
    IF @ExpectedRowVersion IS NULL OR DATALENGTH(@ExpectedRowVersion)<>8
        THROW 52007,N''INVALID_ROWVERSION'',1;
    -- Stessa validazione della motivazione adottata in P04.2.
    IF @Reason IS NULL OR DATALENGTH(@Reason)>1000
       OR LEN(LTRIM(RTRIM(REPLACE(REPLACE(REPLACE(REPLACE(REPLACE(REPLACE(@Reason,
           NCHAR(9),N'' ''),NCHAR(10),N'' ''),NCHAR(11),N'' ''),NCHAR(12),N'' ''),NCHAR(13),N'' ''),NCHAR(160),N'' ''))))=0
        THROW 52002,N''INVALID_PARAMETER: motivazione non valida.'',1;
    DECLARE @NowUtc datetimeoffset(7), @NewRowVersion binary(8), @AuditId bigint=NULL,
            @AuditPending bit=0, @ResultCode int=0, @EventDetails nvarchar(max),
            @ClientCreated datetimeoffset(7), @ClientModified datetimeoffset(7), @ClientEnabled bit,
            @CurrentRowVersion binary(8), @Created datetimeoffset(7), @Modified datetimeoffset(7),
            @Activated datetimeoffset(7), @Expires datetimeoffset(7), @Revoked datetimeoffset(7),
            @Enabled bit, @OldDescription nvarchar(500);
    BEGIN TRY
        BEGIN TRANSACTION;
        -- Lookup preliminare: ClientId immutabile; rilettura sotto lock.
        SELECT @Parent=ClientId FROM [claster_security].[ApiKeyCredential]
            WITH (READCOMMITTEDLOCK,INDEX([PK_ApiKeyCredential]))
        WHERE KeyId=@Id COLLATE Latin1_General_100_BIN2;
        IF @Parent IS NULL THROW 52201,N''KEY_NOT_FOUND'',1;
        -- Medesima barriera di serializzazione utilizzata in P04.2/P04.3.
        SELECT @ClientCreated=CreatedAtUtc,@ClientModified=ModifiedAtUtc,@ClientEnabled=Enabled
        FROM [claster_security].[ApiClient] WITH (XLOCK,HOLDLOCK,INDEX([PK_ApiClient]))
        WHERE ClientId=@Parent COLLATE Latin1_General_100_BIN2;
        IF @ClientCreated IS NULL THROW 52101,N''CLIENT_NOT_FOUND'',1;
        SELECT @VerifiedParent=ClientId,@CurrentRowVersion=[RowVersion],@Created=CreatedAtUtc,
               @Modified=ModifiedAtUtc,@Activated=ActivatedAtUtc,@Expires=ExpiresAtUtc,
               @Revoked=RevokedAtUtc,@Enabled=Enabled,@OldDescription=[Description]
        FROM [claster_security].[ApiKeyCredential] WITH (XLOCK,HOLDLOCK,INDEX([PK_ApiKeyCredential]))
        WHERE KeyId=@Id COLLATE Latin1_General_100_BIN2;
        IF @CurrentRowVersion IS NULL THROW 52201,N''KEY_NOT_FOUND'',1;
        IF @VerifiedParent COLLATE Latin1_General_100_BIN2<>@Parent COLLATE Latin1_General_100_BIN2
            THROW 52206,N''INVALID_KEY_STATE'',1;
        -- Unico istante di valutazione dopo i lock necessari.
        SET @NowUtc=TODATETIMEOFFSET(SYSUTCDATETIME(),''+00:00'');
        IF @NowUtc<@ClientCreated OR (@ClientModified IS NOT NULL AND @NowUtc<@ClientModified)
           OR @NowUtc<@Created OR (@Modified IS NOT NULL AND @NowUtc<@Modified)
           OR (@Activated IS NOT NULL AND @NowUtc<@Activated)
           OR (@Revoked IS NOT NULL AND @NowUtc<@Revoked)
            THROW 52009,N''CLOCK_INCONSISTENCY'',1;
        IF @Revoked IS NOT NULL THROW 52204,N''KEY_REVOKED'',1;
        IF @Expires<=@NowUtc THROW 52205,N''KEY_EXPIRED'',1;
        IF @Activated IS NULL THROW 52206,N''INVALID_KEY_STATE'',1;
        IF @CurrentRowVersion<>CONVERT(binary(8),@ExpectedRowVersion) THROW 52401,N''CONCURRENCY_CONFLICT'',1;
        SET @NewRowVersion=@CurrentRowVersion;
        IF @Enabled=0
            SET @ResultCode=1;
        ELSE
        BEGIN
            UPDATE [claster_security].[ApiKeyCredential]
            SET Enabled=0,ModifiedAtUtc=@NowUtc,ModifiedBy=@Actor
            WHERE KeyId=@Id COLLATE Latin1_General_100_BIN2;
            SELECT @NewRowVersion=[RowVersion] FROM [claster_security].[ApiKeyCredential]
            WHERE KeyId=@Id COLLATE Latin1_General_100_BIN2;
            SET @EventDetails=(SELECT ''1.0'' AS eventSchemaVersion,@Enabled AS previousEnabled,CONVERT(bit,0) AS newEnabled,@Reason AS reason
                FOR JSON PATH,WITHOUT_ARRAY_WRAPPER);
            SET @AuditPending=1;
            INSERT [claster_security].[ApiKeyAuditLog]
                (ClientId,KeyId,EventType,EventAtUtc,PerformedBy,CorrelationId,EventDetails)
            VALUES (@Parent,@Id,''KEY_SUSPENDED'',@NowUtc,@Actor,@CorrelationId,@EventDetails);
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
    EXEC sys.sp_addextendedproperty @name=N'MS_Description',@value=N'SP-SEC-08: Sospensione di credenziale gia attivata.',
        @level0type=N'SCHEMA',@level0name=N'claster_security',@level1type=N'PROCEDURE',@level1name=N'usp_SuspendApiKeyCredential';
    EXEC sys.sp_addextendedproperty @name=N'CLASTER_SP_Revision',@value=N'1.0',
        @level0type=N'SCHEMA',@level0name=N'claster_security',@level1type=N'PROCEDURE',@level1name=N'usp_SuspendApiKeyCredential';
    EXEC sys.sp_executesql N'CREATE PROCEDURE [claster_security].[usp_ReactivateApiKeyCredential]
    @KeyId nvarchar(max),
    @ExpectedRowVersion varbinary(max),
    @Reason nvarchar(max),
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
    DECLARE @Id varchar(64),@Parent varchar(64),@VerifiedParent varchar(64);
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
    IF @ExpectedRowVersion IS NULL OR DATALENGTH(@ExpectedRowVersion)<>8
        THROW 52007,N''INVALID_ROWVERSION'',1;
    -- Stessa validazione della motivazione adottata in P04.2.
    IF @Reason IS NULL OR DATALENGTH(@Reason)>1000
       OR LEN(LTRIM(RTRIM(REPLACE(REPLACE(REPLACE(REPLACE(REPLACE(REPLACE(@Reason,
           NCHAR(9),N'' ''),NCHAR(10),N'' ''),NCHAR(11),N'' ''),NCHAR(12),N'' ''),NCHAR(13),N'' ''),NCHAR(160),N'' ''))))=0
        THROW 52002,N''INVALID_PARAMETER: motivazione non valida.'',1;
    DECLARE @NowUtc datetimeoffset(7), @NewRowVersion binary(8), @AuditId bigint=NULL,
            @AuditPending bit=0, @ResultCode int=0, @EventDetails nvarchar(max),
            @ClientCreated datetimeoffset(7), @ClientModified datetimeoffset(7), @ClientEnabled bit,
            @CurrentRowVersion binary(8), @Created datetimeoffset(7), @Modified datetimeoffset(7),
            @Activated datetimeoffset(7), @Expires datetimeoffset(7), @Revoked datetimeoffset(7),
            @Enabled bit, @OldDescription nvarchar(500);
    DECLARE @KnownCatalogCount int,@PermissionCount int,@KnownPermissionCount int,@LatestAssigned datetimeoffset(7);
    BEGIN TRY
        BEGIN TRANSACTION;
        -- Lookup preliminare: ClientId immutabile; rilettura sotto lock.
        SELECT @Parent=ClientId FROM [claster_security].[ApiKeyCredential]
            WITH (READCOMMITTEDLOCK,INDEX([PK_ApiKeyCredential]))
        WHERE KeyId=@Id COLLATE Latin1_General_100_BIN2;
        IF @Parent IS NULL THROW 52201,N''KEY_NOT_FOUND'',1;
        -- Medesima barriera di serializzazione utilizzata in P04.2/P04.3.
        SELECT @ClientCreated=CreatedAtUtc,@ClientModified=ModifiedAtUtc,@ClientEnabled=Enabled
        FROM [claster_security].[ApiClient] WITH (XLOCK,HOLDLOCK,INDEX([PK_ApiClient]))
        WHERE ClientId=@Parent COLLATE Latin1_General_100_BIN2;
        IF @ClientCreated IS NULL THROW 52101,N''CLIENT_NOT_FOUND'',1;
        SELECT @VerifiedParent=ClientId,@CurrentRowVersion=[RowVersion],@Created=CreatedAtUtc,
               @Modified=ModifiedAtUtc,@Activated=ActivatedAtUtc,@Expires=ExpiresAtUtc,
               @Revoked=RevokedAtUtc,@Enabled=Enabled,@OldDescription=[Description]
        FROM [claster_security].[ApiKeyCredential] WITH (XLOCK,HOLDLOCK,INDEX([PK_ApiKeyCredential]))
        WHERE KeyId=@Id COLLATE Latin1_General_100_BIN2;
        IF @CurrentRowVersion IS NULL THROW 52201,N''KEY_NOT_FOUND'',1;
        IF @VerifiedParent COLLATE Latin1_General_100_BIN2<>@Parent COLLATE Latin1_General_100_BIN2
            THROW 52206,N''INVALID_KEY_STATE'',1;
        -- Ordine: client -> credenziale -> catalogo -> associazioni.
        SELECT @KnownCatalogCount=COUNT(*) FROM [claster_security].[Permission]
            WITH (HOLDLOCK,INDEX([PK_Permission]))
        WHERE PermissionCode IN (''payload.read'',''payload.write'',''payload.status'',''payload.delete'');
        SELECT @PermissionCount=COUNT(*),
               @KnownPermissionCount=COALESCE(SUM(CASE WHEN PermissionCode IN
                  (''payload.read'',''payload.write'',''payload.status'',''payload.delete'') THEN 1 ELSE 0 END),0),
               @LatestAssigned=MAX(AssignedAtUtc)
        FROM [claster_security].[ApiKeyPermission] WITH (HOLDLOCK,INDEX([PK_ApiKeyPermission]))
        WHERE KeyId=@Id COLLATE Latin1_General_100_BIN2;
        -- Unico istante di valutazione dopo i lock necessari.
        SET @NowUtc=TODATETIMEOFFSET(SYSUTCDATETIME(),''+00:00'');
        IF @NowUtc<@ClientCreated OR (@ClientModified IS NOT NULL AND @NowUtc<@ClientModified)
           OR @NowUtc<@Created OR (@Modified IS NOT NULL AND @NowUtc<@Modified)
           OR (@Activated IS NOT NULL AND @NowUtc<@Activated)
           OR (@Revoked IS NOT NULL AND @NowUtc<@Revoked)
           OR (@LatestAssigned IS NOT NULL AND @NowUtc<@LatestAssigned)
            THROW 52009,N''CLOCK_INCONSISTENCY'',1;
        IF @Revoked IS NOT NULL THROW 52204,N''KEY_REVOKED'',1;
        IF @Expires<=@NowUtc THROW 52205,N''KEY_EXPIRED'',1;
        IF @Activated IS NULL THROW 52206,N''INVALID_KEY_STATE'',1;
        IF @ClientEnabled<>1 THROW 52103,N''CLIENT_DISABLED'',1;
        IF @PermissionCount=0 THROW 52302,N''KEY_HAS_NO_PERMISSIONS'',1;
        IF @KnownCatalogCount<>4 OR @KnownPermissionCount<>@PermissionCount
            THROW 52301,N''PERMISSION_NOT_FOUND'',1;
        IF @CurrentRowVersion<>CONVERT(binary(8),@ExpectedRowVersion) THROW 52401,N''CONCURRENCY_CONFLICT'',1;
        SET @NewRowVersion=@CurrentRowVersion;
        IF @Enabled=1
            SET @ResultCode=1;
        ELSE
        BEGIN
            UPDATE [claster_security].[ApiKeyCredential]
            SET Enabled=1,ModifiedAtUtc=@NowUtc,ModifiedBy=@Actor
            WHERE KeyId=@Id COLLATE Latin1_General_100_BIN2;
            SELECT @NewRowVersion=[RowVersion] FROM [claster_security].[ApiKeyCredential]
            WHERE KeyId=@Id COLLATE Latin1_General_100_BIN2;
            SET @EventDetails=(SELECT ''1.0'' AS eventSchemaVersion,@Enabled AS previousEnabled,CONVERT(bit,1) AS newEnabled,@Reason AS reason
                FOR JSON PATH,WITHOUT_ARRAY_WRAPPER);
            SET @AuditPending=1;
            INSERT [claster_security].[ApiKeyAuditLog]
                (ClientId,KeyId,EventType,EventAtUtc,PerformedBy,CorrelationId,EventDetails)
            VALUES (@Parent,@Id,''KEY_REACTIVATED'',@NowUtc,@Actor,@CorrelationId,@EventDetails);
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
    EXEC sys.sp_addextendedproperty @name=N'MS_Description',@value=N'SP-SEC-09: Riattivazione; conserva la prima attivazione.',
        @level0type=N'SCHEMA',@level0name=N'claster_security',@level1type=N'PROCEDURE',@level1name=N'usp_ReactivateApiKeyCredential';
    EXEC sys.sp_addextendedproperty @name=N'CLASTER_SP_Revision',@value=N'1.0',
        @level0type=N'SCHEMA',@level0name=N'claster_security',@level1type=N'PROCEDURE',@level1name=N'usp_ReactivateApiKeyCredential';
    EXEC sys.sp_executesql N'CREATE PROCEDURE [claster_security].[usp_RevokeApiKeyCredential]
    @KeyId nvarchar(max),
    @Reason nvarchar(max),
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
    DECLARE @Id varchar(64),@Parent varchar(64),@VerifiedParent varchar(64);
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
    -- Stessa validazione della motivazione adottata in P04.2.
    IF @Reason IS NULL OR DATALENGTH(@Reason)>1000
       OR LEN(LTRIM(RTRIM(REPLACE(REPLACE(REPLACE(REPLACE(REPLACE(REPLACE(@Reason,
           NCHAR(9),N'' ''),NCHAR(10),N'' ''),NCHAR(11),N'' ''),NCHAR(12),N'' ''),NCHAR(13),N'' ''),NCHAR(160),N'' ''))))=0
        THROW 52002,N''INVALID_PARAMETER: motivazione non valida.'',1;
    DECLARE @NowUtc datetimeoffset(7), @NewRowVersion binary(8), @AuditId bigint=NULL,
            @AuditPending bit=0, @ResultCode int=0, @EventDetails nvarchar(max),
            @ClientCreated datetimeoffset(7), @ClientModified datetimeoffset(7), @ClientEnabled bit,
            @CurrentRowVersion binary(8), @Created datetimeoffset(7), @Modified datetimeoffset(7),
            @Activated datetimeoffset(7), @Expires datetimeoffset(7), @Revoked datetimeoffset(7),
            @Enabled bit, @OldDescription nvarchar(500);
    BEGIN TRY
        BEGIN TRANSACTION;
        -- Lookup preliminare: ClientId immutabile; rilettura sotto lock.
        SELECT @Parent=ClientId FROM [claster_security].[ApiKeyCredential]
            WITH (READCOMMITTEDLOCK,INDEX([PK_ApiKeyCredential]))
        WHERE KeyId=@Id COLLATE Latin1_General_100_BIN2;
        IF @Parent IS NULL THROW 52201,N''KEY_NOT_FOUND'',1;
        -- Medesima barriera di serializzazione utilizzata in P04.2/P04.3.
        SELECT @ClientCreated=CreatedAtUtc,@ClientModified=ModifiedAtUtc,@ClientEnabled=Enabled
        FROM [claster_security].[ApiClient] WITH (XLOCK,HOLDLOCK,INDEX([PK_ApiClient]))
        WHERE ClientId=@Parent COLLATE Latin1_General_100_BIN2;
        IF @ClientCreated IS NULL THROW 52101,N''CLIENT_NOT_FOUND'',1;
        SELECT @VerifiedParent=ClientId,@CurrentRowVersion=[RowVersion],@Created=CreatedAtUtc,
               @Modified=ModifiedAtUtc,@Activated=ActivatedAtUtc,@Expires=ExpiresAtUtc,
               @Revoked=RevokedAtUtc,@Enabled=Enabled,@OldDescription=[Description]
        FROM [claster_security].[ApiKeyCredential] WITH (XLOCK,HOLDLOCK,INDEX([PK_ApiKeyCredential]))
        WHERE KeyId=@Id COLLATE Latin1_General_100_BIN2;
        IF @CurrentRowVersion IS NULL THROW 52201,N''KEY_NOT_FOUND'',1;
        IF @VerifiedParent COLLATE Latin1_General_100_BIN2<>@Parent COLLATE Latin1_General_100_BIN2
            THROW 52206,N''INVALID_KEY_STATE'',1;
        -- Unico istante di valutazione dopo i lock necessari.
        SET @NowUtc=TODATETIMEOFFSET(SYSUTCDATETIME(),''+00:00'');
        IF @NowUtc<@ClientCreated OR (@ClientModified IS NOT NULL AND @NowUtc<@ClientModified)
           OR @NowUtc<@Created OR (@Modified IS NOT NULL AND @NowUtc<@Modified)
           OR (@Activated IS NOT NULL AND @NowUtc<@Activated)
           OR (@Revoked IS NOT NULL AND @NowUtc<@Revoked)
            THROW 52009,N''CLOCK_INCONSISTENCY'',1;
        SET @NewRowVersion=@CurrentRowVersion;
        IF @Revoked IS NOT NULL
            SET @ResultCode=1;
        ELSE
        BEGIN
            UPDATE [claster_security].[ApiKeyCredential]
            SET Enabled=0,RevokedAtUtc=@NowUtc,RevokedBy=@Actor,RevocationReason=@Reason,ModifiedAtUtc=@NowUtc,ModifiedBy=@Actor
            WHERE KeyId=@Id COLLATE Latin1_General_100_BIN2;
            SELECT @NewRowVersion=[RowVersion] FROM [claster_security].[ApiKeyCredential]
            WHERE KeyId=@Id COLLATE Latin1_General_100_BIN2;
            SET @EventDetails=(SELECT ''1.0'' AS eventSchemaVersion,@Enabled AS previousEnabled,CONVERT(bit,0) AS newEnabled,@NowUtc AS revokedAtUtc,@Reason AS reason
                FOR JSON PATH,WITHOUT_ARRAY_WRAPPER);
            SET @AuditPending=1;
            INSERT [claster_security].[ApiKeyAuditLog]
                (ClientId,KeyId,EventType,EventAtUtc,PerformedBy,CorrelationId,EventDetails)
            VALUES (@Parent,@Id,''KEY_REVOKED'',@NowUtc,@Actor,@CorrelationId,@EventDetails);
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
    EXEC sys.sp_addextendedproperty @name=N'MS_Description',@value=N'SP-SEC-10: Revoca irreversibile, senza token di concorrenza.',
        @level0type=N'SCHEMA',@level0name=N'claster_security',@level1type=N'PROCEDURE',@level1name=N'usp_RevokeApiKeyCredential';
    EXEC sys.sp_addextendedproperty @name=N'CLASTER_SP_Revision',@value=N'1.0',
        @level0type=N'SCHEMA',@level0name=N'claster_security',@level1type=N'PROCEDURE',@level1name=N'usp_RevokeApiKeyCredential';
    EXEC sys.sp_executesql N'CREATE PROCEDURE [claster_security].[usp_ShortenApiKeyExpiry]
    @KeyId nvarchar(max),
    @NewExpiresAtUtc datetimeoffset(7),
    @ExpectedRowVersion varbinary(max),
    @Reason nvarchar(max),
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
    DECLARE @Id varchar(64),@Parent varchar(64),@VerifiedParent varchar(64);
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
    IF @ExpectedRowVersion IS NULL OR DATALENGTH(@ExpectedRowVersion)<>8
        THROW 52007,N''INVALID_ROWVERSION'',1;
    -- Stessa validazione della motivazione adottata in P04.2.
    IF @Reason IS NULL OR DATALENGTH(@Reason)>1000
       OR LEN(LTRIM(RTRIM(REPLACE(REPLACE(REPLACE(REPLACE(REPLACE(REPLACE(@Reason,
           NCHAR(9),N'' ''),NCHAR(10),N'' ''),NCHAR(11),N'' ''),NCHAR(12),N'' ''),NCHAR(13),N'' ''),NCHAR(160),N'' ''))))=0
        THROW 52002,N''INVALID_PARAMETER: motivazione non valida.'',1;
    IF @NewExpiresAtUtc IS NULL THROW 52002,N''INVALID_PARAMETER'',1;
    IF DATEPART(TZOFFSET,@NewExpiresAtUtc)<>0 THROW 52004,N''INVALID_UTC_TIMESTAMP'',1;
    DECLARE @NowUtc datetimeoffset(7), @NewRowVersion binary(8), @AuditId bigint=NULL,
            @AuditPending bit=0, @ResultCode int=0, @EventDetails nvarchar(max),
            @ClientCreated datetimeoffset(7), @ClientModified datetimeoffset(7), @ClientEnabled bit,
            @CurrentRowVersion binary(8), @Created datetimeoffset(7), @Modified datetimeoffset(7),
            @Activated datetimeoffset(7), @Expires datetimeoffset(7), @Revoked datetimeoffset(7),
            @Enabled bit, @OldDescription nvarchar(500);
    BEGIN TRY
        BEGIN TRANSACTION;
        -- Lookup preliminare: ClientId immutabile; rilettura sotto lock.
        SELECT @Parent=ClientId FROM [claster_security].[ApiKeyCredential]
            WITH (READCOMMITTEDLOCK,INDEX([PK_ApiKeyCredential]))
        WHERE KeyId=@Id COLLATE Latin1_General_100_BIN2;
        IF @Parent IS NULL THROW 52201,N''KEY_NOT_FOUND'',1;
        -- Medesima barriera di serializzazione utilizzata in P04.2/P04.3.
        SELECT @ClientCreated=CreatedAtUtc,@ClientModified=ModifiedAtUtc,@ClientEnabled=Enabled
        FROM [claster_security].[ApiClient] WITH (XLOCK,HOLDLOCK,INDEX([PK_ApiClient]))
        WHERE ClientId=@Parent COLLATE Latin1_General_100_BIN2;
        IF @ClientCreated IS NULL THROW 52101,N''CLIENT_NOT_FOUND'',1;
        SELECT @VerifiedParent=ClientId,@CurrentRowVersion=[RowVersion],@Created=CreatedAtUtc,
               @Modified=ModifiedAtUtc,@Activated=ActivatedAtUtc,@Expires=ExpiresAtUtc,
               @Revoked=RevokedAtUtc,@Enabled=Enabled,@OldDescription=[Description]
        FROM [claster_security].[ApiKeyCredential] WITH (XLOCK,HOLDLOCK,INDEX([PK_ApiKeyCredential]))
        WHERE KeyId=@Id COLLATE Latin1_General_100_BIN2;
        IF @CurrentRowVersion IS NULL THROW 52201,N''KEY_NOT_FOUND'',1;
        IF @VerifiedParent COLLATE Latin1_General_100_BIN2<>@Parent COLLATE Latin1_General_100_BIN2
            THROW 52206,N''INVALID_KEY_STATE'',1;
        -- Unico istante di valutazione dopo i lock necessari.
        SET @NowUtc=TODATETIMEOFFSET(SYSUTCDATETIME(),''+00:00'');
        IF @NowUtc<@ClientCreated OR (@ClientModified IS NOT NULL AND @NowUtc<@ClientModified)
           OR @NowUtc<@Created OR (@Modified IS NOT NULL AND @NowUtc<@Modified)
           OR (@Activated IS NOT NULL AND @NowUtc<@Activated)
           OR (@Revoked IS NOT NULL AND @NowUtc<@Revoked)
            THROW 52009,N''CLOCK_INCONSISTENCY'',1;
        IF @Revoked IS NOT NULL THROW 52204,N''KEY_REVOKED'',1;
        IF @Expires<=@NowUtc THROW 52205,N''KEY_EXPIRED'',1;
        IF @NewExpiresAtUtc<=@NowUtc OR @NewExpiresAtUtc<=@Created
           OR (@Activated IS NOT NULL AND @NewExpiresAtUtc<=@Activated)
            THROW 52005,N''INVALID_EXPIRY'',1;
        IF @NewExpiresAtUtc>@Expires THROW 52208,N''EXPIRY_EXTENSION_FORBIDDEN'',1;
        IF @CurrentRowVersion<>CONVERT(binary(8),@ExpectedRowVersion) THROW 52401,N''CONCURRENCY_CONFLICT'',1;
        SET @NewRowVersion=@CurrentRowVersion;
        IF @NewExpiresAtUtc=@Expires
            SET @ResultCode=1;
        ELSE
        BEGIN
            UPDATE [claster_security].[ApiKeyCredential]
            SET ExpiresAtUtc=@NewExpiresAtUtc,ModifiedAtUtc=@NowUtc,ModifiedBy=@Actor
            WHERE KeyId=@Id COLLATE Latin1_General_100_BIN2;
            SELECT @NewRowVersion=[RowVersion] FROM [claster_security].[ApiKeyCredential]
            WHERE KeyId=@Id COLLATE Latin1_General_100_BIN2;
            SET @EventDetails=(SELECT ''1.0'' AS eventSchemaVersion,@Expires AS previousExpiresAtUtc,@NewExpiresAtUtc AS newExpiresAtUtc,@Reason AS reason
                FOR JSON PATH,WITHOUT_ARRAY_WRAPPER);
            SET @AuditPending=1;
            INSERT [claster_security].[ApiKeyAuditLog]
                (ClientId,KeyId,EventType,EventAtUtc,PerformedBy,CorrelationId,EventDetails)
            VALUES (@Parent,@Id,''KEY_EXPIRY_SHORTENED'',@NowUtc,@Actor,@CorrelationId,@EventDetails);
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
    EXEC sys.sp_addextendedproperty @name=N'MS_Description',@value=N'SP-SEC-11: Riduzione della scadenza, mai estensione.',
        @level0type=N'SCHEMA',@level0name=N'claster_security',@level1type=N'PROCEDURE',@level1name=N'usp_ShortenApiKeyExpiry';
    EXEC sys.sp_addextendedproperty @name=N'CLASTER_SP_Revision',@value=N'1.0',
        @level0type=N'SCHEMA',@level0name=N'claster_security',@level1type=N'PROCEDURE',@level1name=N'usp_ShortenApiKeyExpiry';
    EXEC sys.sp_executesql N'CREATE PROCEDURE [claster_security].[usp_UpdateApiKeyMetadata]
    @KeyId nvarchar(max),
    @Description nvarchar(max),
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
    DECLARE @Id varchar(64),@Parent varchar(64),@VerifiedParent varchar(64);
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
    IF @ExpectedRowVersion IS NULL OR DATALENGTH(@ExpectedRowVersion)<>8
        THROW 52007,N''INVALID_ROWVERSION'',1;
    IF DATALENGTH(@Description)>1000 THROW 52002,N''INVALID_PARAMETER'',1;
    DECLARE @NowUtc datetimeoffset(7), @NewRowVersion binary(8), @AuditId bigint=NULL,
            @AuditPending bit=0, @ResultCode int=0, @EventDetails nvarchar(max),
            @ClientCreated datetimeoffset(7), @ClientModified datetimeoffset(7), @ClientEnabled bit,
            @CurrentRowVersion binary(8), @Created datetimeoffset(7), @Modified datetimeoffset(7),
            @Activated datetimeoffset(7), @Expires datetimeoffset(7), @Revoked datetimeoffset(7),
            @Enabled bit, @OldDescription nvarchar(500);
    BEGIN TRY
        BEGIN TRANSACTION;
        -- Lookup preliminare: ClientId immutabile; rilettura sotto lock.
        SELECT @Parent=ClientId FROM [claster_security].[ApiKeyCredential]
            WITH (READCOMMITTEDLOCK,INDEX([PK_ApiKeyCredential]))
        WHERE KeyId=@Id COLLATE Latin1_General_100_BIN2;
        IF @Parent IS NULL THROW 52201,N''KEY_NOT_FOUND'',1;
        -- Medesima barriera di serializzazione utilizzata in P04.2/P04.3.
        SELECT @ClientCreated=CreatedAtUtc,@ClientModified=ModifiedAtUtc,@ClientEnabled=Enabled
        FROM [claster_security].[ApiClient] WITH (XLOCK,HOLDLOCK,INDEX([PK_ApiClient]))
        WHERE ClientId=@Parent COLLATE Latin1_General_100_BIN2;
        IF @ClientCreated IS NULL THROW 52101,N''CLIENT_NOT_FOUND'',1;
        SELECT @VerifiedParent=ClientId,@CurrentRowVersion=[RowVersion],@Created=CreatedAtUtc,
               @Modified=ModifiedAtUtc,@Activated=ActivatedAtUtc,@Expires=ExpiresAtUtc,
               @Revoked=RevokedAtUtc,@Enabled=Enabled,@OldDescription=[Description]
        FROM [claster_security].[ApiKeyCredential] WITH (XLOCK,HOLDLOCK,INDEX([PK_ApiKeyCredential]))
        WHERE KeyId=@Id COLLATE Latin1_General_100_BIN2;
        IF @CurrentRowVersion IS NULL THROW 52201,N''KEY_NOT_FOUND'',1;
        IF @VerifiedParent COLLATE Latin1_General_100_BIN2<>@Parent COLLATE Latin1_General_100_BIN2
            THROW 52206,N''INVALID_KEY_STATE'',1;
        -- Unico istante di valutazione dopo i lock necessari.
        SET @NowUtc=TODATETIMEOFFSET(SYSUTCDATETIME(),''+00:00'');
        IF @NowUtc<@ClientCreated OR (@ClientModified IS NOT NULL AND @NowUtc<@ClientModified)
           OR @NowUtc<@Created OR (@Modified IS NOT NULL AND @NowUtc<@Modified)
           OR (@Activated IS NOT NULL AND @NowUtc<@Activated)
           OR (@Revoked IS NOT NULL AND @NowUtc<@Revoked)
            THROW 52009,N''CLOCK_INCONSISTENCY'',1;
        IF @CurrentRowVersion<>CONVERT(binary(8),@ExpectedRowVersion) THROW 52401,N''CONCURRENCY_CONFLICT'',1;
        SET @NewRowVersion=@CurrentRowVersion;
        IF (@OldDescription IS NULL AND @Description IS NULL)
           OR (@OldDescription IS NOT NULL AND @Description IS NOT NULL
               AND DATALENGTH(@OldDescription)=DATALENGTH(@Description)
               AND CONVERT(varbinary(max),@OldDescription)=CONVERT(varbinary(max),@Description))
            SET @ResultCode=1;
        ELSE
        BEGIN
            UPDATE [claster_security].[ApiKeyCredential]
            SET [Description]=@Description,ModifiedAtUtc=@NowUtc,ModifiedBy=@Actor
            WHERE KeyId=@Id COLLATE Latin1_General_100_BIN2;
            SELECT @NewRowVersion=[RowVersion] FROM [claster_security].[ApiKeyCredential]
            WHERE KeyId=@Id COLLATE Latin1_General_100_BIN2;
            SET @EventDetails=(SELECT ''1.0'' AS eventSchemaVersion,CONVERT(bit,1) AS descriptionChanged
                FOR JSON PATH,WITHOUT_ARRAY_WRAPPER);
            SET @AuditPending=1;
            INSERT [claster_security].[ApiKeyAuditLog]
                (ClientId,KeyId,EventType,EventAtUtc,PerformedBy,CorrelationId,EventDetails)
            VALUES (@Parent,@Id,''KEY_METADATA_UPDATED'',@NowUtc,@Actor,@CorrelationId,@EventDetails);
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
    EXEC sys.sp_addextendedproperty @name=N'MS_Description',@value=N'SP-SEC-12: Modifica descrizione anche per credenziali storiche.',
        @level0type=N'SCHEMA',@level0name=N'claster_security',@level1type=N'PROCEDURE',@level1name=N'usp_UpdateApiKeyMetadata';
    EXEC sys.sp_addextendedproperty @name=N'CLASTER_SP_Revision',@value=N'1.0',
        @level0type=N'SCHEMA',@level0name=N'claster_security',@level1type=N'PROCEDURE',@level1name=N'usp_UpdateApiKeyMetadata';
    COMMIT TRANSACTION;
END TRY
BEGIN CATCH
    IF XACT_STATE()<>0 ROLLBACK TRANSACTION;
    THROW;
END CATCH;
SELECT DB_NAME() AS DatabaseName,N'claster_security' AS SchemaName,N'P04.4' AS Phase,
       N'1.0' AS Revision,6 AS ProceduresInstalled,N'OK - Installazione completata' AS Result;
