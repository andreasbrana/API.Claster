/* CLASTER P04.6.2 - Installazione SP14 v1.0 - 10/12/2026
   Eseguire come unico batch in SSDT, solo ambiente di sviluppo isolato. */
SET NOCOUNT ON;
DECLARE @ConfirmInstall bit=0;
IF ISNULL(@ConfirmInstall, 0) <> 1 THROW 53313,N'Installazione non autorizzata.',1;
-- Configurare esplicitamente l'ambiente autorizzato.
DECLARE @ExpectedDatabase sysname = NULL;
DECLARE @ExpectedServer sysname = NULL;

-- Interrompe l'esecuzione in assenza di configurazione.
IF NULLIF(LTRIM(RTRIM(@ExpectedDatabase)), N'') IS NULL
   OR NULLIF(LTRIM(RTRIM(@ExpectedServer)), N'') IS NULL
    THROW 53300, N'Server e database attesi non configurati.', 1;

IF ISNULL(@@SERVERNAME,N'') COLLATE Latin1_General_100_BIN2<>@ExpectedServer COLLATE Latin1_General_100_BIN2
    THROW 53300,N'Server non corrispondente.',1;
IF @@TRANCOUNT <> 0 OR (@@OPTIONS & 2) = 2
BEGIN
    THROW 53300,N'Usare una nuova sessione senza transazioni aperte o implicite.',1;
END;
IF @ExpectedDatabase IS NULL OR @ExpectedDatabase = N''
   OR DB_NAME() COLLATE Latin1_General_100_BIN2 <> @ExpectedDatabase COLLATE Latin1_General_100_BIN2
   OR DB_ID() <= 4 OR COALESCE(CONVERT(nvarchar(60),DATABASEPROPERTYEX(DB_NAME(),'Updateability')),N'') <> N'READ_WRITE'
    THROW 53300, N'Database non corrispondente o non scrivibile.', 1;
IF ISNULL(TRY_CONVERT(int,SERVERPROPERTY('ProductMajorVersion')),0) < 14
   OR (SELECT compatibility_level FROM sys.databases WHERE database_id=DB_ID()) < 140
    THROW 53301, N'Richiesto SQL Server 2017 o successivo, compatibility >=140.', 1;
DECLARE @SchemaId int=SCHEMA_ID(N'claster_security');
IF @SchemaId IS NULL OR NOT EXISTS (SELECT 1 FROM sys.extended_properties
 WHERE class=3 AND major_id=@SchemaId AND minor_id=0 AND name=N'CLASTER_DDL_Revision'
 AND CONVERT(nvarchar(30),value)=N'1.0')
    THROW 53302,N'DDL 1.0 non identificato.',1;
IF (SELECT COUNT(*) FROM sys.tables WHERE schema_id=@SchemaId)<>5
 OR (SELECT COUNT(*) FROM sys.columns c JOIN sys.tables t ON t.object_id=c.object_id WHERE t.schema_id=@SchemaId)<>40
 OR OBJECT_ID(N'claster_security.fn_IsApiIdentifier',N'FN') IS NULL
 OR EXISTS (SELECT 1 FROM sys.check_constraints WHERE schema_id=@SchemaId AND (is_disabled=1 OR is_not_trusted=1))
 OR EXISTS (SELECT 1 FROM sys.foreign_keys WHERE schema_id=@SchemaId AND (is_disabled=1 OR is_not_trusted=1))
    THROW 53303,N'DDL propedeutico non conforme.',1;
IF EXISTS (SELECT 1 FROM (VALUES
 (N'ApiClient',N'PK_ApiClient'),(N'ApiKeyCredential',N'PK_ApiKeyCredential'),
 (N'ApiKeyCredential',N'UQ_ApiKeyCredential_SecretHash'),
 (N'ApiKeyPermission',N'PK_ApiKeyPermission'),(N'Permission',N'PK_Permission')) e(Tbl,Idx)
 WHERE NOT EXISTS (SELECT 1 FROM sys.indexes i WHERE i.object_id=OBJECT_ID(N'claster_security.'+e.Tbl,N'U')
 AND i.name COLLATE DATABASE_DEFAULT=e.Idx AND i.is_unique=1 AND i.is_disabled=0 AND i.is_hypothetical=0))
 OR OBJECT_ID(N'claster_security.ApiKeyAuditLog',N'U') IS NULL
    THROW 53304,N'Oggetti o indici propedeutici mancanti.',1;
IF (SELECT COUNT(*) FROM [claster_security].[Permission])<>4
 OR (SELECT COUNT(*) FROM [claster_security].[Permission] WHERE PermissionCode IN ('payload.read','payload.write','payload.status','payload.delete'))<>4
    THROW 53305,N'Catalogo permessi non conforme.',1;
IF EXISTS (SELECT 1 FROM (VALUES(N'usp_CreateApiClient'),(N'usp_SetApiClientEnabled'),(N'usp_UpdateApiClientMetadata')) e(ProcName)
 WHERE NOT EXISTS (SELECT 1 FROM sys.procedures p JOIN sys.extended_properties ep ON ep.class=1 AND ep.major_id=p.object_id AND ep.minor_id=0
 WHERE p.schema_id=@SchemaId AND p.name COLLATE DATABASE_DEFAULT=e.ProcName AND p.type='P' AND ep.name=N'CLASTER_SP_Revision' AND CONVERT(nvarchar(30),ep.value)=N'1.0'))
    THROW 53306,N'Installare prima P04.2 revisione 1.0.',1;
IF EXISTS (SELECT 1 FROM (VALUES(N'usp_CreateApiKeyCredential'),(N'usp_AssignApiKeyPermission'),(N'usp_RemoveApiKeyPermission')) e(ProcName)
 WHERE NOT EXISTS (SELECT 1 FROM sys.procedures p JOIN sys.extended_properties ep ON ep.class=1 AND ep.major_id=p.object_id AND ep.minor_id=0
 WHERE p.schema_id=@SchemaId AND p.name COLLATE DATABASE_DEFAULT=e.ProcName AND p.type='P' AND ep.name=N'CLASTER_SP_Revision' AND CONVERT(nvarchar(30),ep.value)=N'1.0'))
    THROW 53308,N'Installare prima P04.3 revisione 1.0.',1;
IF EXISTS (SELECT 1 FROM (VALUES(N'usp_ActivateApiKeyCredential'),(N'usp_SuspendApiKeyCredential'),
 (N'usp_ReactivateApiKeyCredential'),(N'usp_RevokeApiKeyCredential'),(N'usp_ShortenApiKeyExpiry'),(N'usp_UpdateApiKeyMetadata')) e(ProcName)
 WHERE NOT EXISTS (SELECT 1 FROM sys.procedures p JOIN sys.extended_properties ep ON ep.class=1 AND ep.major_id=p.object_id AND ep.minor_id=0
 WHERE p.schema_id=@SchemaId AND p.name COLLATE DATABASE_DEFAULT=e.ProcName AND p.type='P' AND ep.name=N'CLASTER_SP_Revision' AND CONVERT(nvarchar(30),ep.value)=N'1.0'))
    THROW 53317,N'Installare prima P04.4 revisione 1.0.',1;
IF NOT EXISTS (SELECT 1 FROM sys.procedures p JOIN sys.extended_properties ep
    ON ep.class=1 AND ep.major_id=p.object_id AND ep.minor_id=0
    WHERE p.schema_id=@SchemaId AND p.name=N'usp_GetApiKeyAuthenticationData' AND p.type='P'
      AND ep.name=N'CLASTER_SP_Revision' AND CONVERT(nvarchar(30),ep.value)=N'1.0')
    THROW 53319,N'Installare prima P04.5 revisione 1.0.',1;
IF EXISTS (SELECT 1 FROM sys.objects WHERE schema_id=@SchemaId AND name=N'usp_GetExpiringApiKeyCredentials')
    THROW 53309,N'SP14 esiste gia: nessuna sovrascrittura.',1;
IF EXISTS (SELECT 1 FROM sys.triggers tr JOIN sys.tables t ON t.object_id=tr.parent_id
    WHERE t.schema_id=@SchemaId AND tr.is_disabled=0)
    THROW 53310,N'Trigger attivi sulle tabelle di sicurezza: verificare prima di procedere.',1;
IF NOT EXISTS (SELECT 1 FROM sys.check_constraints WHERE parent_object_id=OBJECT_ID(N'claster_security.ApiKeyAuditLog',N'U')
    AND name=N'CK_ApiKeyAuditLog_EventType' AND is_disabled=0 AND is_not_trusted=0
    AND definition LIKE N'%KEY_ACTIVATED%' AND definition LIKE N'%KEY_SUSPENDED%'
    AND definition LIKE N'%KEY_REACTIVATED%' AND definition LIKE N'%KEY_REVOKED%'
    AND definition LIKE N'%KEY_EXPIRY_SHORTENED%' AND definition LIKE N'%KEY_METADATA_UPDATED%')
    THROW 53311,N'Catalogo eventi audit non conforme.',1;
IF (SELECT COUNT(*) FROM sys.columns WHERE object_id=OBJECT_ID(N'claster_security.ApiKeyCredential',N'U')
    AND name IN (N'KeyId',N'ClientId',N'SecretHash',N'Description',N'Enabled',N'CreatedAtUtc',N'CreatedBy',N'ActivatedAtUtc',
                 N'ExpiresAtUtc',N'RevokedAtUtc',N'RevokedBy',N'RevocationReason',N'ReplacesKeyId',N'ModifiedAtUtc',N'ModifiedBy',N'RowVersion'))<>16
 OR NOT EXISTS (SELECT 1 FROM sys.columns WHERE object_id=OBJECT_ID(N'claster_security.ApiKeyCredential',N'U')
     AND name=N'RowVersion' AND system_type_id=189 AND max_length=8)
    THROW 53312,N'Colonne della credenziale non conformi.',1;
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
    THROW 53315,N'Metadati delle colonne non conformi al DDL 1.0.',1;
IF (SELECT COUNT(*) FROM sys.check_constraints WHERE schema_id=@SchemaId)<>30
 OR (SELECT COUNT(*) FROM sys.foreign_keys WHERE schema_id=@SchemaId)<>6
 OR (SELECT COUNT(*) FROM sys.procedures WHERE schema_id=@SchemaId)<>13
    THROW 53316,N'Numero di vincoli o procedure propedeutiche non conforme.',1;
-- Indici di monitoraggio: verifica dei nomi e delle colonne chiave iniziali.
DECLARE @ExpiryIndexCount int;
SELECT @ExpiryIndexCount=COUNT(*)
FROM sys.indexes i
WHERE i.object_id=OBJECT_ID(N'claster_security.ApiKeyCredential',N'U')
  AND i.type=2 AND i.is_disabled=0 AND i.is_hypothetical=0 AND i.has_filter=0
  AND ((i.name=N'IX_ApiKeyCredential_ExpiresAtUtc'
        AND EXISTS (SELECT 1 FROM sys.index_columns ic JOIN sys.columns c
            ON c.object_id=ic.object_id AND c.column_id=ic.column_id
            WHERE ic.object_id=i.object_id AND ic.index_id=i.index_id AND ic.key_ordinal=1 AND c.name=N'ExpiresAtUtc'))
    OR (i.name=N'IX_ApiKeyCredential_ClientId_ExpiresAtUtc'
        AND EXISTS (SELECT 1 FROM sys.index_columns ic JOIN sys.columns c
            ON c.object_id=ic.object_id AND c.column_id=ic.column_id
            WHERE ic.object_id=i.object_id AND ic.index_id=i.index_id AND ic.key_ordinal=1 AND c.name=N'ClientId')
        AND EXISTS (SELECT 1 FROM sys.index_columns ic JOIN sys.columns c
            ON c.object_id=ic.object_id AND c.column_id=ic.column_id
            WHERE ic.object_id=i.object_id AND ic.index_id=i.index_id AND ic.key_ordinal=2 AND c.name=N'ExpiresAtUtc')));
IF @ExpiryIndexCount<>2 THROW 53320,N'Indici di monitoraggio non conformi.',1;
-- Hash SHA-256 del sorgente CREATE PROCEDURE decodificato, UTF-16LE, senza CR.
DECLARE @Baseline TABLE (ProcName sysname PRIMARY KEY, ExpectedHash binary(32));
INSERT @Baseline VALUES
(N'usp_CreateApiClient',0xE471A8EACAE2327EFC03C3AA1E069C264A5D6FAED7C3B07CC3463306FAC99097),
(N'usp_SetApiClientEnabled',0xA7ABA8B3EC4C98B72E7E086F28F495AC6B9849F034C3BC40B7FE5B1B27523346),
(N'usp_UpdateApiClientMetadata',0xB24A1F4CDE0629F4311E9A6F01EC50206F1EBC0A8BF669BA8808794CBD2A9A22),
(N'usp_CreateApiKeyCredential',0xFA76044DD609CC465A8DCBCFDE423E1C351BF65EB347E60FCAADA6EA8965902C),
(N'usp_AssignApiKeyPermission',0x026DD89754C409F06F0507F5E9F34EFF40BC431A9DCB3E813103F05FA637E07D),
(N'usp_RemoveApiKeyPermission',0xB9F41F4D6E530DC3B5274B87482C014A8EE93E9E32430ED33C061200DDE9800F),
(N'usp_ActivateApiKeyCredential',0xD3BC6850EB439F73E2E924E3E70D564BFC91BA4C6BEB904BBD1B5E92169CB981),
(N'usp_SuspendApiKeyCredential',0x9BBB7A1920B16D7CA7CC514007544B9C0CD55614401AD88B43660C31BEE53906),
(N'usp_ReactivateApiKeyCredential',0xB3DFEEA0F8B8B379081F1DFE0FE004394D18C88A3D3DA2F4B807A5D65BB4F9E1),
(N'usp_RevokeApiKeyCredential',0x5B4CFDFCFDFE3AD33F59C2BF35B06AA2D950CB2D8A8229D3051FE1A112204FF9),
(N'usp_ShortenApiKeyExpiry',0xDAAE644D35F79A6DB63B3CDA9515084AD378A94A32B4278420474384BA4ACDAD),
(N'usp_UpdateApiKeyMetadata',0x7F47C1EE8247F7ECB09AAD7C0CD42ADC53B9BE651CED9731AB16B7A77E603C04),
(N'usp_GetApiKeyAuthenticationData',0xC27CB62492D4D8D977559CBEF6C0729462BC4D584DDAA121FFE5F1E5D58D8F50) ;
DECLARE @BaselineMatches int;
SELECT @BaselineMatches=COUNT(*) FROM @Baseline b JOIN sys.procedures p
 ON p.schema_id=@SchemaId AND p.name COLLATE DATABASE_DEFAULT=b.ProcName
 JOIN sys.sql_modules m ON m.object_id=p.object_id
 WHERE HASHBYTES('SHA2_256',REPLACE(m.definition,NCHAR(13),N''))=b.ExpectedHash
 AND m.uses_ansi_nulls=1 AND m.uses_quoted_identifier=1 AND m.execute_as_principal_id IS NULL;
IF @BaselineMatches<>13 THROW 53318,N'Baseline P04.2-P04.5 non conforme.',1;
IF ISNULL(HAS_PERMS_BY_NAME(DB_NAME(),'DATABASE','CREATE PROCEDURE'),0)<>1
 OR ISNULL(HAS_PERMS_BY_NAME(N'claster_security','SCHEMA','ALTER'),0)<>1
 OR ISNULL(HAS_PERMS_BY_NAME(N'claster_security','SCHEMA','VIEW DEFINITION'),0)<>1
    THROW 53314,N'Privilegi di installazione insufficienti.',1;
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
    EXEC sys.sp_executesql N'CREATE PROCEDURE [claster_security].[usp_GetExpiringApiKeyCredentials]
    @HorizonDays int=30,
    @ClientId nvarchar(max)=NULL,
    @IncludeSuspended int=1,
    @IncludeDisabledClients int=1,
    @IncludeDraft int=0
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

    IF @HorizonDays IS NULL OR @HorizonDays NOT BETWEEN 1 AND 365
        THROW 52002,N''INVALID_PARAMETER'',1;
    IF @IncludeSuspended IS NULL OR @IncludeSuspended NOT IN (0,1)
       OR @IncludeDisabledClients IS NULL OR @IncludeDisabledClients NOT IN (0,1)
       OR @IncludeDraft IS NULL OR @IncludeDraft NOT IN (0,1)
        THROW 52002,N''INVALID_PARAMETER'',1;

    DECLARE @Id varchar(64)=NULL, @i int=1, @cp int;
    IF @ClientId IS NOT NULL
    BEGIN
        IF DATALENGTH(@ClientId) NOT BETWEEN 2 AND 128
            THROW 52001,N''INVALID_IDENTIFIER'',1;
        WHILE @i<=DATALENGTH(@ClientId)/2
        BEGIN
            SET @cp=UNICODE(SUBSTRING(@ClientId COLLATE Latin1_General_100_BIN2,@i,1));
            IF @cp IS NULL OR NOT (@cp BETWEEN 48 AND 57 OR @cp BETWEEN 65 AND 90 OR @cp BETWEEN 97 AND 122 OR @cp IN (45,95))
                THROW 52001,N''INVALID_IDENTIFIER'',1;
            SET @i+=1;
        END;
        SET @Id=CONVERT(varchar(64),@ClientId);
        IF ISNULL([claster_security].[fn_IsApiIdentifier](CONVERT(varbinary(64),@Id)),0)<>1
            THROW 52001,N''INVALID_IDENTIFIER'',1;
    END;

    DECLARE @NowUtc datetimeoffset(7), @HorizonEndUtc datetimeoffset(7);
    DECLARE @Report TABLE (
        ClientId varchar(64) COLLATE Latin1_General_100_BIN2 NOT NULL,
        ClientDisplayName nvarchar(200) NOT NULL,
        ClientEnabled bit NOT NULL,
        KeyId varchar(64) COLLATE Latin1_General_100_BIN2 NOT NULL PRIMARY KEY,
        [Description] nvarchar(500) NULL,
        CredentialEnabled bit NOT NULL,
        CredentialStatus varchar(16) NOT NULL,
        CreatedAtUtc datetimeoffset(7) NOT NULL,
        ActivatedAtUtc datetimeoffset(7) NULL,
        ExpiresAtUtc datetimeoffset(7) NOT NULL,
        EvaluatedAtUtc datetimeoffset(7) NOT NULL,
        HorizonEndUtc datetimeoffset(7) NOT NULL,
        RemainingSeconds bigint NOT NULL,
        ReplacesKeyId varchar(64) COLLATE Latin1_General_100_BIN2 NULL,
        PermissionCount int NOT NULL,
        IsAuthenticationEligible bit NOT NULL,
        [RowVersion] binary(8) NOT NULL
    );
    -- Un riferimento UTC per l''intero report. Non e un punto di serializzazione.
    SET @NowUtc=TODATETIMEOFFSET(SYSUTCDATETIME(),''+00:00'');
    SET @HorizonEndUtc=DATEADD(day,@HorizonDays,@NowUtc);

    -- Singola istruzione di lettura in READ COMMITTED, materializzata localmente.
    -- Nessun lock esclusivo sui client, nessuna lettura del SecretHash.
    -- RCSI OFF: non e uno snapshot atomico globale; risultati solo amministrativi.
    -- IsAuthenticationEligible e un indicatore: non sostituisce SP13.
    INSERT @Report (ClientId,ClientDisplayName,ClientEnabled,KeyId,[Description],
        CredentialEnabled,CredentialStatus,CreatedAtUtc,ActivatedAtUtc,ExpiresAtUtc,
        EvaluatedAtUtc,HorizonEndUtc,RemainingSeconds,ReplacesKeyId,PermissionCount,
        IsAuthenticationEligible,[RowVersion])
    SELECT k.ClientId,c.DisplayName,c.Enabled,k.KeyId,k.[Description],k.Enabled,
        CASE WHEN k.ActivatedAtUtc IS NULL THEN ''DRAFT''
             WHEN k.Enabled=0 THEN ''SUSPENDED'' ELSE ''ACTIVE'' END,
        k.CreatedAtUtc,k.ActivatedAtUtc,k.ExpiresAtUtc,@NowUtc,@HorizonEndUtc,
        DATEDIFF_BIG(second,@NowUtc,k.ExpiresAtUtc)
          - CASE WHEN DATEPART(nanosecond,k.ExpiresAtUtc)<DATEPART(nanosecond,@NowUtc) THEN 1 ELSE 0 END,
        k.ReplacesKeyId,p.PermissionCount,
        CONVERT(bit,CASE WHEN c.Enabled=1 AND k.Enabled=1 AND k.ActivatedAtUtc IS NOT NULL
            AND k.ActivatedAtUtc<=@NowUtc AND p.PermissionCount BETWEEN 1 AND 4
            AND p.KnownCount=p.PermissionCount AND cat.KnownCatalogCount=4
            THEN 1 ELSE 0 END),
        CONVERT(binary(8),k.[RowVersion])
    FROM [claster_security].[ApiKeyCredential] AS k
    INNER JOIN [claster_security].[ApiClient] AS c ON c.ClientId=k.ClientId
    CROSS APPLY (SELECT COUNT(*) AS PermissionCount,
        COUNT(CASE WHEN kp.PermissionCode IN (''payload.read'',''payload.write'',''payload.status'',''payload.delete'') THEN 1 END) AS KnownCount
        FROM [claster_security].[ApiKeyPermission] AS kp WHERE kp.KeyId=k.KeyId) AS p
    CROSS JOIN (SELECT COUNT(*) AS KnownCatalogCount FROM [claster_security].[Permission]
        WHERE PermissionCode IN (''payload.read'',''payload.write'',''payload.status'',''payload.delete'')) AS cat
    WHERE k.ExpiresAtUtc>@NowUtc AND k.ExpiresAtUtc<=@HorizonEndUtc
      AND k.RevokedAtUtc IS NULL
      AND (@Id IS NULL OR k.ClientId=@Id COLLATE Latin1_General_100_BIN2)
      AND (@IncludeDisabledClients=1 OR c.Enabled=1)
      AND ((k.ActivatedAtUtc IS NULL AND @IncludeDraft=1)
        OR (k.ActivatedAtUtc IS NOT NULL AND (k.Enabled=1 OR @IncludeSuspended=1)))
    OPTION (RECOMPILE);

    -- I secondi residui sono interi completi (floor), non confini di secondo.
    -- Una chiave con meno di un secondo residuo puo comparire con valore 0.
    SELECT ClientId,ClientDisplayName,ClientEnabled,KeyId,[Description],
        CredentialEnabled,CredentialStatus,CreatedAtUtc,ActivatedAtUtc,ExpiresAtUtc,
        EvaluatedAtUtc,HorizonEndUtc,RemainingSeconds,ReplacesKeyId,PermissionCount,
        IsAuthenticationEligible,[RowVersion]
    FROM @Report ORDER BY ExpiresAtUtc,ClientId,KeyId;
END;';
    EXEC sys.sp_addextendedproperty @name=N'MS_Description',
        @value=N'SP-SEC-14: Monitoraggio amministrativo delle scadenze; nessun digest; sola lettura.',
        @level0type=N'SCHEMA',@level0name=N'claster_security',@level1type=N'PROCEDURE',@level1name=N'usp_GetExpiringApiKeyCredentials';
    EXEC sys.sp_addextendedproperty @name=N'CLASTER_SP_Revision',@value=N'1.0',
        @level0type=N'SCHEMA',@level0name=N'claster_security',@level1type=N'PROCEDURE',@level1name=N'usp_GetExpiringApiKeyCredentials';
    COMMIT TRANSACTION;
END TRY
BEGIN CATCH
    IF XACT_STATE()<>0 ROLLBACK TRANSACTION;
    THROW;
END CATCH;
SELECT DB_NAME() AS DatabaseName,N'claster_security' AS SchemaName,N'P04.6' AS Phase,
       N'1.0' AS Revision,1 AS ProceduresInstalled,N'OK - Installazione completata' AS Result;
