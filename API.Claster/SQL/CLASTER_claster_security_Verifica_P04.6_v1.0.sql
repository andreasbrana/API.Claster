/* CLASTER P04.6.3 - Verifica strutturale SP14 v1.0 - 10/12/2026
   SQL Server 2017 / SSDT. Eseguire come unico batch in ambiente isolato.
   Sola lettura delle tabelle di sistema e del catalogo permessi.
   Non esegue SP14; nessuna lettura dei digest, nessuna modifica persistente.
   I default dei parametri T-SQL sono verificati indirettamente tramite hash del sorgente.
   Il collaudo funzionale e demandato a P04.6.4. */
SET NOCOUNT ON;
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
 OR (SELECT COUNT(*) FROM sys.procedures WHERE schema_id=@SchemaId)<>14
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

DECLARE @SP14 int=OBJECT_ID(N'claster_security.usp_GetExpiringApiKeyCredentials',N'P');
IF @SP14 IS NULL THROW 53321,N'SP14 non installata.',1;
DECLARE @ExpectedSP14Hash binary(32)=0xDBE8DC93FA1074604547E4908FCF37A52BAB5F9DEA682E5EC46A73832DD16289;
DECLARE @SourceMatch bit=0, @ModuleOptionsMatch bit=0;
SELECT @SourceMatch=CASE WHEN HASHBYTES('SHA2_256',REPLACE(definition,NCHAR(13),N''))=@ExpectedSP14Hash THEN 1 ELSE 0 END,
       @ModuleOptionsMatch=CASE WHEN uses_ansi_nulls=1 AND uses_quoted_identifier=1 AND execute_as_principal_id IS NULL THEN 1 ELSE 0 END
FROM sys.sql_modules WHERE object_id=@SP14;
DECLARE @EP int=(SELECT COUNT(*) FROM sys.extended_properties WHERE class=1 AND major_id=@SP14 AND minor_id=0
 AND ((name=N'CLASTER_SP_Revision' AND CONVERT(nvarchar(30),value)=N'1.0')
   OR (name=N'MS_Description' AND CONVERT(nvarchar(4000),value)=N'SP-SEC-14: Monitoraggio amministrativo delle scadenze; nessun digest; sola lettura.')));
DECLARE @ExpectedParam TABLE(Pos int PRIMARY KEY, ParamName sysname, Typ int, Bytes int, Scale int, ExpectedDefault nvarchar(20));
INSERT @ExpectedParam VALUES
 (1,N'@HorizonDays',56,4,0,N'30'),
 (2,N'@ClientId',231,-1,0,N'NULL'),
 (3,N'@IncludeSuspended',56,4,0,N'1'),
 (4,N'@IncludeDisabledClients',56,4,0,N'1'),
 (5,N'@IncludeDraft',56,4,0,N'0');
DECLARE @Params TABLE(Pos int, ExpectedName sysname NULL, ActualName sysname NULL,
 ExpectedTypeId int NULL, ActualTypeId int NULL, ActualBytes int NULL, ActualScale int NULL,
 IsOutput bit NULL, IsReadOnly bit NULL, ExpectedDefault nvarchar(20) NULL, Result varchar(4));
INSERT @Params
SELECT COALESCE(e.Pos,p.parameter_id),e.ParamName,p.name,e.Typ,p.system_type_id,p.max_length,p.scale,p.is_output,p.is_readonly,e.ExpectedDefault,
 CASE WHEN e.Pos=p.parameter_id AND e.ParamName COLLATE Latin1_General_100_BIN2=p.name COLLATE Latin1_General_100_BIN2
 AND e.Typ=p.system_type_id AND e.Typ=p.user_type_id AND e.Bytes=p.max_length AND e.Scale=p.scale
 AND p.is_output=0 AND p.is_readonly=0 THEN 'PASS' ELSE 'FAIL' END
FROM @ExpectedParam e FULL OUTER JOIN (SELECT * FROM sys.parameters WHERE object_id=@SP14 AND parameter_id>0) p ON e.Pos=p.parameter_id;
DECLARE @ParamPass int=(SELECT COUNT(*) FROM @Params WHERE Result='PASS'), @ParamTotal int=(SELECT COUNT(*) FROM @Params);
DECLARE @DbCollation sysname=CONVERT(sysname,DATABASEPROPERTYEX(DB_NAME(),'Collation'));
-- Collation del database per i tre campi testuali senza COLLATE esplicito in @Report.
DECLARE @ExpectedOut TABLE(Pos int PRIMARY KEY, Col sysname, Typ nvarchar(256), Bytes int, Scale int, Nullable bit, CollationName sysname NULL);
INSERT @ExpectedOut VALUES
 (1,N'ClientId',N'varchar(64)',64,0,0,N'Latin1_General_100_BIN2'),
 (2,N'ClientDisplayName',N'nvarchar(200)',400,0,0,@DbCollation),
 (3,N'ClientEnabled',N'bit',1,0,0,NULL),
 (4,N'KeyId',N'varchar(64)',64,0,0,N'Latin1_General_100_BIN2'),
 (5,N'Description',N'nvarchar(500)',1000,0,1,@DbCollation),
 (6,N'CredentialEnabled',N'bit',1,0,0,NULL),
 (7,N'CredentialStatus',N'varchar(16)',16,0,0,@DbCollation),
 (8,N'CreatedAtUtc',N'datetimeoffset(7)',10,7,0,NULL),
 (9,N'ActivatedAtUtc',N'datetimeoffset(7)',10,7,1,NULL),
 (10,N'ExpiresAtUtc',N'datetimeoffset(7)',10,7,0,NULL),
 (11,N'EvaluatedAtUtc',N'datetimeoffset(7)',10,7,0,NULL),
 (12,N'HorizonEndUtc',N'datetimeoffset(7)',10,7,0,NULL),
 (13,N'RemainingSeconds',N'bigint',8,0,0,NULL),
 (14,N'ReplacesKeyId',N'varchar(64)',64,0,1,N'Latin1_General_100_BIN2'),
 (15,N'PermissionCount',N'int',4,0,0,NULL),
 (16,N'IsAuthenticationEligible',N'bit',1,0,0,NULL),
 (17,N'RowVersion',N'binary(8)',8,0,0,NULL);
DECLARE @Out TABLE(Pos int NULL, ExpectedCol sysname NULL, ActualCol sysname NULL,
 ExpectedType nvarchar(256) NULL, ActualType nvarchar(256) NULL, ActualBytes int NULL,
 ActualScale int NULL, ActualNullable bit NULL, ActualCollation sysname NULL, ErrorNumber int NULL,
 ErrorMessage nvarchar(max) NULL, Result varchar(4));
INSERT @Out
SELECT COALESCE(e.Pos,d.column_ordinal),e.Col,d.name,e.Typ,d.system_type_name,d.max_length,d.scale,d.is_nullable,d.collation_name,d.error_number,d.error_message,
 CASE WHEN e.Pos=d.column_ordinal AND e.Col COLLATE Latin1_General_100_BIN2=d.name COLLATE Latin1_General_100_BIN2
 AND e.Typ COLLATE Latin1_General_100_BIN2=d.system_type_name COLLATE Latin1_General_100_BIN2
 AND e.Bytes=d.max_length AND e.Scale=d.scale AND e.Nullable=d.is_nullable AND d.is_hidden=0 AND d.error_number IS NULL
 AND (e.CollationName COLLATE Latin1_General_100_BIN2=d.collation_name COLLATE Latin1_General_100_BIN2 OR (e.CollationName IS NULL AND d.collation_name IS NULL))
 THEN 'PASS' ELSE 'FAIL' END
FROM @ExpectedOut e FULL OUTER JOIN sys.dm_exec_describe_first_result_set_for_object(@SP14,0) d ON e.Pos=d.column_ordinal;
DECLARE @OutPass int=(SELECT COUNT(*) FROM @Out WHERE Result='PASS'), @OutTotal int=(SELECT COUNT(*) FROM @Out);
-- 1) Baseline delle 14 procedure.
SELECT b.ProcName,p.object_id AS ProcedureId,p.modify_date AS ModifyDate,
 CASE WHEN m.definition IS NULL THEN 'UNAVAILABLE'
 WHEN HASHBYTES('SHA2_256',REPLACE(m.definition,NCHAR(13),N''))=b.ExpectedHash THEN 'MATCH' ELSE 'DIFFERENT' END AS SourceComparison,
 m.uses_ansi_nulls AS AnsiNulls,m.uses_quoted_identifier AS QuotedIdentifier,m.execute_as_principal_id AS ExecuteAsPrincipalId
FROM (SELECT ProcName,ExpectedHash FROM @Baseline UNION ALL SELECT N'usp_GetExpiringApiKeyCredentials',@ExpectedSP14Hash) b
LEFT JOIN sys.procedures p ON p.schema_id=@SchemaId AND p.name COLLATE DATABASE_DEFAULT=b.ProcName
LEFT JOIN sys.sql_modules m ON m.object_id=p.object_id ORDER BY b.ProcName;
-- 2) Parametri; ExpectedDefault e il valore atteso dal sorgente, non metadato nativo.
SELECT * FROM @Params ORDER BY Pos;
-- 3) Metadati del primo result set; nessuna invocazione della procedura.
SELECT * FROM @Out ORDER BY Pos;
DECLARE @OpenTransactions int, @TransactionState int, @ImplicitTransactions bit;
SET @OpenTransactions=@@TRANCOUNT;
SET @TransactionState=XACT_STATE();
SET @ImplicitTransactions=CASE WHEN (@@OPTIONS & 2)=2 THEN 1 ELSE 0 END;
-- 4) Riepilogo conclusivo.
SELECT N'1.0' AS ScriptRevision,DB_NAME() AS DatabaseName,@@SPID AS SessionId,@SP14 AS ProcedureId,
 @BaselineMatches AS PriorBaselineMatches,@SourceMatch AS SP14SourceMatch,@ModuleOptionsMatch AS ModuleOptionsMatch,
 @ParamPass AS ParametersPass,@ParamTotal AS ParametersTotal,@OutPass AS OutputColumnsPass,@OutTotal AS OutputColumnsTotal,
 @EP AS ExtendedProperties,
 (SELECT COUNT(*) FROM sys.procedures WHERE schema_id=@SchemaId) AS ProceduresCount,
 (SELECT COUNT(*) FROM sys.tables WHERE schema_id=@SchemaId) AS TablesCount,
 (SELECT COUNT(*) FROM sys.columns c JOIN sys.tables t ON t.object_id=c.object_id WHERE t.schema_id=@SchemaId) AS ColumnsCount,
 @ExpiryIndexCount AS ExpiryIndexes,
 CASE WHEN @SourceMatch=1 THEN 'SOURCE_MATCH' ELSE 'NOT_VERIFIED' END AS ParameterDefaultsVerification,
 @OpenTransactions AS OpenTransactions,@TransactionState AS TransactionState,@ImplicitTransactions AS ImplicitTransactions,
 CASE WHEN @BaselineMatches=13 AND @SourceMatch=1 AND @ModuleOptionsMatch=1 AND @EP=2
 AND @ParamPass=5 AND @ParamTotal=5 AND @OutPass=17 AND @OutTotal=17 AND @ExpiryIndexCount=2
 AND @OpenTransactions=0 AND @TransactionState=0 AND @ImplicitTransactions=0
 THEN 'STRUCTURAL_PASS' ELSE 'FAIL' END AS Result;
