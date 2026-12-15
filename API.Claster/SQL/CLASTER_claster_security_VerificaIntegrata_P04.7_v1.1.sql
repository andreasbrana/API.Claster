/* CLASTER P04.7.2 - Verifica integrata strutturale - rev. 1.1 - 10/12/2026
   SQL Server 2017 / Visual Studio Enterprise 2022 (SSDT). Unico batch.
   Sola lettura cataloghi di sistema e catalogo Permission; nessuna SP invocata.
   Non legge i valori di SecretHash e non modifica oggetti, dati o privilegi.
   Controllo strutturale, non equivalenza semantica dei CHECK/default e non
   collaudo funzionale. RS2 SP13 escluso dalla DMF, da riconfermare con SqlClient.
   Eseguire senza deployment concorrenti, in ambiente di sviluppo/collaudo. */
IF @@TRANCOUNT<>0 OR (@@OPTIONS & 2)=2
BEGIN
    RAISERROR(N'Usare una sessione dedicata senza transazioni aperte o implicite.',16,1);
    RETURN;
END;
SET NOCOUNT ON;
-- Configurare esplicitamente l'ambiente autorizzato.
DECLARE @ExpectedDatabase sysname = NULL;
DECLARE @ExpectedServer sysname = NULL;

-- Interrompe l'esecuzione in assenza di configurazione.
IF NULLIF(LTRIM(RTRIM(@ExpectedDatabase)), N'') IS NULL
   OR NULLIF(LTRIM(RTRIM(@ExpectedServer)), N'') IS NULL
    THROW 53400, N'Server e database attesi non configurati.', 1;
IF DB_NAME() COLLATE Latin1_General_100_BIN2<>@ExpectedDatabase OR ISNULL(@@SERVERNAME,N'') COLLATE Latin1_General_100_BIN2<>@ExpectedServer
    THROW 53400,N'Server o database non corrispondente.',1;
IF ISNULL(HAS_PERMS_BY_NAME(DB_NAME(),'DATABASE','VIEW DEFINITION'),0)<>1
    THROW 53401,N'Richiesta visibilita completa dei metadati del database.',1;
DECLARE @SchemaId int=SCHEMA_ID(N'claster_security');
IF @SchemaId IS NULL THROW 53402,N'Schema mancante.',1;
DECLARE @DbCollation sysname=CONVERT(sysname,DATABASEPROPERTYEX(DB_NAME(),'Collation'));
DECLARE @Proc TABLE (SP int PRIMARY KEY, Name sysname, HistoricalId int, ExpectedHash binary(32), ExpectedDescription nvarchar(4000));
INSERT @Proc VALUES
(1,N'usp_CreateApiClient',298484142,0xE471A8EACAE2327EFC03C3AA1E069C264A5D6FAED7C3B07CC3463306FAC99097,N'SP-SEC-01: crea un client disabilitato e registra CLIENT_CREATED nella stessa transazione.'),
(2,N'usp_SetApiClientEnabled',314484199,0xA7ABA8B3EC4C98B72E7E086F28F495AC6B9849F034C3BC40B7FE5B1B27523346,N'SP-SEC-02: abilita/disabilita il client con RowVersion e audit atomico; non modifica le credenziali.'),
(3,N'usp_UpdateApiClientMetadata',330484256,0xB24A1F4CDE0629F4311E9A6F01EC50206F1EBC0A8BF669BA8808794CBD2A9A22,N'SP-SEC-03: sostituisce i soli metadati descrittivi con RowVersion e audit atomico.'),
(4,N'usp_CreateApiKeyCredential',346484313,0xFA76044DD609CC465A8DCBCFDE423E1C351BF65EB347E60FCAADA6EA8965902C,N'SP-SEC-04: emissione DRAFT, digest SHA-256, audit KEY_CREATED.'),
(5,N'usp_AssignApiKeyPermission',362484370,0x026DD89754C409F06F0507F5E9F34EFF40BC431A9DCB3E813103F05FA637E07D,N'SP-SEC-05: assegna permesso DRAFT e aggiorna RowVersion con audit atomico.'),
(6,N'usp_RemoveApiKeyPermission',378484427,0xB9F41F4D6E530DC3B5274B87482C014A8EE93E9E32430ED33C061200DDE9800F,N'SP-SEC-06: rimuove permesso DRAFT e aggiorna RowVersion con audit atomico.'),
(7,N'usp_ActivateApiKeyCredential',394484484,0xD3BC6850EB439F73E2E924E3E70D564BFC91BA4C6BEB904BBD1B5E92169CB981,N'SP-SEC-07: Prima attivazione; permessi noti, client abilitato.'),
(8,N'usp_SuspendApiKeyCredential',410484541,0x9BBB7A1920B16D7CA7CC514007544B9C0CD55614401AD88B43660C31BEE53906,N'SP-SEC-08: Sospensione di credenziale gia attivata.'),
(9,N'usp_ReactivateApiKeyCredential',426484598,0xB3DFEEA0F8B8B379081F1DFE0FE004394D18C88A3D3DA2F4B807A5D65BB4F9E1,N'SP-SEC-09: Riattivazione; conserva la prima attivazione.'),
(10,N'usp_RevokeApiKeyCredential',442484655,0x5B4CFDFCFDFE3AD33F59C2BF35B06AA2D950CB2D8A8229D3051FE1A112204FF9,N'SP-SEC-10: Revoca irreversibile, senza token di concorrenza.'),
(11,N'usp_ShortenApiKeyExpiry',458484712,0xDAAE644D35F79A6DB63B3CDA9515084AD378A94A32B4278420474384BA4ACDAD,N'SP-SEC-11: Riduzione della scadenza, mai estensione.'),
(12,N'usp_UpdateApiKeyMetadata',474484769,0x7F47C1EE8247F7ECB09AAD7C0CD42ADC53B9BE651CED9731AB16B7A77E603C04,N'SP-SEC-12: Modifica descrizione anche per credenziali storiche.'),
(13,N'usp_GetApiKeyAuthenticationData',490484826,0xC27CB62492D4D8D977559CBEF6C0729462BC4D584DDAA121FFE5F1E5D58D8F50,N'SP-SEC-13: Lettura coerente dei dati di autenticazione; due result set, nessuna scrittura persistente.'),
(14,N'usp_GetExpiringApiKeyCredentials',506484883,0xDBE8DC93FA1074604547E4908FCF37A52BAB5F9DEA682E5EC46A73832DD16289,N'SP-SEC-14: Monitoraggio amministrativo delle scadenze; nessun digest; sola lettura.');
DECLARE @P TABLE(SP int, Name sysname, ObjectId int NULL, ModifyDate datetime NULL, SourceComparison varchar(12), HistoricalIdMatch bit, ModuleMatch bit, PropertiesMatch bit, Result varchar(4));
INSERT @P
SELECT e.SP,e.Name,p.object_id,p.modify_date,
 CASE WHEN m.definition IS NULL THEN 'UNAVAILABLE' WHEN HASHBYTES('SHA2_256',REPLACE(m.definition,NCHAR(13),N''))=e.ExpectedHash THEN 'MATCH' ELSE 'DIFFERENT' END,
 CASE WHEN p.object_id=e.HistoricalId THEN 1 ELSE 0 END,
 CASE WHEN m.uses_ansi_nulls=1 AND m.uses_quoted_identifier=1 AND m.execute_as_principal_id IS NULL AND p.type='P' THEN 1 ELSE 0 END,
 CASE WHEN CONVERT(nvarchar(4000),ds.value) COLLATE Latin1_General_100_BIN2=e.ExpectedDescription COLLATE Latin1_General_100_BIN2 AND CONVERT(nvarchar(30),rv.value) COLLATE Latin1_General_100_BIN2=N'1.0' THEN 1 ELSE 0 END,
 'FAIL'
FROM @Proc e LEFT JOIN sys.procedures p ON p.schema_id=@SchemaId AND p.name COLLATE Latin1_General_100_BIN2=e.Name COLLATE Latin1_General_100_BIN2
LEFT JOIN sys.sql_modules m ON m.object_id=p.object_id
LEFT JOIN sys.extended_properties ds ON ds.class=1 AND ds.major_id=p.object_id AND ds.minor_id=0 AND ds.name=N'MS_Description'
LEFT JOIN sys.extended_properties rv ON rv.class=1 AND rv.major_id=p.object_id AND rv.minor_id=0 AND rv.name=N'CLASTER_SP_Revision';
UPDATE @P SET Result='PASS' WHERE SourceComparison='MATCH' AND HistoricalIdMatch=1 AND ModuleMatch=1 AND PropertiesMatch=1;
DECLARE @ExpectedParam TABLE(SP int, Pos int, Name sysname, Typ int, Bytes int, Scale int, ExpectedDefault nvarchar(20), PRIMARY KEY(SP,Pos));
INSERT @ExpectedParam VALUES
(1,1,N'@ClientId',231,-1,0,NULL),
(1,2,N'@DisplayName',231,-1,0,NULL),
(1,3,N'@Description',231,-1,0,N'NULL'),
(1,4,N'@CorrelationId',36,16,0,NULL),
(2,1,N'@ClientId',231,-1,0,NULL),
(2,2,N'@Enabled',56,4,0,NULL),
(2,3,N'@ExpectedRowVersion',165,-1,0,NULL),
(2,4,N'@Reason',231,-1,0,NULL),
(2,5,N'@CorrelationId',36,16,0,NULL),
(3,1,N'@ClientId',231,-1,0,NULL),
(3,2,N'@DisplayName',231,-1,0,NULL),
(3,3,N'@Description',231,-1,0,NULL),
(3,4,N'@ExpectedRowVersion',165,-1,0,NULL),
(3,5,N'@CorrelationId',36,16,0,NULL),
(4,1,N'@KeyId',231,-1,0,NULL),
(4,2,N'@ClientId',231,-1,0,NULL),
(4,3,N'@SecretHash',165,-1,0,NULL),
(4,4,N'@Description',231,-1,0,N'NULL'),
(4,5,N'@ExpiresAtUtc',43,10,7,NULL),
(4,6,N'@ReplacesKeyId',231,-1,0,N'NULL'),
(4,7,N'@CorrelationId',36,16,0,NULL),
(5,1,N'@KeyId',231,-1,0,NULL),
(5,2,N'@PermissionCode',231,-1,0,NULL),
(5,3,N'@ExpectedRowVersion',165,-1,0,NULL),
(5,4,N'@CorrelationId',36,16,0,NULL),
(6,1,N'@KeyId',231,-1,0,NULL),
(6,2,N'@PermissionCode',231,-1,0,NULL),
(6,3,N'@ExpectedRowVersion',165,-1,0,NULL),
(6,4,N'@CorrelationId',36,16,0,NULL),
(7,1,N'@KeyId',231,-1,0,NULL),
(7,2,N'@ExpectedRowVersion',165,-1,0,NULL),
(7,3,N'@CorrelationId',36,16,0,NULL),
(8,1,N'@KeyId',231,-1,0,NULL),
(8,2,N'@ExpectedRowVersion',165,-1,0,NULL),
(8,3,N'@Reason',231,-1,0,NULL),
(8,4,N'@CorrelationId',36,16,0,NULL),
(9,1,N'@KeyId',231,-1,0,NULL),
(9,2,N'@ExpectedRowVersion',165,-1,0,NULL),
(9,3,N'@Reason',231,-1,0,NULL),
(9,4,N'@CorrelationId',36,16,0,NULL),
(10,1,N'@KeyId',231,-1,0,NULL),
(10,2,N'@Reason',231,-1,0,NULL),
(10,3,N'@CorrelationId',36,16,0,NULL),
(11,1,N'@KeyId',231,-1,0,NULL),
(11,2,N'@NewExpiresAtUtc',43,10,7,NULL),
(11,3,N'@ExpectedRowVersion',165,-1,0,NULL),
(11,4,N'@Reason',231,-1,0,NULL),
(11,5,N'@CorrelationId',36,16,0,NULL),
(12,1,N'@KeyId',231,-1,0,NULL),
(12,2,N'@Description',231,-1,0,NULL),
(12,3,N'@ExpectedRowVersion',165,-1,0,NULL),
(12,4,N'@CorrelationId',36,16,0,NULL),
(13,1,N'@KeyId',231,-1,0,NULL),
(14,1,N'@HorizonDays',56,4,0,N'30'),
(14,2,N'@ClientId',231,-1,0,N'NULL'),
(14,3,N'@IncludeSuspended',56,4,0,N'1'),
(14,4,N'@IncludeDisabledClients',56,4,0,N'1'),
(14,5,N'@IncludeDraft',56,4,0,N'0');
DECLARE @PR TABLE(SP int, Pos int, ExpectedName sysname NULL, ActualName sysname NULL, ExpectedType int NULL, ActualType int NULL, ActualBytes int NULL, ActualScale int NULL, ExpectedDefault nvarchar(20) NULL, Result varchar(4));
;WITH A AS(SELECT p.SP,a.parameter_id Pos,a.name,a.system_type_id,a.user_type_id,a.max_length,a.scale,a.is_output,a.is_readonly FROM @P p JOIN sys.parameters a ON a.object_id=p.ObjectId WHERE a.parameter_id>0)
INSERT @PR SELECT COALESCE(e.SP,a.SP),COALESCE(e.Pos,a.Pos),e.Name,a.name,e.Typ,a.system_type_id,a.max_length,a.scale,e.ExpectedDefault,
 CASE WHEN e.Name COLLATE Latin1_General_100_BIN2=a.name COLLATE Latin1_General_100_BIN2 AND e.Typ=a.system_type_id AND e.Typ=a.user_type_id AND e.Bytes=a.max_length AND e.Scale=a.scale AND a.is_output=0 AND a.is_readonly=0 THEN 'PASS' ELSE 'FAIL' END
FROM @ExpectedParam e FULL JOIN A a ON a.SP=e.SP AND a.Pos=e.Pos;
DECLARE @ExpectedOut TABLE(SP int, Pos int, Col sysname, Typ nvarchar(256), Bytes int, Scale int, Nullable bit NULL, CollationName sysname NULL, CheckCollation bit, PRIMARY KEY(SP,Pos));
-- SP01-12: stesso contratto name/type/bytes/scale; nullability nativa inventariata, non imposta.
INSERT @ExpectedOut VALUES
(1,1,N'ResultCode',N'int',4,0,NULL,NULL,0),
(1,2,N'ResultName',N'varchar(30)',30,0,NULL,NULL,0),
(1,3,N'ClientId',N'varchar(64)',64,0,NULL,NULL,0),
(1,4,N'KeyId',N'varchar(64)',64,0,NULL,NULL,0),
(1,5,N'CorrelationId',N'uniqueidentifier',16,0,NULL,NULL,0),
(1,6,N'OperationAtUtc',N'datetimeoffset(7)',10,7,NULL,NULL,0),
(1,7,N'NewRowVersion',N'binary(8)',8,0,NULL,NULL,0),
(1,8,N'AuditId',N'bigint',8,0,NULL,NULL,0),
(2,1,N'ResultCode',N'int',4,0,NULL,NULL,0),
(2,2,N'ResultName',N'varchar(30)',30,0,NULL,NULL,0),
(2,3,N'ClientId',N'varchar(64)',64,0,NULL,NULL,0),
(2,4,N'KeyId',N'varchar(64)',64,0,NULL,NULL,0),
(2,5,N'CorrelationId',N'uniqueidentifier',16,0,NULL,NULL,0),
(2,6,N'OperationAtUtc',N'datetimeoffset(7)',10,7,NULL,NULL,0),
(2,7,N'NewRowVersion',N'binary(8)',8,0,NULL,NULL,0),
(2,8,N'AuditId',N'bigint',8,0,NULL,NULL,0),
(3,1,N'ResultCode',N'int',4,0,NULL,NULL,0),
(3,2,N'ResultName',N'varchar(30)',30,0,NULL,NULL,0),
(3,3,N'ClientId',N'varchar(64)',64,0,NULL,NULL,0),
(3,4,N'KeyId',N'varchar(64)',64,0,NULL,NULL,0),
(3,5,N'CorrelationId',N'uniqueidentifier',16,0,NULL,NULL,0),
(3,6,N'OperationAtUtc',N'datetimeoffset(7)',10,7,NULL,NULL,0),
(3,7,N'NewRowVersion',N'binary(8)',8,0,NULL,NULL,0),
(3,8,N'AuditId',N'bigint',8,0,NULL,NULL,0),
(4,1,N'ResultCode',N'int',4,0,NULL,NULL,0),
(4,2,N'ResultName',N'varchar(30)',30,0,NULL,NULL,0),
(4,3,N'ClientId',N'varchar(64)',64,0,NULL,NULL,0),
(4,4,N'KeyId',N'varchar(64)',64,0,NULL,NULL,0),
(4,5,N'CorrelationId',N'uniqueidentifier',16,0,NULL,NULL,0),
(4,6,N'OperationAtUtc',N'datetimeoffset(7)',10,7,NULL,NULL,0),
(4,7,N'NewRowVersion',N'binary(8)',8,0,NULL,NULL,0),
(4,8,N'AuditId',N'bigint',8,0,NULL,NULL,0),
(5,1,N'ResultCode',N'int',4,0,NULL,NULL,0),
(5,2,N'ResultName',N'varchar(30)',30,0,NULL,NULL,0),
(5,3,N'ClientId',N'varchar(64)',64,0,NULL,NULL,0),
(5,4,N'KeyId',N'varchar(64)',64,0,NULL,NULL,0),
(5,5,N'CorrelationId',N'uniqueidentifier',16,0,NULL,NULL,0),
(5,6,N'OperationAtUtc',N'datetimeoffset(7)',10,7,NULL,NULL,0),
(5,7,N'NewRowVersion',N'binary(8)',8,0,NULL,NULL,0),
(5,8,N'AuditId',N'bigint',8,0,NULL,NULL,0),
(6,1,N'ResultCode',N'int',4,0,NULL,NULL,0),
(6,2,N'ResultName',N'varchar(30)',30,0,NULL,NULL,0),
(6,3,N'ClientId',N'varchar(64)',64,0,NULL,NULL,0),
(6,4,N'KeyId',N'varchar(64)',64,0,NULL,NULL,0),
(6,5,N'CorrelationId',N'uniqueidentifier',16,0,NULL,NULL,0),
(6,6,N'OperationAtUtc',N'datetimeoffset(7)',10,7,NULL,NULL,0),
(6,7,N'NewRowVersion',N'binary(8)',8,0,NULL,NULL,0),
(6,8,N'AuditId',N'bigint',8,0,NULL,NULL,0),
(7,1,N'ResultCode',N'int',4,0,NULL,NULL,0),
(7,2,N'ResultName',N'varchar(30)',30,0,NULL,NULL,0),
(7,3,N'ClientId',N'varchar(64)',64,0,NULL,NULL,0),
(7,4,N'KeyId',N'varchar(64)',64,0,NULL,NULL,0),
(7,5,N'CorrelationId',N'uniqueidentifier',16,0,NULL,NULL,0),
(7,6,N'OperationAtUtc',N'datetimeoffset(7)',10,7,NULL,NULL,0),
(7,7,N'NewRowVersion',N'binary(8)',8,0,NULL,NULL,0),
(7,8,N'AuditId',N'bigint',8,0,NULL,NULL,0),
(8,1,N'ResultCode',N'int',4,0,NULL,NULL,0),
(8,2,N'ResultName',N'varchar(30)',30,0,NULL,NULL,0),
(8,3,N'ClientId',N'varchar(64)',64,0,NULL,NULL,0),
(8,4,N'KeyId',N'varchar(64)',64,0,NULL,NULL,0),
(8,5,N'CorrelationId',N'uniqueidentifier',16,0,NULL,NULL,0),
(8,6,N'OperationAtUtc',N'datetimeoffset(7)',10,7,NULL,NULL,0),
(8,7,N'NewRowVersion',N'binary(8)',8,0,NULL,NULL,0),
(8,8,N'AuditId',N'bigint',8,0,NULL,NULL,0),
(9,1,N'ResultCode',N'int',4,0,NULL,NULL,0),
(9,2,N'ResultName',N'varchar(30)',30,0,NULL,NULL,0),
(9,3,N'ClientId',N'varchar(64)',64,0,NULL,NULL,0),
(9,4,N'KeyId',N'varchar(64)',64,0,NULL,NULL,0),
(9,5,N'CorrelationId',N'uniqueidentifier',16,0,NULL,NULL,0),
(9,6,N'OperationAtUtc',N'datetimeoffset(7)',10,7,NULL,NULL,0),
(9,7,N'NewRowVersion',N'binary(8)',8,0,NULL,NULL,0),
(9,8,N'AuditId',N'bigint',8,0,NULL,NULL,0),
(10,1,N'ResultCode',N'int',4,0,NULL,NULL,0),
(10,2,N'ResultName',N'varchar(30)',30,0,NULL,NULL,0),
(10,3,N'ClientId',N'varchar(64)',64,0,NULL,NULL,0),
(10,4,N'KeyId',N'varchar(64)',64,0,NULL,NULL,0),
(10,5,N'CorrelationId',N'uniqueidentifier',16,0,NULL,NULL,0),
(10,6,N'OperationAtUtc',N'datetimeoffset(7)',10,7,NULL,NULL,0),
(10,7,N'NewRowVersion',N'binary(8)',8,0,NULL,NULL,0),
(10,8,N'AuditId',N'bigint',8,0,NULL,NULL,0),
(11,1,N'ResultCode',N'int',4,0,NULL,NULL,0),
(11,2,N'ResultName',N'varchar(30)',30,0,NULL,NULL,0),
(11,3,N'ClientId',N'varchar(64)',64,0,NULL,NULL,0),
(11,4,N'KeyId',N'varchar(64)',64,0,NULL,NULL,0),
(11,5,N'CorrelationId',N'uniqueidentifier',16,0,NULL,NULL,0),
(11,6,N'OperationAtUtc',N'datetimeoffset(7)',10,7,NULL,NULL,0),
(11,7,N'NewRowVersion',N'binary(8)',8,0,NULL,NULL,0),
(11,8,N'AuditId',N'bigint',8,0,NULL,NULL,0),
(12,1,N'ResultCode',N'int',4,0,NULL,NULL,0),
(12,2,N'ResultName',N'varchar(30)',30,0,NULL,NULL,0),
(12,3,N'ClientId',N'varchar(64)',64,0,NULL,NULL,0),
(12,4,N'KeyId',N'varchar(64)',64,0,NULL,NULL,0),
(12,5,N'CorrelationId',N'uniqueidentifier',16,0,NULL,NULL,0),
(12,6,N'OperationAtUtc',N'datetimeoffset(7)',10,7,NULL,NULL,0),
(12,7,N'NewRowVersion',N'binary(8)',8,0,NULL,NULL,0),
(12,8,N'AuditId',N'bigint',8,0,NULL,NULL,0),
(13,1,N'KeyId',N'varchar(64)',64,0,0,N'Latin1_General_100_BIN2',1),
(13,2,N'ClientId',N'varchar(64)',64,0,0,N'Latin1_General_100_BIN2',1),
(13,3,N'SecretHash',N'varbinary(32)',32,0,0,NULL,1),
(13,4,N'ActivatedAtUtc',N'datetimeoffset(7)',10,7,0,NULL,1),
(13,5,N'ExpiresAtUtc',N'datetimeoffset(7)',10,7,0,NULL,1),
(13,6,N'EvaluatedAtUtc',N'datetimeoffset(7)',10,7,0,NULL,1),
(13,7,N'RowVersion',N'binary(8)',8,0,0,NULL,1),
(14,1,N'ClientId',N'varchar(64)',64,0,0,N'Latin1_General_100_BIN2',1),
(14,2,N'ClientDisplayName',N'nvarchar(200)',400,0,0,N'Latin1_General_100_CS_AS_WS',1),
(14,3,N'ClientEnabled',N'bit',1,0,0,NULL,1),
(14,4,N'KeyId',N'varchar(64)',64,0,0,N'Latin1_General_100_BIN2',1),
(14,5,N'Description',N'nvarchar(500)',1000,0,1,N'Latin1_General_100_CS_AS_WS',1),
(14,6,N'CredentialEnabled',N'bit',1,0,0,NULL,1),
(14,7,N'CredentialStatus',N'varchar(16)',16,0,0,N'Latin1_General_100_CS_AS_WS',1),
(14,8,N'CreatedAtUtc',N'datetimeoffset(7)',10,7,0,NULL,1),
(14,9,N'ActivatedAtUtc',N'datetimeoffset(7)',10,7,1,NULL,1),
(14,10,N'ExpiresAtUtc',N'datetimeoffset(7)',10,7,0,NULL,1),
(14,11,N'EvaluatedAtUtc',N'datetimeoffset(7)',10,7,0,NULL,1),
(14,12,N'HorizonEndUtc',N'datetimeoffset(7)',10,7,0,NULL,1),
(14,13,N'RemainingSeconds',N'bigint',8,0,0,NULL,1),
(14,14,N'ReplacesKeyId',N'varchar(64)',64,0,1,N'Latin1_General_100_BIN2',1),
(14,15,N'PermissionCount',N'int',4,0,0,NULL,1),
(14,16,N'IsAuthenticationEligible',N'bit',1,0,0,NULL,1),
(14,17,N'RowVersion',N'binary(8)',8,0,0,NULL,1);
DECLARE @OR TABLE(SP int, Pos int NULL, ExpectedName sysname NULL, ActualName sysname NULL, ExpectedType nvarchar(256) NULL, ActualType nvarchar(256) NULL, ActualBytes int NULL, ActualScale int NULL, ActualNullable bit NULL, ActualCollation sysname NULL, ErrorNumber int NULL, ErrorMessage nvarchar(max) NULL, Result varchar(4));
;WITH A AS(SELECT p.SP,d.* FROM @P p CROSS APPLY sys.dm_exec_describe_first_result_set_for_object(p.ObjectId,0) d WHERE p.ObjectId IS NOT NULL)
INSERT @OR SELECT COALESCE(e.SP,a.SP),COALESCE(e.Pos,a.column_ordinal),e.Col,a.name,e.Typ,a.system_type_name,a.max_length,a.scale,a.is_nullable,a.collation_name,a.error_number,a.error_message,
 CASE WHEN e.Col COLLATE Latin1_General_100_BIN2=a.name COLLATE Latin1_General_100_BIN2 AND e.Typ COLLATE Latin1_General_100_BIN2=a.system_type_name COLLATE Latin1_General_100_BIN2 AND e.Bytes=a.max_length AND e.Scale=a.scale AND (e.Nullable IS NULL OR e.Nullable=a.is_nullable) AND a.is_hidden=0 AND a.error_number IS NULL AND (e.CheckCollation=0 OR (e.CollationName IS NULL AND a.collation_name IS NULL) OR e.CollationName COLLATE Latin1_General_100_BIN2=a.collation_name COLLATE Latin1_General_100_BIN2) THEN 'PASS' ELSE 'FAIL' END
FROM @ExpectedOut e FULL JOIN A a ON a.SP=e.SP AND a.column_ordinal=e.Pos;
DECLARE @ExpectedColumns TABLE(Tbl sysname, Col sysname, Typ int, Bytes int, Scale int, Nullable bit, IsIdentity bit, CollationName sysname NULL);
INSERT @ExpectedColumns VALUES
(N'ApiClient',N'ClientId',167,64,0,0,0,N'Latin1_General_100_BIN2'),
(N'ApiClient',N'DisplayName',231,400,0,0,0,N'Latin1_General_100_CS_AS_WS'),
(N'ApiClient',N'Description',231,2000,0,1,0,N'Latin1_General_100_CS_AS_WS'),
(N'ApiClient',N'Enabled',104,1,0,0,0,NULL),
(N'ApiClient',N'CreatedAtUtc',43,10,7,0,0,NULL),
(N'ApiClient',N'CreatedBy',231,512,0,0,0,N'Latin1_General_100_CS_AS_WS'),
(N'ApiClient',N'ModifiedAtUtc',43,10,7,1,0,NULL),
(N'ApiClient',N'ModifiedBy',231,512,0,1,0,N'Latin1_General_100_CS_AS_WS'),
(N'ApiClient',N'RowVersion',189,8,0,0,0,NULL),
(N'ApiKeyCredential',N'KeyId',167,64,0,0,0,N'Latin1_General_100_BIN2'),
(N'ApiKeyCredential',N'ClientId',167,64,0,0,0,N'Latin1_General_100_BIN2'),
(N'ApiKeyCredential',N'SecretHash',165,32,0,0,0,NULL),
(N'ApiKeyCredential',N'Description',231,1000,0,1,0,N'Latin1_General_100_CS_AS_WS'),
(N'ApiKeyCredential',N'Enabled',104,1,0,0,0,NULL),
(N'ApiKeyCredential',N'CreatedAtUtc',43,10,7,0,0,NULL),
(N'ApiKeyCredential',N'CreatedBy',231,512,0,0,0,N'Latin1_General_100_CS_AS_WS'),
(N'ApiKeyCredential',N'ActivatedAtUtc',43,10,7,1,0,NULL),
(N'ApiKeyCredential',N'ExpiresAtUtc',43,10,7,0,0,NULL),
(N'ApiKeyCredential',N'RevokedAtUtc',43,10,7,1,0,NULL),
(N'ApiKeyCredential',N'RevokedBy',231,512,0,1,0,N'Latin1_General_100_CS_AS_WS'),
(N'ApiKeyCredential',N'RevocationReason',231,1000,0,1,0,N'Latin1_General_100_CS_AS_WS'),
(N'ApiKeyCredential',N'ReplacesKeyId',167,64,0,1,0,N'Latin1_General_100_BIN2'),
(N'ApiKeyCredential',N'ModifiedAtUtc',43,10,7,1,0,NULL),
(N'ApiKeyCredential',N'ModifiedBy',231,512,0,1,0,N'Latin1_General_100_CS_AS_WS'),
(N'ApiKeyCredential',N'RowVersion',189,8,0,0,0,NULL),
(N'Permission',N'PermissionCode',167,64,0,0,0,N'Latin1_General_100_BIN2'),
(N'Permission',N'DisplayName',231,400,0,0,0,N'Latin1_General_100_CS_AS_WS'),
(N'Permission',N'Description',231,1000,0,1,0,N'Latin1_General_100_CS_AS_WS'),
(N'ApiKeyPermission',N'KeyId',167,64,0,0,0,N'Latin1_General_100_BIN2'),
(N'ApiKeyPermission',N'PermissionCode',167,64,0,0,0,N'Latin1_General_100_BIN2'),
(N'ApiKeyPermission',N'AssignedAtUtc',43,10,7,0,0,NULL),
(N'ApiKeyPermission',N'AssignedBy',231,512,0,0,0,N'Latin1_General_100_CS_AS_WS'),
(N'ApiKeyAuditLog',N'AuditId',127,8,0,0,1,NULL),
(N'ApiKeyAuditLog',N'ClientId',167,64,0,0,0,N'Latin1_General_100_BIN2'),
(N'ApiKeyAuditLog',N'KeyId',167,64,0,1,0,N'Latin1_General_100_BIN2'),
(N'ApiKeyAuditLog',N'EventType',167,40,0,0,0,N'Latin1_General_100_BIN2'),
(N'ApiKeyAuditLog',N'EventAtUtc',43,10,7,0,0,NULL),
(N'ApiKeyAuditLog',N'PerformedBy',231,512,0,0,0,N'Latin1_General_100_CS_AS_WS'),
(N'ApiKeyAuditLog',N'CorrelationId',36,16,0,0,0,NULL),
(N'ApiKeyAuditLog',N'EventDetails',231,-1,0,1,0,N'Latin1_General_100_CS_AS_WS');
DECLARE @Checks TABLE(CheckName varchar(80), Expected int, Actual int, Result varchar(4) NULL);
INSERT @Checks(CheckName,Expected,Actual) VALUES
 ('SQL major version',14,CONVERT(int,SERVERPROPERTY('ProductMajorVersion'))),
 ('Compatibility',140,(SELECT compatibility_level FROM sys.databases WHERE database_id=DB_ID())),
 ('RCSI',0,(SELECT CONVERT(int,is_read_committed_snapshot_on) FROM sys.databases WHERE database_id=DB_ID())),
 ('SchemaId historical',18,@SchemaId),
 ('Database collation',1,CASE WHEN @DbCollation COLLATE Latin1_General_100_BIN2=N'Latin1_General_100_CS_AS_WS' THEN 1 ELSE 0 END),
 ('Schema owner dbo',1,(SELECT CASE WHEN principal_id=DATABASE_PRINCIPAL_ID(N'dbo') THEN 1 ELSE 0 END FROM sys.schemas WHERE schema_id=@SchemaId)),
 ('Procedures count',14,(SELECT COUNT(*) FROM sys.procedures WHERE schema_id=@SchemaId)),
 ('Top level user objects',20,(SELECT COUNT(*) FROM sys.objects WHERE schema_id=@SchemaId AND parent_object_id=0 AND is_ms_shipped=0)),
 ('Tables count',5,(SELECT COUNT(*) FROM sys.tables WHERE schema_id=@SchemaId)),
 ('Columns count',40,(SELECT COUNT(*) FROM sys.columns c JOIN sys.tables t ON t.object_id=c.object_id WHERE t.schema_id=@SchemaId)),
 ('Column metadata matches',40,(SELECT COUNT(*) FROM @ExpectedColumns e JOIN sys.columns c ON c.object_id=OBJECT_ID(N'claster_security.'+e.Tbl,N'U') AND c.name COLLATE Latin1_General_100_BIN2=e.Col COLLATE Latin1_General_100_BIN2 WHERE c.system_type_id=e.Typ AND c.user_type_id=e.Typ AND c.max_length=e.Bytes AND c.scale=e.Scale AND c.is_nullable=e.Nullable AND c.is_identity=e.IsIdentity AND c.is_computed=0 AND ((c.collation_name IS NULL AND e.CollationName IS NULL) OR c.collation_name COLLATE Latin1_General_100_BIN2=e.CollationName COLLATE Latin1_General_100_BIN2))),
 ('Function source and options',1,(SELECT COUNT(*) FROM sys.sql_modules WHERE object_id=OBJECT_ID(N'claster_security.fn_IsApiIdentifier',N'FN') AND HASHBYTES('SHA2_256',REPLACE(definition,NCHAR(13),N''))=0x9FB190A3AB7C76B0A6A5F41952194CB341581C942FF7191CEDAA3EE521D67B4B AND is_schema_bound=1 AND uses_ansi_nulls=1 AND uses_quoted_identifier=1 AND execute_as_principal_id IS NULL)),
 ('DDL revision and source commit',2,(SELECT COUNT(*) FROM sys.extended_properties WHERE class=3 AND major_id=@SchemaId AND minor_id=0 AND ((name=N'CLASTER_DDL_Revision' AND CONVERT(nvarchar(30),value)=N'1.0') OR (name=N'CLASTER_SourceCommit' AND CONVERT(nvarchar(40),value)=N'f5ce9d329c0c5fdeba3b2c153cf655f2a242b4a8')))),
 ('DDL extended properties expected names',49,(SELECT COUNT(*) FROM sys.extended_properties ep WHERE (class=3 AND major_id=@SchemaId AND name IN(N'MS_Description',N'CLASTER_DDL_Revision',N'CLASTER_SourceCommit')) OR (class=1 AND name=N'MS_Description' AND major_id IN(SELECT object_id FROM sys.objects WHERE schema_id=@SchemaId AND type IN('U','FN'))))),
 ('Active table triggers',0,(SELECT COUNT(*) FROM sys.triggers tr JOIN sys.tables t ON t.object_id=tr.parent_id WHERE t.schema_id=@SchemaId AND tr.is_disabled=0)),
 ('Check constraints count',30,(SELECT COUNT(*) FROM sys.check_constraints WHERE schema_id=@SchemaId)),
 ('Foreign keys count',6,(SELECT COUNT(*) FROM sys.foreign_keys WHERE schema_id=@SchemaId)),
 ('Default constraints count',6,(SELECT COUNT(*) FROM sys.default_constraints WHERE schema_id=@SchemaId)),
 ('PK count',5,(SELECT COUNT(*) FROM sys.key_constraints WHERE schema_id=@SchemaId AND type='PK')),
 ('UQ count',2,(SELECT COUNT(*) FROM sys.key_constraints WHERE schema_id=@SchemaId AND type='UQ')),
 ('Index count',14,(SELECT COUNT(*) FROM sys.indexes i JOIN sys.tables t ON t.object_id=i.object_id WHERE t.schema_id=@SchemaId AND i.index_id>0)),
 ('Audit identity seed/increment',1,(SELECT COUNT(*) FROM sys.identity_columns WHERE object_id=OBJECT_ID(N'claster_security.ApiKeyAuditLog',N'U') AND name=N'AuditId' AND CONVERT(bigint,seed_value)=1 AND CONVERT(bigint,increment_value)=1));
DECLARE @Ck TABLE(Tbl sysname, Name sysname);
INSERT @Ck VALUES
(N'ApiClient',N'CK_ApiClient_ClientId'),
(N'ApiClient',N'CK_ApiClient_DisplayName'),
(N'ApiClient',N'CK_ApiClient_CreatedBy'),
(N'ApiClient',N'CK_ApiClient_CreatedAtUtc'),
(N'ApiClient',N'CK_ApiClient_Modification'),
(N'ApiKeyCredential',N'CK_ApiKeyCredential_KeyId'),
(N'ApiKeyCredential',N'CK_ApiKeyCredential_ClientId'),
(N'ApiKeyCredential',N'CK_ApiKeyCredential_SecretHash_Length'),
(N'ApiKeyCredential',N'CK_ApiKeyCredential_CreatedBy'),
(N'ApiKeyCredential',N'CK_ApiKeyCredential_CreatedAtUtc'),
(N'ApiKeyCredential',N'CK_ApiKeyCredential_Expiry'),
(N'ApiKeyCredential',N'CK_ApiKeyCredential_Activation'),
(N'ApiKeyCredential',N'CK_ApiKeyCredential_EnabledRequiresActivation'),
(N'ApiKeyCredential',N'CK_ApiKeyCredential_Revocation'),
(N'ApiKeyCredential',N'CK_ApiKeyCredential_Replaces'),
(N'ApiKeyCredential',N'CK_ApiKeyCredential_Modification'),
(N'Permission',N'CK_Permission_Code'),
(N'Permission',N'CK_Permission_DisplayName'),
(N'ApiKeyPermission',N'CK_ApiKeyPermission_KeyId'),
(N'ApiKeyPermission',N'CK_ApiKeyPermission_PermissionCode'),
(N'ApiKeyPermission',N'CK_ApiKeyPermission_AssignedAtUtc'),
(N'ApiKeyPermission',N'CK_ApiKeyPermission_AssignedBy'),
(N'ApiKeyAuditLog',N'CK_ApiKeyAuditLog_ClientId'),
(N'ApiKeyAuditLog',N'CK_ApiKeyAuditLog_KeyId'),
(N'ApiKeyAuditLog',N'CK_ApiKeyAuditLog_EventType'),
(N'ApiKeyAuditLog',N'CK_ApiKeyAuditLog_EventScope'),
(N'ApiKeyAuditLog',N'CK_ApiKeyAuditLog_EventAtUtc'),
(N'ApiKeyAuditLog',N'CK_ApiKeyAuditLog_PerformedBy'),
(N'ApiKeyAuditLog',N'CK_ApiKeyAuditLog_CorrelationId'),
(N'ApiKeyAuditLog',N'CK_ApiKeyAuditLog_EventDetails');
INSERT @Checks(CheckName,Expected,Actual)
SELECT 'Named trusted CHECK constraints',30,COUNT(*) FROM @Ck e JOIN sys.check_constraints c ON c.parent_object_id=OBJECT_ID(N'claster_security.'+e.Tbl,N'U') AND c.name COLLATE Latin1_General_100_BIN2=e.Name COLLATE Latin1_General_100_BIN2 WHERE c.is_disabled=0 AND c.is_not_trusted=0 AND c.is_not_for_replication=0;
DECLARE @FK TABLE(Tbl sysname, Name sysname, Pos int, Col sysname, RefTbl sysname, RefCol sysname);
INSERT @FK VALUES
(N'ApiKeyCredential',N'FK_ApiKeyCredential_ApiClient',1,N'ClientId',N'ApiClient',N'ClientId'),
(N'ApiKeyCredential',N'FK_ApiKeyCredential_Replaces',1,N'ClientId',N'ApiKeyCredential',N'ClientId'),
(N'ApiKeyCredential',N'FK_ApiKeyCredential_Replaces',2,N'ReplacesKeyId',N'ApiKeyCredential',N'KeyId'),
(N'ApiKeyPermission',N'FK_ApiKeyPermission_ApiKeyCredential',1,N'KeyId',N'ApiKeyCredential',N'KeyId'),
(N'ApiKeyPermission',N'FK_ApiKeyPermission_Permission',1,N'PermissionCode',N'Permission',N'PermissionCode'),
(N'ApiKeyAuditLog',N'FK_ApiKeyAuditLog_ApiClient',1,N'ClientId',N'ApiClient',N'ClientId'),
(N'ApiKeyAuditLog',N'FK_ApiKeyAuditLog_ApiKeyCredential',1,N'ClientId',N'ApiKeyCredential',N'ClientId'),
(N'ApiKeyAuditLog',N'FK_ApiKeyAuditLog_ApiKeyCredential',2,N'KeyId',N'ApiKeyCredential',N'KeyId');
INSERT @Checks(CheckName,Expected,Actual)
SELECT 'Trusted FK column mappings',8,COUNT(*) FROM @FK e JOIN sys.foreign_keys f ON f.parent_object_id=OBJECT_ID(N'claster_security.'+e.Tbl,N'U') AND f.name COLLATE Latin1_General_100_BIN2=e.Name COLLATE Latin1_General_100_BIN2 AND f.referenced_object_id=OBJECT_ID(N'claster_security.'+e.RefTbl,N'U') JOIN sys.foreign_key_columns fc ON fc.constraint_object_id=f.object_id AND fc.constraint_column_id=e.Pos JOIN sys.columns c ON c.object_id=fc.parent_object_id AND c.column_id=fc.parent_column_id JOIN sys.columns rc ON rc.object_id=fc.referenced_object_id AND rc.column_id=fc.referenced_column_id WHERE c.name COLLATE Latin1_General_100_BIN2=e.Col COLLATE Latin1_General_100_BIN2 AND rc.name COLLATE Latin1_General_100_BIN2=e.RefCol COLLATE Latin1_General_100_BIN2 AND f.is_disabled=0 AND f.is_not_trusted=0 AND f.is_not_for_replication=0 AND f.delete_referential_action=0 AND f.update_referential_action=0;
INSERT @Checks(CheckName,Expected,Actual) SELECT 'FK mapping count',8,COUNT(*) FROM sys.foreign_key_columns fc JOIN sys.foreign_keys f ON f.object_id=fc.constraint_object_id WHERE f.schema_id=@SchemaId;
DECLARE @DF TABLE(Tbl sysname, Name sysname, Col sysname);
INSERT @DF VALUES
(N'ApiClient',N'DF_ApiClient_Enabled',N'Enabled'),
(N'ApiClient',N'DF_ApiClient_CreatedAtUtc',N'CreatedAtUtc'),
(N'ApiKeyCredential',N'DF_ApiKeyCredential_Enabled',N'Enabled'),
(N'ApiKeyCredential',N'DF_ApiKeyCredential_CreatedAtUtc',N'CreatedAtUtc'),
(N'ApiKeyPermission',N'DF_ApiKeyPermission_AssignedAtUtc',N'AssignedAtUtc'),
(N'ApiKeyAuditLog',N'DF_ApiKeyAuditLog_EventAtUtc',N'EventAtUtc');
INSERT @Checks(CheckName,Expected,Actual) SELECT 'Default names and columns',6,COUNT(*) FROM @DF e JOIN sys.default_constraints d ON d.parent_object_id=OBJECT_ID(N'claster_security.'+e.Tbl,N'U') AND d.name COLLATE Latin1_General_100_BIN2=e.Name COLLATE Latin1_General_100_BIN2 JOIN sys.columns c ON c.object_id=d.parent_object_id AND c.column_id=d.parent_column_id AND c.name COLLATE Latin1_General_100_BIN2=e.Col COLLATE Latin1_General_100_BIN2;
DECLARE @IX TABLE(Tbl sysname, Name sysname, Typ int, UniqueFlag bit, PK bit, UQ bit);
INSERT @IX VALUES
(N'ApiClient',N'PK_ApiClient',1,1,1,0),
(N'ApiKeyCredential',N'PK_ApiKeyCredential',1,1,1,0),
(N'ApiKeyCredential',N'UQ_ApiKeyCredential_SecretHash',2,1,0,1),
(N'ApiKeyCredential',N'UQ_ApiKeyCredential_ClientId_KeyId',2,1,0,1),
(N'Permission',N'PK_Permission',1,1,1,0),
(N'ApiKeyPermission',N'PK_ApiKeyPermission',1,1,1,0),
(N'ApiKeyAuditLog',N'PK_ApiKeyAuditLog',1,1,1,0),
(N'ApiKeyCredential',N'IX_ApiKeyCredential_ClientId_ExpiresAtUtc',2,0,0,0),
(N'ApiKeyCredential',N'IX_ApiKeyCredential_ExpiresAtUtc',2,0,0,0),
(N'ApiKeyCredential',N'IX_ApiKeyCredential_ClientId_ReplacesKeyId',2,0,0,0),
(N'ApiKeyPermission',N'IX_ApiKeyPermission_PermissionCode_KeyId',2,0,0,0),
(N'ApiKeyAuditLog',N'IX_ApiKeyAuditLog_ClientId_EventAtUtc',2,0,0,0),
(N'ApiKeyAuditLog',N'IX_ApiKeyAuditLog_KeyId_EventAtUtc',2,0,0,0),
(N'ApiKeyAuditLog',N'IX_ApiKeyAuditLog_CorrelationId',2,0,0,0);
INSERT @Checks(CheckName,Expected,Actual) SELECT 'Index attributes',14,COUNT(*) FROM @IX e JOIN sys.indexes i ON i.object_id=OBJECT_ID(N'claster_security.'+e.Tbl,N'U') AND i.name COLLATE Latin1_General_100_BIN2=e.Name COLLATE Latin1_General_100_BIN2 WHERE i.type=e.Typ AND i.is_unique=e.UniqueFlag AND i.is_primary_key=e.PK AND i.is_unique_constraint=e.UQ AND i.is_disabled=0 AND i.is_hypothetical=0 AND i.has_filter=0 AND i.ignore_dup_key=0;
DECLARE @IC TABLE(Tbl sysname, Idx sysname, Col sysname, Pos int, Included bit);
INSERT @IC VALUES
(N'ApiClient',N'PK_ApiClient',N'ClientId',1,0),
(N'ApiKeyCredential',N'PK_ApiKeyCredential',N'KeyId',1,0),
(N'ApiKeyCredential',N'UQ_ApiKeyCredential_SecretHash',N'SecretHash',1,0),
(N'ApiKeyCredential',N'UQ_ApiKeyCredential_ClientId_KeyId',N'ClientId',1,0),
(N'ApiKeyCredential',N'UQ_ApiKeyCredential_ClientId_KeyId',N'KeyId',2,0),
(N'Permission',N'PK_Permission',N'PermissionCode',1,0),
(N'ApiKeyPermission',N'PK_ApiKeyPermission',N'KeyId',1,0),
(N'ApiKeyPermission',N'PK_ApiKeyPermission',N'PermissionCode',2,0),
(N'ApiKeyAuditLog',N'PK_ApiKeyAuditLog',N'AuditId',1,0),
(N'ApiKeyCredential',N'IX_ApiKeyCredential_ClientId_ExpiresAtUtc',N'ClientId',1,0),
(N'ApiKeyCredential',N'IX_ApiKeyCredential_ClientId_ExpiresAtUtc',N'ExpiresAtUtc',2,0),
(N'ApiKeyCredential',N'IX_ApiKeyCredential_ExpiresAtUtc',N'ExpiresAtUtc',1,0),
(N'ApiKeyCredential',N'IX_ApiKeyCredential_ExpiresAtUtc',N'ClientId',0,1),
(N'ApiKeyCredential',N'IX_ApiKeyCredential_ExpiresAtUtc',N'Enabled',0,1),
(N'ApiKeyCredential',N'IX_ApiKeyCredential_ExpiresAtUtc',N'ActivatedAtUtc',0,1),
(N'ApiKeyCredential',N'IX_ApiKeyCredential_ExpiresAtUtc',N'RevokedAtUtc',0,1),
(N'ApiKeyCredential',N'IX_ApiKeyCredential_ClientId_ReplacesKeyId',N'ClientId',1,0),
(N'ApiKeyCredential',N'IX_ApiKeyCredential_ClientId_ReplacesKeyId',N'ReplacesKeyId',2,0),
(N'ApiKeyPermission',N'IX_ApiKeyPermission_PermissionCode_KeyId',N'PermissionCode',1,0),
(N'ApiKeyPermission',N'IX_ApiKeyPermission_PermissionCode_KeyId',N'KeyId',2,0),
(N'ApiKeyAuditLog',N'IX_ApiKeyAuditLog_ClientId_EventAtUtc',N'ClientId',1,0),
(N'ApiKeyAuditLog',N'IX_ApiKeyAuditLog_ClientId_EventAtUtc',N'EventAtUtc',2,0),
(N'ApiKeyAuditLog',N'IX_ApiKeyAuditLog_KeyId_EventAtUtc',N'KeyId',1,0),
(N'ApiKeyAuditLog',N'IX_ApiKeyAuditLog_KeyId_EventAtUtc',N'EventAtUtc',2,0),
(N'ApiKeyAuditLog',N'IX_ApiKeyAuditLog_CorrelationId',N'CorrelationId',1,0);
INSERT @Checks(CheckName,Expected,Actual) SELECT 'Index key/include mappings',25,COUNT(*) FROM @IC e JOIN sys.indexes i ON i.object_id=OBJECT_ID(N'claster_security.'+e.Tbl,N'U') AND i.name COLLATE Latin1_General_100_BIN2=e.Idx COLLATE Latin1_General_100_BIN2 JOIN sys.index_columns ic ON ic.object_id=i.object_id AND ic.index_id=i.index_id JOIN sys.columns c ON c.object_id=ic.object_id AND c.column_id=ic.column_id AND c.name COLLATE Latin1_General_100_BIN2=e.Col COLLATE Latin1_General_100_BIN2 WHERE ic.key_ordinal=e.Pos AND ic.is_included_column=e.Included AND ic.is_descending_key=0;
INSERT @Checks(CheckName,Expected,Actual) SELECT 'Explicit index columns count',25,COUNT(*) FROM sys.index_columns ic JOIN sys.tables t ON t.object_id=ic.object_id WHERE t.schema_id=@SchemaId AND (ic.key_ordinal>0 OR ic.is_included_column=1);
-- Confronto delle dipendenze esplicite a livello oggetto. Nessuna risoluzione dinamica.
DECLARE @Dep TABLE(SP int, Name sysname);
INSERT @Dep VALUES
(1,N'ApiClient'),
(1,N'ApiKeyAuditLog'),
(1,N'fn_IsApiIdentifier'),
(2,N'ApiClient'),
(2,N'ApiKeyAuditLog'),
(2,N'fn_IsApiIdentifier'),
(3,N'ApiClient'),
(3,N'ApiKeyAuditLog'),
(3,N'fn_IsApiIdentifier'),
(4,N'ApiClient'),
(4,N'ApiKeyAuditLog'),
(4,N'ApiKeyCredential'),
(4,N'fn_IsApiIdentifier'),
(5,N'ApiClient'),
(5,N'ApiKeyAuditLog'),
(5,N'ApiKeyCredential'),
(5,N'ApiKeyPermission'),
(5,N'Permission'),
(5,N'fn_IsApiIdentifier'),
(6,N'ApiClient'),
(6,N'ApiKeyAuditLog'),
(6,N'ApiKeyCredential'),
(6,N'ApiKeyPermission'),
(6,N'Permission'),
(6,N'fn_IsApiIdentifier'),
(7,N'ApiClient'),
(7,N'ApiKeyAuditLog'),
(7,N'ApiKeyCredential'),
(7,N'ApiKeyPermission'),
(7,N'Permission'),
(7,N'fn_IsApiIdentifier'),
(8,N'ApiClient'),
(8,N'ApiKeyAuditLog'),
(8,N'ApiKeyCredential'),
(8,N'fn_IsApiIdentifier'),
(9,N'ApiClient'),
(9,N'ApiKeyAuditLog'),
(9,N'ApiKeyCredential'),
(9,N'ApiKeyPermission'),
(9,N'Permission'),
(9,N'fn_IsApiIdentifier'),
(10,N'ApiClient'),
(10,N'ApiKeyAuditLog'),
(10,N'ApiKeyCredential'),
(10,N'fn_IsApiIdentifier'),
(11,N'ApiClient'),
(11,N'ApiKeyAuditLog'),
(11,N'ApiKeyCredential'),
(11,N'fn_IsApiIdentifier'),
(12,N'ApiClient'),
(12,N'ApiKeyAuditLog'),
(12,N'ApiKeyCredential'),
(12,N'fn_IsApiIdentifier'),
(13,N'ApiClient'),
(13,N'ApiKeyCredential'),
(13,N'ApiKeyPermission'),
(13,N'Permission'),
(13,N'fn_IsApiIdentifier'),
(14,N'ApiClient'),
(14,N'ApiKeyCredential'),
(14,N'ApiKeyPermission'),
(14,N'Permission'),
(14,N'fn_IsApiIdentifier');
DECLARE @DepActual TABLE(SP int, RefId int NULL, RefName sysname NULL, RefSchema sysname NULL, RefDb sysname NULL, RefServer sysname NULL);
INSERT @DepActual SELECT DISTINCT p.SP,d.referenced_id,d.referenced_entity_name,d.referenced_schema_name,d.referenced_database_name,d.referenced_server_name FROM @P p JOIN sys.sql_expression_dependencies d ON d.referencing_id=p.ObjectId WHERE d.referenced_class=1;
DECLARE @DepResult TABLE(SP int, ExpectedName sysname NULL, ActualName sysname NULL, RefId int NULL, Result varchar(4));
INSERT @DepResult SELECT COALESCE(e.SP,a.SP),e.Name,a.RefName,a.RefId,CASE WHEN e.SP IS NOT NULL AND a.RefId=OBJECT_ID(N'claster_security.'+e.Name) AND a.RefDb IS NULL AND a.RefServer IS NULL THEN 'PASS' ELSE 'FAIL' END FROM @Dep e FULL JOIN @DepActual a ON a.SP=e.SP AND a.RefName COLLATE Latin1_General_100_BIN2=e.Name COLLATE Latin1_General_100_BIN2 AND a.RefSchema COLLATE Latin1_General_100_BIN2=N'claster_security' AND a.RefDb IS NULL AND a.RefServer IS NULL;
INSERT @Checks(CheckName,Expected,Actual) VALUES ('Procedure dependency matches',63,(SELECT COUNT(*) FROM @DepResult WHERE Result='PASS')),('Procedure dependency discrepancies',0,(SELECT COUNT(*) FROM @DepResult WHERE Result='FAIL'));
-- Catalogo permessi: solo i quattro codici, nessuna lettura delle credenziali.
INSERT @Checks(CheckName,Expected,Actual) VALUES ('Permission rows',4,(SELECT COUNT(*) FROM claster_security.Permission)),('Known permission codes',4,(SELECT COUNT(*) FROM claster_security.Permission WHERE PermissionCode IN ('payload.read','payload.write','payload.status','payload.delete')));
DECLARE @TC int,@XS int,@IT int;
SET @TC=@@TRANCOUNT; SET @XS=XACT_STATE(); SET @IT=CASE WHEN (@@OPTIONS & 2)=2 THEN 1 ELSE 0 END;
INSERT @Checks(CheckName,Expected,Actual) VALUES ('Open transactions',0,@TC),('Transaction state',0,@XS),('Implicit transactions',0,@IT);
UPDATE @Checks SET Result=CASE WHEN Actual=Expected THEN 'PASS' ELSE 'FAIL' END;
-- RS1: moduli, contratti per procedura (14 righe).
SELECT p.*, (SELECT COUNT(*) FROM @PR a WHERE a.SP=p.SP AND a.Result='PASS') ParametersPass,
 (SELECT COUNT(*) FROM @PR a WHERE a.SP=p.SP) ParametersTotal,
 (SELECT COUNT(*) FROM @OR a WHERE a.SP=p.SP AND a.Result='PASS') FirstResultColumnsPass,
 (SELECT COUNT(*) FROM @OR a WHERE a.SP=p.SP) FirstResultColumnsTotal FROM @P p ORDER BY SP;
-- RS2: controlli strutturali DDL e dipendenze.
SELECT * FROM @Checks ORDER BY CheckName;
-- RS3: soli scostamenti (JSON, per non perdere eventuali griglie vuote).
SELECT (SELECT * FROM @PR WHERE Result='FAIL' FOR JSON PATH,INCLUDE_NULL_VALUES) ParameterFailures,
 (SELECT * FROM @OR WHERE Result='FAIL' FOR JSON PATH,INCLUDE_NULL_VALUES) FirstResultFailures,
 (SELECT * FROM @DepResult WHERE Result='FAIL' FOR JSON PATH,INCLUDE_NULL_VALUES) DependencyFailures;
-- RS4: inventario autorizzazioni esplicite, NON verifica dei privilegi effettivi.
-- Non emette GRANT/DENY e non esegue impersonation. Riconciliare in P05.
SELECT dp.name AS PrincipalName,dp.type_desc AS PrincipalType,perm.class_desc,perm.state_desc,perm.permission_name,
 CASE WHEN perm.class=0 THEN DB_NAME() WHEN perm.class=3 THEN SCHEMA_NAME(perm.major_id) ELSE OBJECT_NAME(perm.major_id) END AS SecurableName,
 CASE WHEN perm.class=1 AND perm.minor_id>0 THEN COL_NAME(perm.major_id,perm.minor_id) END AS ColumnName
FROM sys.database_permissions perm JOIN sys.database_principals dp ON dp.principal_id=perm.grantee_principal_id
WHERE perm.class=0 OR (perm.class=3 AND perm.major_id=@SchemaId) OR (perm.class=1 AND EXISTS(SELECT 1 FROM sys.objects o WHERE o.object_id=perm.major_id AND o.schema_id=@SchemaId))
ORDER BY dp.name,perm.class,perm.major_id,perm.minor_id,perm.permission_name;
-- RS5: riepilogo. La superficie autorizzativa e RS2 SP13 non sono attestati qui.
SELECT N'1.1' ScriptRevision,DB_NAME() DatabaseName,@@SERVERNAME ServerName,@@SPID SessionId,
 (SELECT COUNT(*) FROM @P WHERE Result='PASS') ProceduresPass,(SELECT COUNT(*) FROM @P) ProceduresTotal,
 (SELECT COUNT(*) FROM @PR WHERE Result='PASS') ParametersPass,(SELECT COUNT(*) FROM @PR) ParametersTotal,
 (SELECT COUNT(*) FROM @OR WHERE Result='PASS') FirstResultColumnsPass,(SELECT COUNT(*) FROM @OR) FirstResultColumnsTotal,
 (SELECT COUNT(*) FROM @Checks WHERE Result='PASS') StructuralChecksPass,(SELECT COUNT(*) FROM @Checks) StructuralChecksTotal,
 (SELECT COUNT(*) FROM @DepResult WHERE Result='PASS') DependenciesPass,
 'PRIOR_NATIVE_PASS_RETEST_PENDING' SP13SecondResultSet,
 @TC OpenTransactions,@XS TransactionState,@IT ImplicitTransactions,
 CASE WHEN (SELECT COUNT(*) FROM @P WHERE Result='PASS')=14 AND (SELECT COUNT(*) FROM @P)=14 AND (SELECT COUNT(*) FROM @PR WHERE Result='PASS')=58 AND (SELECT COUNT(*) FROM @PR)=58 AND (SELECT COUNT(*) FROM @OR WHERE Result='PASS')=120 AND (SELECT COUNT(*) FROM @OR)=120 AND NOT EXISTS(SELECT 1 FROM @Checks WHERE Result='FAIL') THEN 'INTEGRATED_STRUCTURAL_PASS' ELSE 'FAIL' END Result;
