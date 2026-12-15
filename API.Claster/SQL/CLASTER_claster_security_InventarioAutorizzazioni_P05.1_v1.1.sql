/*
 CLASTER - P05.1.1 - Inventario autorizzativo preliminare - rev. 1.1
 10/12/2026 - SQL Server 2017 / ambiente SQL Server autorizzato
 Sola lettura dei cataloghi e del contesto corrente. Nessun accesso alle righe
 delle tabelle applicative, nessuna impersonificazione o invocazione di SP.
 Eseguire come batch unico in Visual Studio Enterprise 2022, sessione dedicata.
 Le variabili tabellari sono locali. Nessuna modifica persistente o di privilegi.
 Per default i principal non di sistema sono identificati mediante ID locali.
 Conservare i risultati internamente; gli ID non sono pseudonimi stabili tra DB.
 @IncludeNames=1 solo per inventario locale nominativo, mai necessario per il test.
 La visibilita' dei cataloghi dipende dal chiamante. Nessun PASS autorizzativo.
*/
SET NOCOUNT ON;
DECLARE @IncludeNames bit=0;
DECLARE @TC int,@XS int,@IT int;
SET @TC=@@TRANCOUNT;
SET @XS=XACT_STATE();
SET @IT=CASE WHEN (@@OPTIONS & 2)=2 THEN 1 ELSE 0 END;
IF @TC<>0 OR @XS<>0 OR @IT<>0
    THROW 53501,N'Usare una sessione senza transazioni aperte o implicite.',1;
-- Configurare esplicitamente l'ambiente autorizzato.
DECLARE @ExpectedDatabase sysname = NULL;
DECLARE @ExpectedServer sysname = NULL;

-- Interrompe l'esecuzione in assenza di configurazione.
IF NULLIF(LTRIM(RTRIM(@ExpectedDatabase)), N'') IS NULL
   OR NULLIF(LTRIM(RTRIM(@ExpectedServer)), N'') IS NULL
    THROW 53502, N'Server e database attesi non configurati.', 1;
IF DB_NAME() COLLATE Latin1_General_100_BIN2<>@ExpectedDatabase
 OR ISNULL(CONVERT(nvarchar(128),@@SERVERNAME),N'') COLLATE Latin1_General_100_BIN2<>@ExpectedServer
    THROW 53502,N'Server o database non conforme al perimetro di collaudo.',1;
IF ISNULL(TRY_CONVERT(int,SERVERPROPERTY('ProductMajorVersion')),0)<>14
    THROW 53503,N'Motore diverso da SQL Server 2017: riesaminare lo script.',1;
DECLARE @SchemaId int=SCHEMA_ID(N'claster_security');
IF @SchemaId IS NULL THROW 53504,N'Schema di sicurezza assente o non visibile.',1;
DECLARE @Sysadmin int=IS_SRVROLEMEMBER(N'sysadmin');
DECLARE @ViewServer int=HAS_PERMS_BY_NAME(NULL,NULL,'VIEW ANY DEFINITION');
DECLARE @ViewDb int=HAS_PERMS_BY_NAME(DB_NAME(),'DATABASE','VIEW DEFINITION');
DECLARE @ControlDb int=HAS_PERMS_BY_NAME(DB_NAME(),'DATABASE','CONTROL');
DECLARE @ControlServer int=HAS_PERMS_BY_NAME(NULL,NULL,'CONTROL SERVER');
DECLARE @Expected TABLE(Name sysname,TypeCode char(2),HistoricalId int NULL,SourceHash varbinary(32) NULL);
INSERT @Expected VALUES
(N'usp_CreateApiClient','P',298484142,0xE471A8EACAE2327EFC03C3AA1E069C264A5D6FAED7C3B07CC3463306FAC99097),
(N'usp_SetApiClientEnabled','P',314484199,0xA7ABA8B3EC4C98B72E7E086F28F495AC6B9849F034C3BC40B7FE5B1B27523346),
(N'usp_UpdateApiClientMetadata','P',330484256,0xB24A1F4CDE0629F4311E9A6F01EC50206F1EBC0A8BF669BA8808794CBD2A9A22),
(N'usp_CreateApiKeyCredential','P',346484313,0xFA76044DD609CC465A8DCBCFDE423E1C351BF65EB347E60FCAADA6EA8965902C),
(N'usp_AssignApiKeyPermission','P',362484370,0x026DD89754C409F06F0507F5E9F34EFF40BC431A9DCB3E813103F05FA637E07D),
(N'usp_RemoveApiKeyPermission','P',378484427,0xB9F41F4D6E530DC3B5274B87482C014A8EE93E9E32430ED33C061200DDE9800F),
(N'usp_ActivateApiKeyCredential','P',394484484,0xD3BC6850EB439F73E2E924E3E70D564BFC91BA4C6BEB904BBD1B5E92169CB981),
(N'usp_SuspendApiKeyCredential','P',410484541,0x9BBB7A1920B16D7CA7CC514007544B9C0CD55614401AD88B43660C31BEE53906),
(N'usp_ReactivateApiKeyCredential','P',426484598,0xB3DFEEA0F8B8B379081F1DFE0FE004394D18C88A3D3DA2F4B807A5D65BB4F9E1),
(N'usp_RevokeApiKeyCredential','P',442484655,0x5B4CFDFCFDFE3AD33F59C2BF35B06AA2D950CB2D8A8229D3051FE1A112204FF9),
(N'usp_ShortenApiKeyExpiry','P',458484712,0xDAAE644D35F79A6DB63B3CDA9515084AD378A94A32B4278420474384BA4ACDAD),
(N'usp_UpdateApiKeyMetadata','P',474484769,0x7F47C1EE8247F7ECB09AAD7C0CD42ADC53B9BE651CED9731AB16B7A77E603C04),
(N'usp_GetApiKeyAuthenticationData','P',490484826,0xC27CB62492D4D8D977559CBEF6C0729462BC4D584DDAA121FFE5F1E5D58D8F50),
(N'usp_GetExpiringApiKeyCredentials','P',506484883,0xDBE8DC93FA1074604547E4908FCF37A52BAB5F9DEA682E5EC46A73832DD16289),
(N'fn_IsApiIdentifier','FN',NULL,0x9FB190A3AB7C76B0A6A5F41952194CB341581C942FF7191CEDAA3EE521D67B4B),
(N'ApiClient','U',NULL,NULL),
(N'ApiKeyCredential','U',NULL,NULL),
(N'Permission','U',NULL,NULL),
(N'ApiKeyPermission','U',NULL,NULL),
(N'ApiKeyAuditLog','U',NULL,NULL);
DECLARE @Objects TABLE(Name sysname,TypeCode char(2),ObjectId int NULL,HistoricalId int NULL,
 SourceComparison varchar(16),OwnerId int NULL,ExplicitOwnerId int NULL,ExecuteAsId int NULL,
 ModuleOptionsMatch bit NULL,SignatureCount int);
INSERT @Objects
SELECT e.Name,e.TypeCode,o.object_id,e.HistoricalId,
 CASE WHEN o.object_id IS NULL THEN 'MISSING' WHEN e.SourceHash IS NULL THEN 'NOT_APPLICABLE'
 WHEN m.definition IS NULL THEN 'UNAVAILABLE'
 WHEN HASHBYTES('SHA2_256',REPLACE(m.definition,NCHAR(13),N''))=e.SourceHash THEN 'MATCH' ELSE 'DIFFERENT' END,
 COALESCE(o.principal_id,sc.principal_id),o.principal_id,m.execute_as_principal_id,
 CASE WHEN e.SourceHash IS NULL THEN NULL WHEN m.object_id IS NOT NULL AND m.uses_ansi_nulls=1
 AND m.uses_quoted_identifier=1 AND m.execute_as_principal_id IS NULL
 AND (e.TypeCode<>'FN' OR m.is_schema_bound=1) THEN 1 ELSE 0 END,
 (SELECT COUNT(*) FROM sys.crypt_properties cp WHERE cp.class=1 AND cp.major_id=o.object_id)
FROM @Expected e LEFT JOIN sys.objects o ON o.schema_id=@SchemaId AND o.type COLLATE Latin1_General_100_BIN2=e.TypeCode COLLATE Latin1_General_100_BIN2
 AND o.name COLLATE Latin1_General_100_BIN2=e.Name COLLATE Latin1_General_100_BIN2
LEFT JOIN sys.schemas sc ON sc.schema_id=o.schema_id
LEFT JOIN sys.sql_modules m ON m.object_id=o.object_id;
-- RS1: contesto e indicatori di visibilita' (non attestano privilegi di terzi).
SELECT N'1.1' ScriptRevision,DB_NAME() DatabaseName,@@SERVERNAME ServerName,@@SPID SessionId,
 CONVERT(nvarchar(128),SERVERPROPERTY('ProductVersion')) ProductVersion,d.compatibility_level CompatibilityLevel,
 d.is_read_committed_snapshot_on RCSI,d.is_trustworthy_on Trustworthy,d.is_db_chaining_on DatabaseChaining,
 (SELECT CONVERT(int,value_in_use) FROM sys.configurations WHERE name=N'cross db ownership chaining') InstanceChaining,
 d.containment_desc Containment, @SchemaId SchemaId,
 USER_ID() CurrentDatabasePrincipalId,
 (SELECT TOP(1) sp.principal_id FROM sys.server_principals sp WHERE sp.sid=SUSER_SID() ORDER BY sp.principal_id) CurrentLoginPrincipalId,
 CASE WHEN ORIGINAL_LOGIN() COLLATE Latin1_General_100_BIN2=SUSER_SNAME() COLLATE Latin1_General_100_BIN2 THEN 1 ELSE 0 END OriginalLoginMatchesCurrent,
 (SELECT TOP(1) sp.principal_id FROM sys.server_principals sp WHERE sp.sid=d.owner_sid ORDER BY sp.principal_id) DatabaseOwnerLoginId,
 @Sysadmin IsSysadmin,@ControlServer CanControlServer,@ViewServer CanViewAnyDefinition,
 @ControlDb CanControlDatabase,@ViewDb CanViewDatabaseDefinition,
 @IncludeNames NamesIncluded, @TC OpenTransactions,@XS TransactionState,@IT ImplicitTransactions
FROM sys.databases d WHERE d.database_id=DB_ID();
-- RS2: baseline e proprietario effettivo di ogni oggetto atteso.
SELECT a.*,CASE WHEN a.HistoricalId IS NULL THEN NULL WHEN a.ObjectId=a.HistoricalId THEN 1 ELSE 0 END HistoricalIdMatch
FROM @Objects a ORDER BY TypeCode,Name;
-- RS3: riferimenti nominali in uscita e in ingresso nello stesso database.
-- Nomi di oggetti esterni allo schema non emessi in modalita' predefinita.
SELECT CASE WHEN src.schema_id=@SchemaId THEN 'OUTBOUND' ELSE 'INBOUND' END Direction,
 d.referencing_id SourceId,
 CASE WHEN src.schema_id=@SchemaId OR @IncludeNames=1 THEN src.name END SourceName,
 src.schema_id SourceSchemaId,COALESCE(src.principal_id,ss.principal_id) SourceOwnerId,
 d.referenced_id TargetId,
 CASE WHEN dst.schema_id=@SchemaId OR @IncludeNames=1 THEN d.referenced_entity_name END TargetName,
 dst.schema_id TargetSchemaId,COALESCE(dst.principal_id,ds.principal_id) TargetOwnerId,
 CASE WHEN d.referenced_database_name IS NOT NULL OR d.referenced_server_name IS NOT NULL THEN 1 ELSE 0 END ExternalReference,
 d.is_caller_dependent CallerDependent,d.is_ambiguous Ambiguous,
 CASE WHEN d.referenced_id IS NULL OR src.object_id IS NULL OR dst.object_id IS NULL THEN 'UNRESOLVED'
 WHEN COALESCE(src.principal_id,ss.principal_id)=COALESCE(dst.principal_id,ds.principal_id) THEN 'SAME_OWNER' ELSE 'DIFFERENT_OWNER' END OwnerComparison
FROM sys.sql_expression_dependencies d
LEFT JOIN sys.objects src ON src.object_id=d.referencing_id
LEFT JOIN sys.schemas ss ON ss.schema_id=src.schema_id
LEFT JOIN sys.objects dst ON dst.object_id=d.referenced_id
LEFT JOIN sys.schemas ds ON ds.schema_id=dst.schema_id
WHERE src.schema_id=@SchemaId OR dst.schema_id=@SchemaId
ORDER BY Direction,SourceId,TargetId;
-- RS4: proprietari degli schemi (anche per valutare catene con altri schemi).
SELECT schema_id SchemaId,CASE WHEN name IN(N'claster_security',N'claster',N'claster_serving',N'dbo',N'sys') OR @IncludeNames=1 THEN name END SchemaName,
 principal_id OwnerPrincipalId FROM sys.schemas ORDER BY schema_id;
-- RS5: principal del database e mapping SID -> principal server, senza emettere SID.
SELECT dp.principal_id DatabasePrincipalId,
 CASE WHEN @IncludeNames=1 OR dp.is_fixed_role=1 OR dp.name IN(N'dbo',N'guest',N'public',N'sys',N'INFORMATION_SCHEMA') THEN dp.name ELSE CONCAT(N'DB#',dp.principal_id) END PrincipalLabel,
 dp.type_desc PrincipalType,dp.authentication_type_desc AuthenticationType,dp.is_fixed_role IsFixedRole,
 dp.owning_principal_id OwningPrincipalId,sp.principal_id MappedServerPrincipalId,
 CASE WHEN @IncludeNames=1 OR dp.default_schema_name IN(N'dbo',N'claster_security',N'claster',N'claster_serving') THEN dp.default_schema_name END DefaultSchemaName
FROM sys.database_principals dp
LEFT JOIN sys.server_principals sp ON sp.sid=dp.sid AND dp.type IN('S','U','G','C','K','E','X')
ORDER BY dp.principal_id;
-- RS6: archi diretti di appartenenza ai ruoli DB; public implicito, non enumerato.
SELECT r.role_principal_id RoleId,
 CASE WHEN @IncludeNames=1 OR rp.is_fixed_role=1 OR rp.name=N'public' THEN rp.name ELSE CONCAT(N'DB#',rp.principal_id) END RoleLabel,
 r.member_principal_id MemberId,
 CASE WHEN @IncludeNames=1 OR mp.is_fixed_role=1 OR mp.name IN(N'dbo',N'guest',N'public') THEN mp.name ELSE CONCAT(N'DB#',mp.principal_id) END MemberLabel,
 mp.type_desc MemberType
FROM sys.database_role_members r JOIN sys.database_principals rp ON rp.principal_id=r.role_principal_id
JOIN sys.database_principals mp ON mp.principal_id=r.member_principal_id
ORDER BY RoleId,MemberId;
-- RS7: tutte le autorizzazioni esplicite del DB, distinte per ambito.
-- Comprende eccezioni a livello colonna e IMPERSONATE su principal DB (class=4).
SELECT p.grantee_principal_id GranteeId,p.grantor_principal_id GrantorId,p.class_desc,
 p.major_id MajorId,p.minor_id MinorId,p.state_desc,p.permission_name,
 CASE WHEN p.class=0 THEN 'DATABASE' WHEN p.class=3 AND p.major_id=@SchemaId THEN 'CLASTER_SECURITY'
 WHEN p.class=1 AND o.schema_id=@SchemaId THEN 'CLASTER_SECURITY' WHEN p.class=4 THEN 'DB_PRINCIPAL' ELSE 'OTHER_DB_SECURABLE' END ScopeLabel,
 CASE WHEN p.class=0 THEN DB_NAME() WHEN p.class=3 AND (p.major_id=@SchemaId OR @IncludeNames=1) THEN SCHEMA_NAME(p.major_id)
 WHEN p.class=1 AND (o.schema_id=@SchemaId OR @IncludeNames=1) THEN o.name END SecurableName,
 CASE WHEN p.class=1 AND p.minor_id>0 AND (o.schema_id=@SchemaId OR @IncludeNames=1) THEN COL_NAME(p.major_id,p.minor_id) END ColumnName
FROM sys.database_permissions p LEFT JOIN sys.objects o ON p.class=1 AND o.object_id=p.major_id
ORDER BY GranteeId,p.class,MajorId,MinorId,p.permission_name;
-- RS8: principal server visibili (nessuna password, hash di login, SID o token).
SELECT sp.principal_id ServerPrincipalId,
 CASE WHEN @IncludeNames=1 OR sp.is_fixed_role=1 OR sp.name=N'public' THEN sp.name ELSE CONCAT(N'SRV#',sp.principal_id) END PrincipalLabel,
 sp.type_desc PrincipalType,sp.is_fixed_role IsFixedRole,sp.is_disabled IsDisabled,sp.owning_principal_id OwningPrincipalId
FROM sys.server_principals sp ORDER BY sp.principal_id;
-- RS9: archi diretti di appartenenza ai ruoli server.
SELECT r.role_principal_id RoleId,
 CASE WHEN @IncludeNames=1 OR rp.is_fixed_role=1 OR rp.name=N'public' THEN rp.name ELSE CONCAT(N'SRV#',rp.principal_id) END RoleLabel,
 r.member_principal_id MemberId,
 CASE WHEN @IncludeNames=1 OR mp.is_fixed_role=1 OR mp.name=N'public' THEN mp.name ELSE CONCAT(N'SRV#',mp.principal_id) END MemberLabel,
 mp.type_desc MemberType
FROM sys.server_role_members r JOIN sys.server_principals rp ON rp.principal_id=r.role_principal_id
JOIN sys.server_principals mp ON mp.principal_id=r.member_principal_id
ORDER BY RoleId,MemberId;
-- RS10: concessioni e negazioni esplicite server (anche IMPERSONATE e CONTROL).
SELECT grantee_principal_id GranteeId,grantor_principal_id GrantorId,class_desc,
 major_id MajorId,minor_id MinorId,state_desc,permission_name
FROM sys.server_permissions ORDER BY GranteeId,class,MajorId,MinorId,permission_name;
-- RS11: privilegi effettivi del SOLO chiamante corrente, senza esecuzione dei moduli.
SELECT a.Name,a.TypeCode,
 HAS_PERMS_BY_NAME(QUOTENAME(N'claster_security')+N'.'+QUOTENAME(a.Name),'OBJECT','SELECT') CanSelect,
 HAS_PERMS_BY_NAME(QUOTENAME(N'claster_security')+N'.'+QUOTENAME(a.Name),'OBJECT','INSERT') CanInsert,
 HAS_PERMS_BY_NAME(QUOTENAME(N'claster_security')+N'.'+QUOTENAME(a.Name),'OBJECT','UPDATE') CanUpdate,
 HAS_PERMS_BY_NAME(QUOTENAME(N'claster_security')+N'.'+QUOTENAME(a.Name),'OBJECT','DELETE') CanDelete,
 HAS_PERMS_BY_NAME(QUOTENAME(N'claster_security')+N'.'+QUOTENAME(a.Name),'OBJECT','EXECUTE') CanExecute,
 HAS_PERMS_BY_NAME(QUOTENAME(N'claster_security')+N'.'+QUOTENAME(a.Name),'OBJECT','ALTER') CanAlter,
 HAS_PERMS_BY_NAME(QUOTENAME(N'claster_security')+N'.'+QUOTENAME(a.Name),'OBJECT','CONTROL') CanControl,
 CASE WHEN a.Name=N'ApiKeyCredential' THEN HAS_PERMS_BY_NAME(N'claster_security.ApiKeyCredential','OBJECT','SELECT',N'SecretHash','COLUMN') END CanSelectSecretHash
FROM @Objects a ORDER BY TypeCode,Name;
-- RS12: riepilogo quantitativo; non certifica l'assenza di accessi ereditati.
SET @TC=@@TRANCOUNT;
SET @XS=XACT_STATE();
SET @IT=CASE WHEN (@@OPTIONS & 2)=2 THEN 1 ELSE 0 END;
SELECT N'1.1' ScriptRevision,DB_NAME() DatabaseName,@@SPID SessionId,
 (SELECT COUNT(*) FROM @Objects WHERE ObjectId IS NOT NULL) ExpectedObjectsFound,
 (SELECT COUNT(*) FROM sys.objects WHERE schema_id=@SchemaId AND parent_object_id=0 AND is_ms_shipped=0) TopLevelObjects,
 (SELECT COUNT(*) FROM @Objects WHERE SourceComparison='MATCH') ModuleSourceMatches,
 (SELECT COUNT(*) FROM @Objects WHERE ModuleOptionsMatch=1) ModuleOptionsMatches,
 (SELECT COUNT(*) FROM @Objects WHERE HistoricalId=ObjectId) HistoricalProcedureIds,
 (SELECT COUNT(*) FROM @Objects WHERE OwnerId=DATABASE_PRINCIPAL_ID(N'dbo')) ObjectsOwnedByDbo,
 (SELECT COUNT(*) FROM @Objects WHERE SignatureCount>0) SignedExpectedObjects,
 (SELECT COUNT(*) FROM sys.database_principals) VisibleDatabasePrincipals,
 (SELECT COUNT(*) FROM sys.database_role_members) VisibleDatabaseRoleEdges,
 (SELECT COUNT(*) FROM sys.database_permissions WHERE class=0) ExplicitDatabaseLevelPermissions,
 (SELECT COUNT(*) FROM sys.database_permissions p WHERE (p.class=3 AND p.major_id=@SchemaId) OR
 (p.class=1 AND EXISTS(SELECT 1 FROM sys.objects o WHERE o.object_id=p.major_id AND o.schema_id=@SchemaId))) ExplicitSecuritySchemaPermissions,
 (SELECT COUNT(*) FROM sys.server_principals) VisibleServerPrincipals,
 (SELECT COUNT(*) FROM sys.server_role_members) VisibleServerRoleEdges,
 (SELECT COUNT(*) FROM sys.server_permissions) VisibleServerPermissions,
 @TC OpenTransactions,@XS TransactionState,@IT ImplicitTransactions,
 CASE WHEN @Sysadmin=1 THEN 'SYSADMIN_CONTEXT' ELSE 'REVIEW_METADATA_VISIBILITY' END VisibilityStatus,
 CASE WHEN @SchemaId=18 AND (SELECT COUNT(*) FROM @Objects WHERE ObjectId IS NOT NULL)=20
 AND (SELECT COUNT(*) FROM @Objects WHERE SourceComparison='MATCH' AND ModuleOptionsMatch=1)=15
 AND (SELECT COUNT(*) FROM @Objects WHERE HistoricalId=ObjectId)=14
 AND (SELECT COUNT(*) FROM sys.objects WHERE schema_id=@SchemaId AND parent_object_id=0 AND is_ms_shipped=0)=20
 THEN 'BASELINE_MATCH' ELSE 'BASELINE_REVIEW_REQUIRED' END BaselineStatus,
 CASE WHEN @TC=0 AND @XS=0 AND @IT=0 THEN 'INVENTORY_CAPTURED' ELSE 'CONTEXT_REVIEW_REQUIRED' END Result;
