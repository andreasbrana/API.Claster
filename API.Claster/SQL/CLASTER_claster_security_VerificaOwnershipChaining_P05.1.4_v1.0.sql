/* CLASTER - P05.1.4 - Inventario delle catene di proprieta' - rev. 1.0
   SQL Server 2017, ambiente SQL Server autorizzato. Sola lettura dei cataloghi.
   Nessuna impersonificazione, DDL, DML persistente o lettura di dati applicativi.
   Nomi degli oggetti esterni e definizioni SQL non restituiti.
   I riferimenti testuali sono solo indicatori, non prove di accesso effettivo. */
SET NOCOUNT ON;
DECLARE @Tran int,@State int,@Implicit int;
SET @Tran=@@TRANCOUNT;
SET @State=XACT_STATE();
SET @Implicit=CASE WHEN (@@OPTIONS & 2)=2 THEN 1 ELSE 0 END;
IF @Tran<>0 OR @State<>0 OR @Implicit<>0
    THROW 53540,N'Sessione non idonea.',1;
-- Configurare esplicitamente l'ambiente autorizzato.
DECLARE @ExpectedDatabase sysname = NULL;
DECLARE @ExpectedServer sysname = NULL;

-- Interrompe l'esecuzione in assenza di configurazione.
IF NULLIF(LTRIM(RTRIM(@ExpectedDatabase)), N'') IS NULL
   OR NULLIF(LTRIM(RTRIM(@ExpectedServer)), N'') IS NULL
    THROW 53541, N'Server e database attesi non configurati.', 1;
IF DB_NAME() COLLATE Latin1_General_100_BIN2<>@ExpectedDatabase
 OR ISNULL(CONVERT(nvarchar(128),@@SERVERNAME),N'') COLLATE Latin1_General_100_BIN2<>@ExpectedServer
 OR ISNULL(TRY_CONVERT(int,SERVERPROPERTY('ProductMajorVersion')),0)<>14
 OR ISNULL(SCHEMA_ID(N'claster_security'),-1)<>18
 OR ISNULL(IS_SRVROLEMEMBER(N'sysadmin'),0)<>1
    THROW 53541,N'Perimetro o contesto amministrativo non conforme.',1;
DECLARE @S int=18;
DECLARE @Objects TABLE(ObjectId int PRIMARY KEY,SchemaId int,TypeCode char(2),OwnerId int,ExplicitOwnerId int NULL);
INSERT @Objects
SELECT o.object_id,o.schema_id,o.type,COALESCE(o.principal_id,s.principal_id),o.principal_id
FROM sys.objects o JOIN sys.schemas s ON s.schema_id=o.schema_id
WHERE o.is_ms_shipped=0;
IF (SELECT COUNT(*) FROM sys.objects WHERE schema_id=@S AND parent_object_id=0 AND is_ms_shipped=0)<>20
 OR (SELECT COUNT(*) FROM @Objects WHERE ObjectId IN(216387840,333960266,1713441178))<>3
    THROW 53542,N'Inventario variato: riconciliare gli oggetti.',1;
-- RS1: proprietari dei tre oggetti esterni e dei rispettivi schemi.
SELECT o.*,s.principal_id AS SchemaOwnerId,
 CASE WHEN o.OwnerId=1 THEN 1 ELSE 0 END AS SameOwnerAsSecurityDbo
FROM @Objects o JOIN sys.schemas s ON s.schema_id=o.SchemaId
WHERE o.ObjectId IN(216387840,333960266,1713441178) ORDER BY o.ObjectId;
-- RS2: trigger DML presenti sui tre oggetti esterni.
SELECT t.parent_id AS ParentObjectId,t.object_id AS TriggerId,t.is_disabled,t.is_instead_of_trigger,
 o.SchemaId,o.OwnerId,m.execute_as_principal_id AS ExecuteAsId,
 CASE WHEN m.definition IS NULL THEN 0 ELSE 1 END AS DefinitionAvailable
FROM sys.triggers t LEFT JOIN @Objects o ON o.ObjectId=t.object_id
LEFT JOIN sys.sql_modules m ON m.object_id=t.object_id
WHERE t.parent_class=1 AND t.parent_id IN(216387840,333960266,1713441178)
ORDER BY t.parent_id,t.object_id;
-- RS3: riferimenti nominali che attraversano il confine dello schema,
-- incluse destinazioni non risolte in uscita e riferimenti nominati in ingresso.
DECLARE @Edges TABLE(SourceId int,SourceSchemaId int NULL,SourceOwnerId int NULL,
 TargetId int NULL,TargetSchemaId int NULL,TargetOwnerId int NULL,
 ExternalReference bit,CallerDependent bit,Ambiguous bit);
INSERT @Edges
SELECT d.referencing_id,a.SchemaId,a.OwnerId,d.referenced_id,b.SchemaId,b.OwnerId,
 CASE WHEN d.referenced_server_name IS NOT NULL OR d.referenced_database_name IS NOT NULL THEN 1 ELSE 0 END,
 d.is_caller_dependent,d.is_ambiguous
FROM sys.sql_expression_dependencies d
LEFT JOIN @Objects a ON a.ObjectId=d.referencing_id
LEFT JOIN @Objects b ON b.ObjectId=d.referenced_id
WHERE (a.SchemaId=@S AND (b.SchemaId IS NULL OR b.SchemaId<>@S))
 OR ((a.SchemaId IS NULL OR a.SchemaId<>@S) AND
 (b.SchemaId=@S OR d.referenced_schema_name COLLATE Latin1_General_100_BIN2=N'claster_security'));
SELECT *,CASE WHEN SourceOwnerId IS NULL OR TargetOwnerId IS NULL THEN 'UNRESOLVED'
 WHEN SourceOwnerId=TargetOwnerId THEN 'SAME_OWNER' ELSE 'DIFFERENT_OWNER' END AS OwnerComparison
FROM @Edges ORDER BY SourceId,TargetId;
-- RS4: moduli esterni con menzione testuale dello schema (anche commenti/stringhe).
DECLARE @Candidates TABLE(ObjectId int PRIMARY KEY,SchemaId int,OwnerId int,TypeCode char(2),ExecuteAsId int NULL);
INSERT @Candidates SELECT o.ObjectId,o.SchemaId,o.OwnerId,o.TypeCode,m.execute_as_principal_id
FROM sys.sql_modules m JOIN @Objects o ON o.ObjectId=m.object_id
WHERE o.SchemaId<>@S AND m.definition COLLATE Latin1_General_100_CI_AS LIKE N'%claster[_]security%';
SELECT * FROM @Candidates ORDER BY ObjectId;
-- RS5: sinonimi esterni con menzione dello schema nella destinazione.
DECLARE @Syn TABLE(ObjectId int PRIMARY KEY,SchemaId int,OwnerId int);
INSERT @Syn SELECT o.ObjectId,o.SchemaId,o.OwnerId FROM sys.synonyms sn
JOIN @Objects o ON o.ObjectId=sn.object_id WHERE o.SchemaId<>@S
 AND sn.base_object_name COLLATE Latin1_General_100_CI_AS LIKE N'%claster[_]security%';
SELECT * FROM @Syn ORDER BY ObjectId;
-- RS6: riepilogo. Non attesta l'assenza di percorsi indiretti.
SET @Tran=@@TRANCOUNT;
SET @State=XACT_STATE();
SET @Implicit=CASE WHEN (@@OPTIONS & 2)=2 THEN 1 ELSE 0 END;
IF @Tran<>0 OR @State<>0 OR @Implicit<>0 THROW 53543,N'Stato finale non idoneo.',1;
SELECT N'1.0' AS ScriptRevision,DB_NAME() AS DatabaseName,@@SPID AS SessionId,
 (SELECT principal_id FROM sys.schemas WHERE schema_id=@S) AS SecuritySchemaOwnerId,
 (SELECT COUNT(*) FROM @Objects WHERE ObjectId IN(216387840,333960266,1713441178)) AS ExternalObjectsFound,
 (SELECT COUNT(*) FROM sys.triggers WHERE parent_class=1 AND parent_id IN(216387840,333960266,1713441178)) AS ExternalDmlTriggers,
 (SELECT COUNT(*) FROM @Edges) AS BoundaryDependencyRows,
 (SELECT COUNT(*) FROM @Candidates) AS TextCandidateModules,
 (SELECT COUNT(*) FROM @Syn) AS TextCandidateSynonyms,
 (SELECT COUNT(*) FROM sys.sql_modules m JOIN @Objects o ON o.ObjectId=m.object_id WHERE o.SchemaId<>@S AND m.definition IS NULL) AS ExternalModulesWithoutDefinition,
 @Tran AS OpenTransactions,@State AS TransactionState,@Implicit AS ImplicitTransactions,
 'OWNERSHIP_INVENTORY_CAPTURED' AS Result;
