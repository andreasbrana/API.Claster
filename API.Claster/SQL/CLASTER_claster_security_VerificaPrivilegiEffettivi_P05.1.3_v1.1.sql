/* CLASTER - P05.1.3 - Privilegi effettivi DB#7 / SRV#312 - rev. 1.1
   SQL Server 2017 / ambiente SQL Server autorizzato - 10/12/2026
   Diagnostica: nessun accesso alle righe applicative, nessuna invocazione di SP,
   nessun DDL/DML persistente, nessuna modifica di privilegi.
   Eseguire come unico batch in una NUOVA connessione amministrativa dedicata.
   EXECUTE AS LOGIN usa il principal esistente, senza password. REVERT con cookie.
   In caso di annullamento, errore o disconnessione, chiudere la connessione
   dedicata; non riutilizzarla. I risultati non contengono nomi di principal.
   Non costituisce una prova di login reale ne' di accessi indiretti via moduli. */
SET NOCOUNT ON;
-- AN-P05.1.3-01: acquisire separatamente gli indicatori, prima dei controlli.
DECLARE @OpenTransactions int,@TransactionState int,@ImplicitTransactions int;
SET @OpenTransactions = @@TRANCOUNT;
SET @TransactionState = XACT_STATE();
SET @ImplicitTransactions = CASE WHEN (@@OPTIONS & 2)=2 THEN 1 ELSE 0 END;
IF @OpenTransactions<>0 OR @TransactionState<>0 OR @ImplicitTransactions<>0
    THROW 53520,N'Sessione con transazioni aperte o implicite.',1;
-- Configurare esplicitamente l'ambiente autorizzato.
DECLARE @ExpectedDatabase sysname = NULL;
DECLARE @ExpectedServer sysname = NULL;

-- Interrompe l'esecuzione in assenza di configurazione.
IF NULLIF(LTRIM(RTRIM(@ExpectedDatabase)), N'') IS NULL
   OR NULLIF(LTRIM(RTRIM(@ExpectedServer)), N'') IS NULL
    THROW 53521, N'Server e database attesi non configurati.', 1;
IF DB_NAME() COLLATE Latin1_General_100_BIN2<>@ExpectedDatabase
 OR ISNULL(CONVERT(nvarchar(128),@@SERVERNAME),N'') COLLATE Latin1_General_100_BIN2<>@ExpectedServer
 OR ISNULL(TRY_CONVERT(int,SERVERPROPERTY('ProductMajorVersion')),0)<>14
    THROW 53521,N'Perimetro SQL Server non conforme.',1;
IF ISNULL(IS_SRVROLEMEMBER(N'sysadmin'),0)<>1
    THROW 53522,N'Richiesta una sessione amministrativa autorizzata.',1;
IF ISNULL(SCHEMA_ID(N'claster_security'),-1)<>18
    THROW 53523,N'Schema di sicurezza non corrispondente.',1;
DECLARE @TargetLogin sysname,@TargetSid varbinary(85),@BeforeSid varbinary(85)=SUSER_SID(),
 @BeforeLoginId int=SUSER_ID(),@BeforeUserId int=USER_ID(),@BeforeOriginal sysname=ORIGINAL_LOGIN(),
 @Cookie varbinary(8000),@Switched bit=0;
SELECT @TargetLogin=sp.name,@TargetSid=sp.sid
FROM sys.server_principals sp JOIN sys.database_principals dp ON dp.sid=sp.sid
WHERE sp.principal_id=312 AND sp.type='S' AND sp.is_disabled=0
 AND dp.principal_id=7 AND dp.type='S' AND dp.authentication_type=1;
IF @TargetLogin IS NULL OR @TargetSid IS NULL OR @BeforeSid IS NULL OR @TargetSid=@BeforeSid
    THROW 53524,N'Mapping DB#7 / SRV#312 non confermato oppure contesto iniziale non idoneo.',1;
DECLARE @Expected TABLE(ObjectId int PRIMARY KEY,Name sysname,TypeCode char(2));
INSERT @Expected VALUES
(298484142,N'usp_CreateApiClient','P'),(314484199,N'usp_SetApiClientEnabled','P'),
(330484256,N'usp_UpdateApiClientMetadata','P'),(346484313,N'usp_CreateApiKeyCredential','P'),
(362484370,N'usp_AssignApiKeyPermission','P'),(378484427,N'usp_RemoveApiKeyPermission','P'),
(394484484,N'usp_ActivateApiKeyCredential','P'),(410484541,N'usp_SuspendApiKeyCredential','P'),
(426484598,N'usp_ReactivateApiKeyCredential','P'),(442484655,N'usp_RevokeApiKeyCredential','P'),
(458484712,N'usp_ShortenApiKeyExpiry','P'),(474484769,N'usp_UpdateApiKeyMetadata','P'),
(490484826,N'usp_GetApiKeyAuthenticationData','P'),(506484883,N'usp_GetExpiringApiKeyCredentials','P'),
(1565964655,N'fn_IsApiIdentifier','FN'),(1581964712,N'ApiClient','U'),
(90483401,N'ApiKeyAuditLog','U'),(1725965225,N'ApiKeyCredential','U'),
(2093966536,N'ApiKeyPermission','U'),(2029966308,N'Permission','U');
IF (SELECT COUNT(*) FROM @Expected e JOIN sys.objects o ON o.object_id=e.ObjectId
 WHERE o.schema_id=18 AND o.name COLLATE Latin1_General_100_BIN2=e.Name COLLATE Latin1_General_100_BIN2
 AND o.type COLLATE Latin1_General_100_BIN2=e.TypeCode COLLATE Latin1_General_100_BIN2
 AND o.parent_object_id=0)<>20
 OR (SELECT COUNT(*) FROM sys.objects WHERE schema_id=18 AND parent_object_id=0 AND is_ms_shipped=0)<>20
    THROW 53525,N'Inventario degli oggetti modificato: interrompere e riconciliare.',1;
DECLARE @Columns TABLE(ObjectId int,ColumnId int,ColumnName sysname,PRIMARY KEY(ObjectId,ColumnId));
INSERT @Columns SELECT c.object_id,c.column_id,c.name FROM sys.columns c
 JOIN @Expected e ON e.ObjectId=c.object_id WHERE e.TypeCode='U';
IF (SELECT COUNT(*) FROM @Columns)<>40 OR NOT EXISTS(SELECT 1 FROM @Columns
 WHERE ObjectId=1725965225 AND ColumnName COLLATE Latin1_General_100_BIN2=N'SecretHash')
    THROW 53526,N'Inventario colonne non conforme.',1;
-- Risoluzione preventiva dei tre oggetti esterni gia' rilevati; i nomi restano locali.
DECLARE @Other TABLE(ObjectId int PRIMARY KEY,QualifiedName nvarchar(517),SchemaId int,TypeCode char(2),OwnerId int);
INSERT @Other SELECT o.object_id,QUOTENAME(s.name)+N'.'+QUOTENAME(o.name),o.schema_id,o.type,
 COALESCE(o.principal_id,s.principal_id) FROM sys.objects o JOIN sys.schemas s ON s.schema_id=o.schema_id
 WHERE o.object_id IN(216387840,333960266,1713441178);
DECLARE @Ctx TABLE(LoginId int,DatabaseUserId int,OriginalLoginUnchanged bit,IsSysadmin int,
 IsDbOwner int,IsDbDataReader int,IsDbDataWriter int,IsDbDdlAdmin int,IsDbSecurityAdmin int,
 CanControlServer int,CanImpersonateAnyLogin int,CanSelectAllUserSecurables int,CanViewServerState int,
 CanControlDatabase int,CanAlterAnySchema int,CanCreateProcedure int,CanCreateView int,CanAlterSecuritySchema int,CanControlSecuritySchema int);
DECLARE @Tokens TABLE(TokenScope varchar(8),PrincipalId int,PrincipalType nvarchar(128),TokenUsage nvarchar(128));
DECLARE @Obj TABLE(ObjectId int PRIMARY KEY,CanSelect int NULL,CanInsert int NULL,CanUpdate int NULL,CanDelete int NULL,
 CanExecute int NULL,CanAlter int NULL,CanControl int NULL,CanTakeOwnership int NULL,CanViewDefinition int NULL,CanReferences int NULL);
DECLARE @Col TABLE(ObjectId int,ColumnId int,CanSelect int NULL,CanUpdate int NULL,PRIMARY KEY(ObjectId,ColumnId));
DECLARE @External TABLE(ObjectId int PRIMARY KEY,CanAlter int NULL,CanControl int NULL);
BEGIN TRY
    EXECUTE AS LOGIN = @TargetLogin WITH COOKIE INTO @Cookie;
    SET @Switched=1;
    IF ISNULL(SUSER_ID(),-1)<>312 OR ISNULL(USER_ID(),-1)<>7
       OR SUSER_SID() IS NULL OR SUSER_SID()<>@TargetSid
       OR ORIGINAL_LOGIN() COLLATE Latin1_General_100_BIN2<>@BeforeOriginal COLLATE Latin1_General_100_BIN2
        THROW 53527,N'Contesto impersonato non corrispondente.',1;
    INSERT @Ctx SELECT SUSER_ID(),USER_ID(),1,IS_SRVROLEMEMBER('sysadmin'),
      IS_ROLEMEMBER('db_owner'),IS_ROLEMEMBER('db_datareader'),IS_ROLEMEMBER('db_datawriter'),
      IS_ROLEMEMBER('db_ddladmin'),IS_ROLEMEMBER('db_securityadmin'),
      HAS_PERMS_BY_NAME(NULL,NULL,'CONTROL SERVER'),HAS_PERMS_BY_NAME(NULL,NULL,'IMPERSONATE ANY LOGIN'),
      HAS_PERMS_BY_NAME(NULL,NULL,'SELECT ALL USER SECURABLES'),HAS_PERMS_BY_NAME(NULL,NULL,'VIEW SERVER STATE'),
      HAS_PERMS_BY_NAME(DB_NAME(),'DATABASE','CONTROL'),HAS_PERMS_BY_NAME(DB_NAME(),'DATABASE','ALTER ANY SCHEMA'),
      HAS_PERMS_BY_NAME(DB_NAME(),'DATABASE','CREATE PROCEDURE'),HAS_PERMS_BY_NAME(DB_NAME(),'DATABASE','CREATE VIEW'),
      HAS_PERMS_BY_NAME(N'claster_security','SCHEMA','ALTER'),HAS_PERMS_BY_NAME(N'claster_security','SCHEMA','CONTROL');
    INSERT @Tokens SELECT 'LOGIN',principal_id,type,usage FROM sys.login_token;
    INSERT @Tokens SELECT 'USER',principal_id,type,usage FROM sys.user_token;
    INSERT @Obj
    SELECT e.ObjectId,
      CASE WHEN e.TypeCode='U' THEN HAS_PERMS_BY_NAME(n.Q,'OBJECT','SELECT') END,
      CASE WHEN e.TypeCode='U' THEN HAS_PERMS_BY_NAME(n.Q,'OBJECT','INSERT') END,
      CASE WHEN e.TypeCode='U' THEN HAS_PERMS_BY_NAME(n.Q,'OBJECT','UPDATE') END,
      CASE WHEN e.TypeCode='U' THEN HAS_PERMS_BY_NAME(n.Q,'OBJECT','DELETE') END,
      CASE WHEN e.TypeCode IN('P','FN') THEN HAS_PERMS_BY_NAME(n.Q,'OBJECT','EXECUTE') END,
      HAS_PERMS_BY_NAME(n.Q,'OBJECT','ALTER'),HAS_PERMS_BY_NAME(n.Q,'OBJECT','CONTROL'),
      HAS_PERMS_BY_NAME(n.Q,'OBJECT','TAKE OWNERSHIP'),HAS_PERMS_BY_NAME(n.Q,'OBJECT','VIEW DEFINITION'),
      CASE WHEN e.TypeCode IN('U','FN') THEN HAS_PERMS_BY_NAME(n.Q,'OBJECT','REFERENCES') END
    FROM @Expected e CROSS APPLY(SELECT N'[claster_security].'+QUOTENAME(e.Name) AS Q)n;
    INSERT @Col SELECT c.ObjectId,c.ColumnId,
      HAS_PERMS_BY_NAME(N'[claster_security].'+QUOTENAME(e.Name),'OBJECT','SELECT',c.ColumnName,'COLUMN'),
      HAS_PERMS_BY_NAME(N'[claster_security].'+QUOTENAME(e.Name),'OBJECT','UPDATE',c.ColumnName,'COLUMN')
    FROM @Columns c JOIN @Expected e ON e.ObjectId=c.ObjectId;
    INSERT @External SELECT ObjectId,
      CASE WHEN LEN(QualifiedName)<=128 THEN HAS_PERMS_BY_NAME(QualifiedName,'OBJECT','ALTER') END,
      CASE WHEN LEN(QualifiedName)<=128 THEN HAS_PERMS_BY_NAME(QualifiedName,'OBJECT','CONTROL') END FROM @Other;
    REVERT WITH COOKIE = @Cookie;
    SET @Switched=0;
END TRY
BEGIN CATCH
    IF @Switched=1
        REVERT WITH COOKIE = @Cookie;
    THROW;
END CATCH;
-- Dopo REVERT, acquisire lo stato transazionale fuori dalla SELECT e dalla IF.
SET @OpenTransactions = @@TRANCOUNT;
SET @TransactionState = XACT_STATE();
SET @ImplicitTransactions = CASE WHEN (@@OPTIONS & 2)=2 THEN 1 ELSE 0 END;
IF SUSER_SID() IS NULL OR SUSER_SID()<>@BeforeSid OR ISNULL(SUSER_ID(),-1)<>@BeforeLoginId
 OR ISNULL(USER_ID(),-1)<>@BeforeUserId OR ISNULL(IS_SRVROLEMEMBER(N'sysadmin'),0)<>1
 OR ORIGINAL_LOGIN() COLLATE Latin1_General_100_BIN2<>@BeforeOriginal COLLATE Latin1_General_100_BIN2
 OR @OpenTransactions<>0 OR @TransactionState<>0 OR @ImplicitTransactions<>0
    THROW 53528,N'Contesto finale non conforme: chiudere la connessione dedicata.',1;
-- RS1: contesto effettivo impersonato, non prova di autenticazione reale.
SELECT * FROM @Ctx;
-- RS2: token di sicurezza (nessun nome o SID esposto).
SELECT * FROM @Tokens ORDER BY TokenScope,PrincipalId,PrincipalType,TokenUsage;
-- RS3: permessi a livello oggetto. NULL per operazioni non applicabili o esito indeterminato.
SELECT e.Name,e.TypeCode,o.* FROM @Expected e JOIN @Obj o ON o.ObjectId=e.ObjectId ORDER BY e.TypeCode,e.Name;
-- RS4: permessi granulari su tutte le 40 colonne; nessuna lettura dei loro valori.
SELECT e.Name AS TableName,c.ColumnId,c.ColumnName,p.CanSelect,p.CanUpdate
 FROM @Columns c JOIN @Expected e ON e.ObjectId=c.ObjectId JOIN @Col p ON p.ObjectId=c.ObjectId AND p.ColumnId=c.ColumnId
 ORDER BY e.Name,c.ColumnId;
-- RS5: metadati dei tre oggetti esterni e permessi effettivi ALTER/CONTROL.
SELECT o.ObjectId,o.SchemaId,o.TypeCode,o.OwnerId,p.CanAlter,p.CanControl
 FROM @Other o JOIN @External p ON p.ObjectId=o.ObjectId ORDER BY o.ObjectId;
-- RS6: acquisizione e ripristino; NON equivale a conformita' autorizzativa.
-- Campionamento finale dopo RS1-RS5 e prima della SELECT conclusiva.
SET @OpenTransactions = @@TRANCOUNT;
SET @TransactionState = XACT_STATE();
SET @ImplicitTransactions = CASE WHEN (@@OPTIONS & 2)=2 THEN 1 ELSE 0 END;
IF @OpenTransactions<>0 OR @TransactionState<>0 OR @ImplicitTransactions<>0
    THROW 53528,N'Contesto finale non conforme: chiudere la connessione dedicata.',1;
SELECT N'1.1' ScriptRevision,DB_NAME() DatabaseName,@@SPID SessionId,312 TargetLoginId,7 TargetDatabaseUserId,
 (SELECT COUNT(*) FROM @Ctx) ContextRows,(SELECT COUNT(*) FROM @Obj) ObjectsChecked,
 (SELECT COUNT(*) FROM @Col) ColumnsChecked,
 (SELECT COUNT(*) FROM @Obj o JOIN @Expected e ON e.ObjectId=o.ObjectId WHERE e.TypeCode='U' AND o.CanSelect=1) TablesSelectGranted,
 (SELECT COUNT(*) FROM @Obj o JOIN @Expected e ON e.ObjectId=o.ObjectId WHERE e.TypeCode='P' AND o.CanExecute=1) ProceduresExecuteGranted,
 (SELECT p.CanSelect FROM @Col p JOIN @Columns c ON c.ObjectId=p.ObjectId AND c.ColumnId=p.ColumnId
  WHERE c.ObjectId=1725965225 AND c.ColumnName COLLATE Latin1_General_100_BIN2=N'SecretHash') CanSelectSecretHash,
 (SELECT COUNT(*) FROM @Col WHERE CanSelect IS NULL OR CanUpdate IS NULL) ColumnRowsIndeterminate,
 (SELECT COUNT(*) FROM @Other) ExternalObjectsFound,
 @BeforeLoginId BeforeLoginId,SUSER_ID() AfterLoginId,@BeforeUserId BeforeUserId,USER_ID() AfterUserId,
 1 ContextRestored,@OpenTransactions OpenTransactions,@TransactionState TransactionState,
 @ImplicitTransactions ImplicitTransactions,
 CASE WHEN (SELECT COUNT(*) FROM @Ctx)=1 AND (SELECT COUNT(*) FROM @Obj)=20 AND (SELECT COUNT(*) FROM @Col)=40
      THEN 'EFFECTIVE_PERMISSIONS_CAPTURED' ELSE 'INVENTORY_INCOMPLETE' END Result;
