-- CLASTER - ACQ.02.3.3.2 / ACQ.02.3.3.3
-- Creazione utente e ruoli applicativi e concessione dei privilegi minimi.
-- Eseguire come DBA esclusivamente sul server di collaudo autorizzato.
-- Non modifica login e ruoli esistenti, oggetti o dati applicativi.
-- Non contiene password. Non concede privilegi su claster_security.
SET NOCOUNT ON;
SET XACT_ABORT ON;

-- Configurare esplicitamente l'ambiente autorizzato.
DECLARE @ExpectedDatabase sysname = NULL;
DECLARE @ExpectedServer sysname = NULL;
DECLARE @ConfirmInstall bit = 0;

IF ISNULL(@ConfirmInstall, 0) <> 1
   OR NULLIF(LTRIM(RTRIM(@ExpectedDatabase)), N'') IS NULL
   OR NULLIF(LTRIM(RTRIM(@ExpectedServer)), N'') IS NULL
   OR DB_NAME() <> @ExpectedDatabase
   OR @ExpectedServer = N'<SERVER_DI_COLLAUDO>'
   OR ISNULL(CONVERT(nvarchar(128),SERVERPROPERTY('ServerName')),N'') <> @ExpectedServer
    THROW 54200, N'Ambiente non confermato o installazione non autorizzata.', 1;

IF @@TRANCOUNT <> 0 OR (@@OPTIONS & 2) = 2
    THROW 54201, N'Usare una sessione senza transazioni aperte o implicite.', 1;
IF ISNULL(IS_SRVROLEMEMBER(N'sysadmin'),0) <> 1
    THROW 54202, N'Eseguire con una sessione DBA autorizzata.', 1;

DECLARE @LoginSid varbinary(85);
SELECT @LoginSid = sid FROM sys.sql_logins
WHERE name=N'claster_api' AND is_disabled=0 AND is_policy_checked=1;

IF @LoginSid IS NULL
    THROW 54203, N'Login claster_api assente, disabilitato o password policy non attiva.', 1;

IF EXISTS (SELECT 1 FROM sys.server_role_members AS rm
           JOIN sys.server_principals AS p ON p.principal_id=rm.member_principal_id
           WHERE p.sid=@LoginSid)
   OR EXISTS (SELECT 1 FROM sys.databases WHERE owner_sid=@LoginSid)
   OR EXISTS (SELECT 1 FROM sys.server_permissions AS p
              JOIN sys.server_principals AS sp ON sp.principal_id=p.grantee_principal_id
              WHERE sp.sid=@LoginSid
                AND NOT (p.class=100 AND p.permission_name=N'CONNECT SQL' AND p.state='G'))
    THROW 54204, N'Login con ruoli, proprieta o permessi server inattesi.', 1;

IF OBJECT_ID(N'claster_raw.PayloadReception',N'U') IS NULL
   OR OBJECT_ID(N'claster_raw.usp_RegisterPayloadReception',N'P') IS NULL
   OR OBJECT_ID(N'claster.PayloadJsonStaging',N'U') IS NULL
    THROW 54205, N'Oggetti RAW o staging mancanti.', 1;

IF EXISTS (
    SELECT 1 FROM sys.objects AS o
    JOIN sys.schemas AS s ON s.schema_id=o.schema_id
    WHERE o.object_id IN (OBJECT_ID(N'claster_raw.PayloadReception',N'U'),
                          OBJECT_ID(N'claster_raw.usp_RegisterPayloadReception',N'P'))
      AND COALESCE(o.principal_id,s.principal_id) <> DATABASE_PRINCIPAL_ID(N'dbo')
)
    THROW 54206, N'Ownership chaining RAW non conforme.', 1;

IF OBJECT_ID(N'claster_serving.vw_PayloadRunStatus') IS NOT NULL
   AND OBJECT_ID(N'claster_serving.vw_PayloadRunStatus',N'V') IS NULL
    THROW 54207, N'Esiste un oggetto di stato con tipo inatteso.', 1;

BEGIN TRY
    BEGIN TRANSACTION;

    DECLARE @LockResult int;
    EXEC @LockResult = sys.sp_getapplock
        @Resource=N'CLASTER:deploy:ACQ02:RuntimePermissions',
        @LockMode='Exclusive', @LockOwner='Transaction',
        @LockTimeout=15000, @DbPrincipal='public';
    IF @LockResult IS NULL OR @LockResult < 0
        THROW 54208, N'Lock di deployment non acquisito.', 1;

    IF EXISTS (SELECT 1 FROM sys.database_principals
               WHERE sid=@LoginSid OR name IN
               (N'claster_api',N'claster_raw_executor',
                N'claster_staging_runtime',N'claster_serving_reader'))
        THROW 54209, N'Utente o ruoli gia esistenti: verificare senza sovrascrivere.', 1;

    -- DDL e GRANT nello stesso ambito transazionale.
    EXEC sys.sp_executesql N'
        CREATE USER [claster_api] FOR LOGIN [claster_api] WITH DEFAULT_SCHEMA=[dbo];
        CREATE ROLE [claster_raw_executor] AUTHORIZATION [dbo];
        CREATE ROLE [claster_staging_runtime] AUTHORIZATION [dbo];
        CREATE ROLE [claster_serving_reader] AUTHORIZATION [dbo];

        GRANT CONNECT TO [claster_api];
        GRANT EXECUTE ON OBJECT::[claster_raw].[usp_RegisterPayloadReception]
            TO [claster_raw_executor];
        GRANT SELECT, INSERT, DELETE ON OBJECT::[claster].[PayloadJsonStaging]
            TO [claster_staging_runtime];

        ALTER ROLE [claster_raw_executor] ADD MEMBER [claster_api];
        ALTER ROLE [claster_staging_runtime] ADD MEMBER [claster_api];
    ';

    DECLARE @StatusViewAvailable bit = 0;
    IF OBJECT_ID(N'claster_serving.vw_PayloadRunStatus',N'V') IS NOT NULL
    BEGIN
        EXEC sys.sp_executesql N'
            GRANT SELECT ON OBJECT::[claster_serving].[vw_PayloadRunStatus]
                TO [claster_serving_reader];
            ALTER ROLE [claster_serving_reader] ADD MEMBER [claster_api];
        ';
        SET @StatusViewAvailable = 1;
    END;

    COMMIT TRANSACTION;

    SELECT DB_NAME() AS DatabaseName,
           DATABASE_PRINCIPAL_ID(N'claster_api') AS DatabaseUserId,
           @StatusViewAvailable AS StatusViewAvailable,
           N'INSTALLED' AS InstallationResult;
END TRY
BEGIN CATCH
    IF XACT_STATE() <> 0 ROLLBACK TRANSACTION;
    THROW;
END CATCH;

SELECT r.name AS RoleName,m.name AS MemberName
FROM sys.database_role_members AS rm
JOIN sys.database_principals AS r ON r.principal_id=rm.role_principal_id
JOIN sys.database_principals AS m ON m.principal_id=rm.member_principal_id
WHERE m.name=N'claster_api'
ORDER BY r.name;

SELECT dp.name AS PrincipalName,p.class_desc AS PermissionClass,
       p.permission_name AS PermissionName,p.state_desc AS PermissionState,
       CASE WHEN p.class=1 THEN OBJECT_SCHEMA_NAME(p.major_id)+N'.'+OBJECT_NAME(p.major_id)
            WHEN p.class=0 THEN DB_NAME() END AS SecurableName
FROM sys.database_permissions AS p
JOIN sys.database_principals AS dp ON dp.principal_id=p.grantee_principal_id
WHERE dp.name IN (N'claster_api',N'claster_raw_executor',
                  N'claster_staging_runtime',N'claster_serving_reader')
ORDER BY dp.name,p.permission_name;

-- La verifica dei privilegi effettivi (incluso public) richiede una nuova
-- connessione reale come claster_api; non cambiare ancora la connection string.
-- Se StatusViewAvailable=0, endpoint status non collaudabile in questa fase.
