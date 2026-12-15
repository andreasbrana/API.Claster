IF TRY_CONVERT(int, SERVERPROPERTY('ProductMajorVersion')) < 16 OR TRY_CONVERT(int, SERVERPROPERTY('ProductMajorVersion')) IS NULL
    THROW 51000, N'Richiesto SQL Server 2022 (16.x) o successivo, previa approvazione DBA.', 1;
IF NOT EXISTS (SELECT 1 FROM sys.databases WHERE database_id = DB_ID() AND compatibility_level = 160)
    THROW 51000, N'Compatibility level 160 richiesto. Nessuna modifica automatica.', 1;

BEGIN TRY
    BEGIN TRANSACTION;
DECLARE @LockResult int;
EXEC @LockResult = sys.sp_getapplock @Resource=N'CLASTER:deploy:DB-D08', @LockMode='Exclusive', @LockOwner='Transaction', @LockTimeout=15000, @DbPrincipal='public';
IF @LockResult IS NULL OR @LockResult < 0 THROW 51003, N'Lock di deployment non acquisito.', 1;
IF EXISTS (SELECT 1 FROM sys.schemas WHERE name IN (N'claster_raw',N'claster_core',N'claster_serving'))
    THROW 51002, N'Schemi CLASTER gia presenti: installazione iniziale non consentita. Usare verifica o migrazione.', 1;

IF @@TRANCOUNT <> 1 OR XACT_STATE() <> 1 THROW 51001, N'Modulo da eseguire nel driver DB-D08, non autonomamente.', 1;
EXEC sys.sp_executesql N'CREATE SCHEMA [claster_raw] AUTHORIZATION dbo;';
EXEC sys.sp_executesql N'CREATE SCHEMA [claster_core] AUTHORIZATION dbo;';
EXEC sys.sp_executesql N'CREATE SCHEMA [claster_serving] AUTHORIZATION dbo;';
    COMMIT TRANSACTION;
    PRINT N'Deployment DB-D08 completato. Verificare output e procedere al collaudo.';
END TRY
BEGIN CATCH
    IF XACT_STATE() <> 0 ROLLBACK TRANSACTION;
    THROW;
END CATCH;