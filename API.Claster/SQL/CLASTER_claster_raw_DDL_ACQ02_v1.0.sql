-- CLASTER - ACQ.02.1.3 - Installazione della tabella RAW, revisione 1.0.
-- DDL conforme a CreazioneTabelle.sql, limitato a claster_raw.PayloadReception.
-- Compatibilita locale: SQL Server 2017 / 140; eccezione limitata al RAW.
-- Eseguire esclusivamente nell'ambiente di collaudo autorizzato.
-- Non crea schemi, non modifica oggetti esistenti, non concede privilegi.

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
   OR CONVERT(nvarchar(128), SERVERPROPERTY('ServerName')) IS NULL
   OR CONVERT(nvarchar(128), SERVERPROPERTY('ServerName')) <> @ExpectedServer
    THROW 54100, N'Ambiente non confermato o installazione non autorizzata.', 1;

IF @@TRANCOUNT <> 0 OR (@@OPTIONS & 2) = 2
    THROW 54101, N'Usare una sessione senza transazioni aperte o implicite.', 1;

IF TRY_CONVERT(int, SERVERPROPERTY('ProductMajorVersion')) IS NULL
   OR TRY_CONVERT(int, SERVERPROPERTY('ProductMajorVersion')) < 14
   OR NOT EXISTS (SELECT 1 FROM sys.databases
                  WHERE database_id = DB_ID() AND compatibility_level >= 140)
    THROW 54102, N'ACQ.02 richiede SQL Server 2017 o successivo, compatibility >= 140.', 1;

IF ISNULL(CONVERT(nvarchar(60), DATABASEPROPERTYEX(DB_NAME(),'Updateability')), N'') <> N'READ_WRITE'
    THROW 54103, N'Database non scrivibile.', 1;

IF ISNULL(HAS_PERMS_BY_NAME(DB_NAME(),'DATABASE','VIEW DEFINITION'),0) <> 1
   OR ISNULL(HAS_PERMS_BY_NAME(DB_NAME(),'DATABASE','CREATE TABLE'),0) <> 1
   OR ISNULL(HAS_PERMS_BY_NAME(N'claster_raw','SCHEMA','ALTER'),0) <> 1
    THROW 54104, N'Privilegi DBA insufficienti per la verifica e l''installazione.', 1;

IF NOT EXISTS (SELECT 1 FROM sys.schemas
               WHERE name=N'claster_raw' AND principal_id=DATABASE_PRINCIPAL_ID(N'dbo'))
    THROW 54105, N'Schema claster_raw assente o proprietario diverso da dbo.', 1;

BEGIN TRY
    BEGIN TRANSACTION;

    DECLARE @LockResult int;
    EXEC @LockResult = sys.sp_getapplock
        @Resource=N'CLASTER:deploy:ACQ02:PayloadReception',
        @LockMode='Exclusive', @LockOwner='Transaction',
        @LockTimeout=15000, @DbPrincipal='public';

    IF @LockResult IS NULL OR @LockResult < 0
        THROW 54106, N'Lock di deployment non acquisito.', 1;

    IF OBJECT_ID(N'claster_raw.PayloadReception') IS NOT NULL
       OR OBJECT_ID(N'claster_raw.usp_RegisterPayloadReception') IS NOT NULL
        THROW 54107, N'Oggetti gia presenti: nessuna modifica automatica.', 1;

    CREATE TABLE [claster_raw].[PayloadReception] (
        [ReceptionId] bigint IDENTITY(1,1) NOT NULL,
        [ReceivedAt] datetime2(7) NOT NULL,
        [RawPayload] varbinary(max) NOT NULL,
        [ContentHash] binary(32) NOT NULL,
        [ClaimedRunId] nvarchar(max) NULL,
        [RunId] uniqueidentifier NULL,
        [SchemaRevisionId] bigint NULL,
        [ValidationProfile] nvarchar(max) NULL,
        [ValidationStatus] varchar(16) COLLATE Latin1_General_100_BIN2 NOT NULL
            CONSTRAINT [DF_PayloadReception_ValidationStatus] DEFAULT ('PENDING'),
        [ProcessingStatus] varchar(16) COLLATE Latin1_General_100_BIN2 NOT NULL
            CONSTRAINT [DF_PayloadReception_ProcessingStatus] DEFAULT ('PENDING'),
        [ValidationDetails] nvarchar(max) NULL,
        [ProcessedAt] datetime2(7) NULL,
        CONSTRAINT [PK_PayloadReception] PRIMARY KEY CLUSTERED ([ReceptionId])
    );

    COMMIT TRANSACTION;
END TRY
BEGIN CATCH
    IF XACT_STATE() <> 0 ROLLBACK TRANSACTION;
    THROW;
END CATCH;

SELECT DB_NAME() AS DatabaseName,
       OBJECT_ID(N'claster_raw.PayloadReception', N'U') AS PayloadReceptionObjectId,
       (SELECT COUNT(*) FROM sys.columns
        WHERE object_id=OBJECT_ID(N'claster_raw.PayloadReception', N'U')) AS ColumnCount,
       (SELECT COUNT(*) FROM sys.indexes
        WHERE object_id=OBJECT_ID(N'claster_raw.PayloadReception', N'U')
          AND is_primary_key=1 AND is_disabled=0) AS PrimaryKeyCount,
       (SELECT COUNT_BIG(*) FROM [claster_raw].[PayloadReception]) AS ReceptionCount;
