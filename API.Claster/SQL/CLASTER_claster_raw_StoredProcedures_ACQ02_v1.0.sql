-- CLASTER ACQ.02 - Installazione della procedura di registrazione RAW.
-- Eseguire esclusivamente nell'ambiente isolato autorizzato, con una nuova sessione DBA.
-- Non crea/alterata tabelle o schemi, non modifica dati, non concede privilegi.
SET NOCOUNT ON;
SET XACT_ABORT ON;

DECLARE @ExpectedDatabase sysname = N'<DATABASE_DI_COLLAUDO>';
DECLARE @ConfirmInstall bit = 0;

IF @ConfirmInstall <> 1 OR DB_NAME() <> @ExpectedDatabase
    THROW 54000, N'Database non confermato o installazione non autorizzata.', 1;
IF @@TRANCOUNT <> 0 OR (@@OPTIONS & 2) = 2
    THROW 54001, N'Usare una sessione senza transazioni aperte o implicite.', 1;
IF DATABASEPROPERTYEX(DB_NAME(), 'Updateability') <> 'READ_WRITE'
    THROW 54002, N'Database non scrivibile.', 1;

DECLARE @TableId int = OBJECT_ID(N'claster_raw.PayloadReception', N'U');
IF @TableId IS NULL
    THROW 54003, N'Tabella PayloadReception assente o non visibile. Verificare il DDL.', 1;

-- Controlla i tipi, le dimensioni, la nullabilita e l'identita del DDL di riferimento.
DECLARE @Expected TABLE (
    ColumnName sysname, TypeName sysname, MaxLength smallint,
    ScaleValue tinyint NULL, IsNullable bit, IsIdentity bit
);
INSERT @Expected VALUES
    (N'ReceptionId',N'bigint',8,NULL,0,1),
    (N'ReceivedAt',N'datetime2',8,7,0,0),
    (N'RawPayload',N'varbinary',-1,NULL,0,0),
    (N'ContentHash',N'binary',32,NULL,0,0),
    (N'ClaimedRunId',N'nvarchar',-1,NULL,1,0),
    (N'RunId',N'uniqueidentifier',16,NULL,1,0),
    (N'SchemaRevisionId',N'bigint',8,NULL,1,0),
    (N'ValidationProfile',N'nvarchar',-1,NULL,1,0),
    (N'ValidationStatus',N'varchar',16,NULL,0,0),
    (N'ProcessingStatus',N'varchar',16,NULL,0,0),
    (N'ValidationDetails',N'nvarchar',-1,NULL,1,0),
    (N'ProcessedAt',N'datetime2',8,7,1,0);

IF EXISTS (
    SELECT 1 FROM @Expected AS e
    WHERE NOT EXISTS (
        SELECT 1 FROM sys.columns AS c
        WHERE c.object_id = @TableId AND c.name = e.ColumnName
          AND c.system_type_id = TYPE_ID(e.TypeName)
          AND c.max_length = e.MaxLength
          AND (e.ScaleValue IS NULL OR c.scale = e.ScaleValue)
          AND c.is_nullable = e.IsNullable AND c.is_identity = e.IsIdentity
          AND c.is_computed = 0
    )
)
    THROW 54004, N'Colonne PayloadReception non conformi al DDL di riferimento.', 1;

IF NOT EXISTS (
    SELECT 1 FROM sys.indexes AS i
    JOIN sys.index_columns AS ic ON ic.object_id=i.object_id AND ic.index_id=i.index_id
    JOIN sys.columns AS c ON c.object_id=ic.object_id AND c.column_id=ic.column_id
    WHERE i.object_id=@TableId AND i.is_primary_key=1 AND i.is_disabled=0
      AND ic.key_ordinal=1 AND c.name=N'ReceptionId'
      AND NOT EXISTS (
          SELECT 1 FROM sys.index_columns AS other
          WHERE other.object_id=i.object_id AND other.index_id=i.index_id
            AND other.key_ordinal>1
      )
)
    THROW 54005, N'Chiave primaria ReceptionId non conforme.', 1;

IF EXISTS (SELECT 1 FROM sys.triggers WHERE parent_id=@TableId AND is_disabled=0)
    THROW 54006, N'Trigger attivi: verificare prima del deployment.', 1;

IF OBJECT_ID(N'claster_raw.usp_RegisterPayloadReception') IS NOT NULL
    THROW 54007, N'Procedura gia presente: nessuna sovrascrittura automatica.', 1;

BEGIN TRY
    BEGIN TRANSACTION;
    EXEC sys.sp_executesql N'
CREATE PROCEDURE [claster_raw].[usp_RegisterPayloadReception]
    @ReceivedAt datetime2(7),
    @RawPayload varbinary(max)
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT OFF;
    IF @@TRANCOUNT <> 0 OR (@@OPTIONS & 2) = 2
        THROW 54010, N''INVALID_TRANSACTION_CONTEXT'', 1;
    SET XACT_ABORT ON;

    IF @ReceivedAt IS NULL OR @RawPayload IS NULL OR DATALENGTH(@RawPayload) > 1048576
        THROW 54011, N''INVALID_RAW_RECEPTION'', 1;

    DECLARE @ReceptionId bigint;
    BEGIN TRY
        BEGIN TRANSACTION;

        -- HASHBYTES opera direttamente sui byte originali, non sul testo JSON.
        INSERT [claster_raw].[PayloadReception]
            ([ReceivedAt], [RawPayload], [ContentHash],
             [ValidationStatus], [ProcessingStatus])
        VALUES
            (@ReceivedAt, @RawPayload, HASHBYTES(''SHA2_256'', @RawPayload),
             ''PENDING'', ''PENDING'');

        SET @ReceptionId = CONVERT(bigint, SCOPE_IDENTITY());
        COMMIT TRANSACTION;
        SELECT @ReceptionId AS ReceptionId;
    END TRY
    BEGIN CATCH
        IF XACT_STATE() <> 0 ROLLBACK TRANSACTION;
        THROW;
    END CATCH;
END;';
    COMMIT TRANSACTION;
    PRINT N'Procedura RAW installata. Verificare autorizzazioni e collaudo.';
END TRY
BEGIN CATCH
    IF XACT_STATE() <> 0 ROLLBACK TRANSACTION;
    THROW;
END CATCH;
