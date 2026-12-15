-- Installazione separata dello staging attualmente utilizzato da API.Claster.
-- Eseguire nel database configurato da ConnectionStrings:ClasterSqlServer,
-- previa verifica del DBA. Non modifica gli schemi claster_raw/core/serving.
-- Se la tabella esiste, ne controlla i requisiti minimi senza alterarla.

SET XACT_ABORT ON;

BEGIN TRY
    BEGIN TRANSACTION;

    IF SCHEMA_ID(N'claster') IS NULL
        EXEC sys.sp_executesql N'CREATE SCHEMA [claster] AUTHORIZATION dbo;';

    IF OBJECT_ID(N'claster.PayloadJsonStaging', N'U') IS NULL
    BEGIN
        EXEC sys.sp_executesql N'
            CREATE TABLE [claster].[PayloadJsonStaging] (
                [id] uniqueidentifier NOT NULL,
                [PayloadJson] nvarchar(max) NOT NULL,
                CONSTRAINT [PK_PayloadJsonStaging] PRIMARY KEY ([id]),
                CONSTRAINT [CK_PayloadJsonStaging_Json]
                    CHECK (ISJSON([PayloadJson]) = 1)
            );';
    END;

    DECLARE @TableId int = OBJECT_ID(N'claster.PayloadJsonStaging', N'U');

    IF NOT EXISTS (
        SELECT 1 FROM sys.columns
        WHERE object_id = @TableId AND name = N'id'
          AND system_type_id = TYPE_ID(N'uniqueidentifier')
          AND is_nullable = 0 AND is_computed = 0
    )
        THROW 51010, N'PayloadJsonStaging.id deve essere uniqueidentifier NOT NULL.', 1;

    IF NOT EXISTS (
        SELECT 1 FROM sys.columns
        WHERE object_id = @TableId AND name = N'PayloadJson'
          AND system_type_id = TYPE_ID(N'nvarchar')
          AND max_length = -1 AND is_nullable = 0 AND is_computed = 0
    )
        THROW 51011, N'PayloadJsonStaging.PayloadJson deve essere nvarchar(max) NOT NULL.', 1;

    -- Richiede una chiave univoca non filtrata costituita dal solo id.
    IF NOT EXISTS (
        SELECT 1
        FROM sys.indexes AS i
        INNER JOIN sys.index_columns AS ic
          ON ic.object_id = i.object_id AND ic.index_id = i.index_id
        INNER JOIN sys.columns AS c
          ON c.object_id = ic.object_id AND c.column_id = ic.column_id
        WHERE i.object_id = @TableId AND i.is_unique = 1
          AND i.is_disabled = 0 AND i.is_hypothetical = 0 AND i.has_filter = 0
          AND ic.key_ordinal = 1 AND c.name = N'id'
          AND NOT EXISTS (
              SELECT 1 FROM sys.index_columns AS other
              WHERE other.object_id = i.object_id AND other.index_id = i.index_id
                AND other.key_ordinal > 1
          )
    )
        THROW 51012, N'PayloadJsonStaging richiede una chiave univoca su id.', 1;

    COMMIT TRANSACTION;
END TRY
BEGIN CATCH
    IF XACT_STATE() <> 0 ROLLBACK TRANSACTION;
    THROW;
END CATCH;
