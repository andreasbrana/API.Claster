/* CLASTER - Verifica strutturale claster_security v1.0 (sola lettura).
   Eseguire nel DB di sviluppo/collaudo. Non visualizza hash o segreti.
   Utilizzabile anche prima dell'installazione: in tal caso si arresta dopo
   l'inventario iniziale se lo schema non esiste. Non costituisce un collaudo
   funzionale dei vincoli né delle future stored procedure. */
SET NOCOUNT ON;
SELECT DB_NAME() AS DatabaseName,
       SERVERPROPERTY('ProductVersion') AS ProductVersion,
       SERVERPROPERTY('Edition') AS Edition,
       d.compatibility_level AS CompatibilityLevel,
       d.collation_name AS DatabaseCollation,
       DATABASEPROPERTYEX(DB_NAME(), 'Updateability') AS Updateability,
       CASE WHEN EXISTS (SELECT 1 FROM sys.fn_helpcollations()
                         WHERE name = N'Latin1_General_100_BIN2') THEN 1 ELSE 0 END AS Bin2Available,
       SCHEMA_ID(N'claster_security') AS ExistingSchemaId
FROM sys.databases AS d WHERE d.database_id = DB_ID();

IF SCHEMA_ID(N'claster_security') IS NULL
BEGIN
    PRINT N'Schema non presente (condizione attesa prima della prima installazione).';
    RETURN;
END;

DECLARE @schemaId int = SCHEMA_ID(N'claster_security');

-- Conteggi strutturali: attesi 5, 40, 5, 2, 6, 30, 6, 7, 40.
SELECT
    (SELECT COUNT(*) FROM sys.tables WHERE schema_id = @schemaId) AS TablesCount,
    (SELECT COUNT(*) FROM sys.columns c JOIN sys.tables t ON c.object_id = t.object_id
        WHERE t.schema_id = @schemaId) AS ColumnsCount,
    (SELECT COUNT(*) FROM sys.key_constraints WHERE schema_id = @schemaId AND type = 'PK') AS PrimaryKeys,
    (SELECT COUNT(*) FROM sys.key_constraints WHERE schema_id = @schemaId AND type = 'UQ') AS UniqueConstraints,
    (SELECT COUNT(*) FROM sys.foreign_keys WHERE schema_id = @schemaId) AS ForeignKeys,
    (SELECT COUNT(*) FROM sys.check_constraints WHERE schema_id = @schemaId) AS CheckConstraints,
    (SELECT COUNT(*) FROM sys.default_constraints WHERE schema_id = @schemaId) AS DefaultConstraints,
    (SELECT COUNT(*) FROM sys.indexes i JOIN sys.tables t ON i.object_id = t.object_id
        WHERE t.schema_id = @schemaId AND i.index_id > 0 AND i.is_primary_key = 0
          AND i.is_unique_constraint = 0 AND i.is_hypothetical = 0) AS AdditionalIndexes,
    (SELECT COUNT(*) FROM sys.extended_properties ep JOIN sys.tables t ON ep.major_id = t.object_id
        WHERE t.schema_id = @schemaId AND ep.class = 1 AND ep.minor_id > 0
          AND ep.name = N'MS_Description') AS ColumnDescriptions;

-- Controlli di integrità: atteso nessun record.
SELECT N'CHECK' AS ConstraintType, name AS ConstraintName, is_disabled, is_not_trusted
FROM sys.check_constraints WHERE schema_id = @schemaId AND (is_disabled = 1 OR is_not_trusted = 1)
UNION ALL
SELECT N'FK', name, is_disabled, is_not_trusted
FROM sys.foreign_keys WHERE schema_id = @schemaId AND (is_disabled = 1 OR is_not_trusted = 1);

-- Metadati delle colonne, compresa la collation e le Extended Properties.
SELECT t.name AS TableName, c.column_id, c.name AS ColumnName, ty.name AS DataType,
       c.max_length AS MaxLengthBytes, c.precision, c.scale, c.is_nullable,
       c.collation_name, CONVERT(nvarchar(4000), ep.value) AS [Description]
FROM sys.tables AS t
JOIN sys.columns AS c ON t.object_id = c.object_id
JOIN sys.types AS ty ON c.user_type_id = ty.user_type_id
LEFT JOIN sys.extended_properties AS ep ON ep.class = 1 AND ep.major_id = c.object_id
    AND ep.minor_id = c.column_id AND ep.name = N'MS_Description'
WHERE t.schema_id = @schemaId
ORDER BY t.name, c.column_id;

-- Catalogo iniziale e conteggi: nessun valore di credenziale viene restituito.
IF OBJECT_ID(N'claster_security.Permission', N'U') IS NOT NULL
   AND OBJECT_ID(N'claster_security.ApiClient', N'U') IS NOT NULL
   AND OBJECT_ID(N'claster_security.ApiKeyCredential', N'U') IS NOT NULL
   AND OBJECT_ID(N'claster_security.ApiKeyPermission', N'U') IS NOT NULL
   AND OBJECT_ID(N'claster_security.ApiKeyAuditLog', N'U') IS NOT NULL
BEGIN
    EXEC sys.sp_executesql N'
    SELECT PermissionCode, DisplayName, Description
    FROM [claster_security].[Permission] ORDER BY PermissionCode;
    SELECT N''ApiClient'' AS TableName, COUNT_BIG(*) AS [RecordCount] FROM [claster_security].[ApiClient]
    UNION ALL SELECT N''ApiKeyCredential'', COUNT_BIG(*) FROM [claster_security].[ApiKeyCredential]
    UNION ALL SELECT N''Permission'', COUNT_BIG(*) FROM [claster_security].[Permission]
    UNION ALL SELECT N''ApiKeyPermission'', COUNT_BIG(*) FROM [claster_security].[ApiKeyPermission]
    UNION ALL SELECT N''ApiKeyAuditLog'', COUNT_BIG(*) FROM [claster_security].[ApiKeyAuditLog];';
END
ELSE
    PRINT N'Schema incompleto: evitare di rieseguire automaticamente il DDL.';
