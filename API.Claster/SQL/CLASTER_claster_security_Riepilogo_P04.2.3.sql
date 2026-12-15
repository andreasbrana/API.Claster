/* CLASTER - P04.2.3 - Riepilogo dei result set 2, 3 e 5
   Derivato dalla verifica strutturale P04.2 v1.0.
   Sola lettura delle tabelle di sistema; nessuna modifica persistente.
   Eseguire come unico batch nel database autorizzato. */
SET NOCOUNT ON;

-- Configurare esplicitamente il database autorizzato.
DECLARE @ExpectedDatabase sysname = NULL;
DECLARE @SchemaId int=SCHEMA_ID(N'claster_security');
DECLARE @Expected TABLE (ProcedureName sysname PRIMARY KEY);
INSERT INTO @Expected VALUES (N'usp_CreateApiClient'),(N'usp_SetApiClientEnabled'),(N'usp_UpdateApiClientMetadata');
DECLARE @ProcedureResults TABLE (
    ProcedureName sysname, ObjectId int, UsesAnsiNulls bit,
    UsesQuotedIdentifier bit, ExecuteAsPrincipalId int,
    [Description] nvarchar(4000), Revision nvarchar(30), Result varchar(4)
);
DECLARE @ParameterResults TABLE (
    ProcedureName sysname, ParameterId int, ParameterName sysname,
    TypeName sysname, MaxBytes int, IsOutput bit, Result varchar(4)
);
-- Attese 3 righe, tutte PASS; 2 Extended Properties per procedura.
INSERT INTO @ProcedureResults (ProcedureName, ObjectId, UsesAnsiNulls, UsesQuotedIdentifier, ExecuteAsPrincipalId, [Description], Revision, Result)
SELECT e.ProcedureName, p.object_id AS ObjectId, m.uses_ansi_nulls AS UsesAnsiNulls,
       m.uses_quoted_identifier AS UsesQuotedIdentifier, m.execute_as_principal_id AS ExecuteAsPrincipalId,
       CONVERT(nvarchar(4000),ds.value) AS [Description], CONVERT(nvarchar(30),rv.value) AS Revision,
       CASE WHEN p.object_id IS NOT NULL AND m.definition IS NOT NULL AND m.uses_ansi_nulls=1
              AND m.uses_quoted_identifier=1 AND m.execute_as_principal_id IS NULL
              AND ds.value IS NOT NULL AND CONVERT(nvarchar(30),rv.value)=N'1.0'
            THEN 'PASS' ELSE 'FAIL' END AS Result
FROM @Expected e
LEFT JOIN sys.procedures p ON p.schema_id=@SchemaId AND p.name=e.ProcedureName AND p.type='P'
LEFT JOIN sys.sql_modules m ON m.object_id=p.object_id
LEFT JOIN sys.extended_properties ds ON ds.class=1 AND ds.major_id=p.object_id AND ds.minor_id=0 AND ds.name=N'MS_Description'
LEFT JOIN sys.extended_properties rv ON rv.class=1 AND rv.major_id=p.object_id AND rv.minor_id=0 AND rv.name=N'CLASTER_SP_Revision'
;
DECLARE @Params TABLE (ProcedureName sysname, ParameterId int, ParameterName sysname, TypeName sysname, MaxBytes int);
INSERT INTO @Params VALUES
    (N'usp_CreateApiClient',1,N'@ClientId',N'nvarchar',-1),
    (N'usp_CreateApiClient',2,N'@DisplayName',N'nvarchar',-1),
    (N'usp_CreateApiClient',3,N'@Description',N'nvarchar',-1),
    (N'usp_CreateApiClient',4,N'@CorrelationId',N'uniqueidentifier',16),
    (N'usp_SetApiClientEnabled',1,N'@ClientId',N'nvarchar',-1),
    (N'usp_SetApiClientEnabled',2,N'@Enabled',N'int',4),
    (N'usp_SetApiClientEnabled',3,N'@ExpectedRowVersion',N'varbinary',-1),
    (N'usp_SetApiClientEnabled',4,N'@Reason',N'nvarchar',-1),
    (N'usp_SetApiClientEnabled',5,N'@CorrelationId',N'uniqueidentifier',16),
    (N'usp_UpdateApiClientMetadata',1,N'@ClientId',N'nvarchar',-1),
    (N'usp_UpdateApiClientMetadata',2,N'@DisplayName',N'nvarchar',-1),
    (N'usp_UpdateApiClientMetadata',3,N'@Description',N'nvarchar',-1),
    (N'usp_UpdateApiClientMetadata',4,N'@ExpectedRowVersion',N'varbinary',-1),
    (N'usp_UpdateApiClientMetadata',5,N'@CorrelationId',N'uniqueidentifier',16);
-- Attese 14 righe PASS; non verifica i default T-SQL, né il comportamento runtime.
;WITH Actual AS (
    SELECT p.name AS ProcedureName, a.parameter_id AS ParameterId, a.name AS ParameterName,
           t.name AS TypeName, a.max_length AS MaxBytes, a.is_output AS IsOutput
    FROM sys.procedures p JOIN @Expected e ON e.ProcedureName=p.name
    JOIN sys.parameters a ON a.object_id=p.object_id
    JOIN sys.types t ON t.user_type_id=a.user_type_id
    WHERE p.schema_id=@SchemaId AND a.parameter_id>0
)
INSERT INTO @ParameterResults (ProcedureName, ParameterId, ParameterName, TypeName, MaxBytes, IsOutput, Result)
SELECT COALESCE(x.ProcedureName,a.ProcedureName) AS ProcedureName,
       COALESCE(x.ParameterId,a.ParameterId) AS ParameterId, a.ParameterName, a.TypeName, a.MaxBytes, a.IsOutput,
       CASE WHEN x.ParameterName=a.ParameterName AND x.TypeName=a.TypeName
              AND x.MaxBytes=a.MaxBytes AND a.IsOutput=0 THEN 'PASS' ELSE 'FAIL' END AS Result
FROM @Params x FULL OUTER JOIN Actual a ON x.ProcedureName=a.ProcedureName AND x.ParameterId=a.ParameterId
;

DECLARE @ProceduresPass int = (SELECT COUNT(*) FROM @ProcedureResults WHERE Result='PASS');
DECLARE @ProceduresTotal int = (SELECT COUNT(*) FROM @ProcedureResults);
DECLARE @ParametersPass int = (SELECT COUNT(*) FROM @ParameterResults WHERE Result='PASS');
DECLARE @ParametersTotal int = (SELECT COUNT(*) FROM @ParameterResults);
DECLARE @TablesCount int, @ColumnsCount int;
SELECT @TablesCount=COUNT(DISTINCT t.object_id), @ColumnsCount=COUNT(c.column_id)
FROM sys.tables t JOIN sys.columns c ON c.object_id=t.object_id WHERE t.schema_id=@SchemaId;

SELECT DB_NAME() AS DatabaseName,
       @ProceduresPass AS ProceduresPass,
       @ProceduresTotal AS ProceduresTotal,
       @ProceduresTotal-@ProceduresPass AS ProceduresFail,
       @ParametersPass AS ParametersPass,
       @ParametersTotal AS ParametersTotal,
       @ParametersTotal-@ParametersPass AS ParametersFail,
       @TablesCount AS TablesCount,
       @ColumnsCount AS ColumnsCount,
       CASE WHEN NULLIF(LTRIM(RTRIM(@ExpectedDatabase)), N'') IS NOT NULL
                 AND DB_NAME() COLLATE Latin1_General_100_BIN2=@ExpectedDatabase COLLATE Latin1_General_100_BIN2
                 AND @SchemaId IS NOT NULL
                 AND @ProceduresPass=3 AND @ProceduresTotal=3
                 AND @ParametersPass=14 AND @ParametersTotal=14
                 AND @TablesCount=5 AND @ColumnsCount=40
            THEN 'PASS' ELSE 'FAIL' END AS Result;
