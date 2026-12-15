/* CLASTER - P04.3 - Verifica strutturale v1.1. Sola lettura, un result set.
   Verifica metadati, non il comportamento runtime o l'identita del sorgente.
   Rev. 1.1: normalizzazione esplicita dei metadati testuali alla collation
   del database corrente, inclusi i risultati della funzione DMF.
   Nessuna modifica alle procedure (rev. 1.0), ai dati o alla collation. */
SET NOCOUNT ON;

-- Configurare esplicitamente il database autorizzato.
DECLARE @ExpectedDatabase sysname = NULL;
DECLARE @SchemaId int=SCHEMA_ID(N'claster_security');
DECLARE @Expected TABLE (Name sysname PRIMARY KEY);
INSERT @Expected VALUES (N'usp_CreateApiKeyCredential'),(N'usp_AssignApiKeyPermission'),(N'usp_RemoveApiKeyPermission');
DECLARE @P TABLE (Name sysname, ObjectId int NULL, Result varchar(4));
INSERT @P
SELECT e.Name,p.object_id,CASE WHEN p.object_id IS NOT NULL AND m.definition IS NOT NULL
 AND m.uses_ansi_nulls=1 AND m.uses_quoted_identifier=1 AND m.execute_as_principal_id IS NULL
 AND ds.value IS NOT NULL AND CONVERT(nvarchar(30),rv.value)=N'1.0' THEN 'PASS' ELSE 'FAIL' END
FROM @Expected e LEFT JOIN sys.procedures p ON p.schema_id=@SchemaId AND p.name COLLATE DATABASE_DEFAULT=e.Name AND p.type='P'
LEFT JOIN sys.sql_modules m ON m.object_id=p.object_id
LEFT JOIN sys.extended_properties ds ON ds.class=1 AND ds.major_id=p.object_id AND ds.minor_id=0 AND ds.name=N'MS_Description'
LEFT JOIN sys.extended_properties rv ON rv.class=1 AND rv.major_id=p.object_id AND rv.minor_id=0 AND rv.name=N'CLASTER_SP_Revision';
DECLARE @E TABLE (Name sysname, Pos int, Param sysname, Typ sysname, Bytes int, Scale int);
INSERT @E VALUES
(N'usp_CreateApiKeyCredential',1,N'@KeyId',N'nvarchar',-1,0),
(N'usp_CreateApiKeyCredential',2,N'@ClientId',N'nvarchar',-1,0),
(N'usp_CreateApiKeyCredential',3,N'@SecretHash',N'varbinary',-1,0),
(N'usp_CreateApiKeyCredential',4,N'@Description',N'nvarchar',-1,0),
(N'usp_CreateApiKeyCredential',5,N'@ExpiresAtUtc',N'datetimeoffset',10,7),
(N'usp_CreateApiKeyCredential',6,N'@ReplacesKeyId',N'nvarchar',-1,0),
(N'usp_CreateApiKeyCredential',7,N'@CorrelationId',N'uniqueidentifier',16,0),
(N'usp_AssignApiKeyPermission',1,N'@KeyId',N'nvarchar',-1,0),
(N'usp_AssignApiKeyPermission',2,N'@PermissionCode',N'nvarchar',-1,0),
(N'usp_AssignApiKeyPermission',3,N'@ExpectedRowVersion',N'varbinary',-1,0),
(N'usp_AssignApiKeyPermission',4,N'@CorrelationId',N'uniqueidentifier',16,0),
(N'usp_RemoveApiKeyPermission',1,N'@KeyId',N'nvarchar',-1,0),
(N'usp_RemoveApiKeyPermission',2,N'@PermissionCode',N'nvarchar',-1,0),
(N'usp_RemoveApiKeyPermission',3,N'@ExpectedRowVersion',N'varbinary',-1,0),
(N'usp_RemoveApiKeyPermission',4,N'@CorrelationId',N'uniqueidentifier',16,0);
DECLARE @A TABLE (Name sysname, Pos int, Param sysname, Result varchar(4));
;WITH Actual AS (SELECT p.Name,a.parameter_id AS Pos,a.name COLLATE DATABASE_DEFAULT AS Param,t.name COLLATE DATABASE_DEFAULT AS Typ,a.max_length AS Bytes,a.scale AS Scale,a.is_output,a.is_readonly
 FROM @P p JOIN sys.parameters a ON a.object_id=p.ObjectId AND a.parameter_id>0 JOIN sys.types t ON t.user_type_id=a.user_type_id)
INSERT @A SELECT COALESCE(e.Name,a.Name),COALESCE(e.Pos,a.Pos),COALESCE(e.Param,a.Param),
 CASE WHEN e.Param=a.Param AND e.Typ=a.Typ AND e.Bytes=a.Bytes AND e.Scale=a.Scale AND a.is_output=0 AND a.is_readonly=0 THEN 'PASS' ELSE 'FAIL' END
FROM @E e FULL JOIN Actual a ON a.Name=e.Name AND a.Pos=e.Pos;
-- Risultato descritto dal motore, senza invocare le procedure (incluso binary(8)).
DECLARE @OutExpected TABLE (Pos int, Col sysname, Typ nvarchar(256));
INSERT @OutExpected VALUES(1,N'ResultCode',N'int'),(2,N'ResultName',N'varchar(30)'),(3,N'ClientId',N'varchar(64)'),
 (4,N'KeyId',N'varchar(64)'),(5,N'CorrelationId',N'uniqueidentifier'),(6,N'OperationAtUtc',N'datetimeoffset(7)'),(7,N'NewRowVersion',N'binary(8)'),(8,N'AuditId',N'bigint');
DECLARE @O TABLE (Name sysname, Pos int NULL, Col sysname NULL, Result varchar(4));
;WITH Actual AS (SELECT p.Name,d.column_ordinal AS Pos,d.name COLLATE DATABASE_DEFAULT AS Col,d.system_type_name COLLATE DATABASE_DEFAULT AS Typ,d.error_number
 FROM @P p CROSS APPLY sys.dm_exec_describe_first_result_set_for_object(p.ObjectId,0) d WHERE p.ObjectId IS NOT NULL),
 Expected AS (SELECT p.Name,e.Pos,e.Col,e.Typ FROM @P p CROSS JOIN @OutExpected e)
INSERT @O SELECT COALESCE(e.Name,a.Name),COALESCE(e.Pos,a.Pos),COALESCE(e.Col,a.Col),
 CASE WHEN e.Col=a.Col AND e.Typ=a.Typ AND a.error_number IS NULL THEN 'PASS' ELSE 'FAIL' END
FROM Expected e FULL JOIN Actual a ON a.Name=e.Name AND a.Pos=e.Pos;
DECLARE @Tables int=(SELECT COUNT(*) FROM sys.tables WHERE schema_id=@SchemaId),
 @Columns int=(SELECT COUNT(*) FROM sys.columns c JOIN sys.tables t ON t.object_id=c.object_id WHERE t.schema_id=@SchemaId),
 @BadConstraints int=(SELECT COUNT(*) FROM sys.check_constraints WHERE schema_id=@SchemaId AND (is_disabled=1 OR is_not_trusted=1))+
 (SELECT COUNT(*) FROM sys.foreign_keys WHERE schema_id=@SchemaId AND (is_disabled=1 OR is_not_trusted=1)),
 @P042 int=(SELECT COUNT(*) FROM sys.procedures WHERE schema_id=@SchemaId AND name IN(N'usp_CreateApiClient',N'usp_SetApiClientEnabled',N'usp_UpdateApiClientMetadata')),
 @EP int=(SELECT COUNT(*) FROM sys.extended_properties e JOIN @P p ON p.ObjectId=e.major_id WHERE e.class=1 AND e.minor_id=0 AND e.name IN(N'MS_Description',N'CLASTER_SP_Revision'));
SELECT DB_NAME() AS DatabaseName, (SELECT COUNT(*) FROM @P WHERE Result='PASS') AS ProceduresPass,
 (SELECT COUNT(*) FROM @P) AS ProceduresTotal,(SELECT COUNT(*) FROM @P WHERE Result='FAIL') AS ProceduresFail,
 (SELECT COUNT(*) FROM @A WHERE Result='PASS') AS ParametersPass,(SELECT COUNT(*) FROM @A) AS ParametersTotal,(SELECT COUNT(*) FROM @A WHERE Result='FAIL') AS ParametersFail,
 (SELECT COUNT(*) FROM @O WHERE Result='PASS') AS OutputColumnsPass,(SELECT COUNT(*) FROM @O) AS OutputColumnsTotal,(SELECT COUNT(*) FROM @O WHERE Result='FAIL') AS OutputColumnsFail,
 @EP AS ExtendedProperties,@Tables AS TablesCount,@Columns AS ColumnsCount,@BadConstraints AS BadConstraints,@P042 AS P042Procedures,
 CASE WHEN NULLIF(LTRIM(RTRIM(@ExpectedDatabase)), N'') IS NOT NULL
 AND DB_NAME()=@ExpectedDatabase AND @Tables=5 AND @Columns=40 AND @BadConstraints=0 AND @P042=3 AND @EP=6
 AND (SELECT COUNT(*) FROM @P WHERE Result='PASS')=3 AND (SELECT COUNT(*) FROM @A WHERE Result='PASS')=15
 AND (SELECT COUNT(*) FROM @O WHERE Result='PASS')=24 AND NOT EXISTS(SELECT 1 FROM @P WHERE Result='FAIL')
 AND NOT EXISTS(SELECT 1 FROM @A WHERE Result='FAIL') AND NOT EXISTS(SELECT 1 FROM @O WHERE Result='FAIL') THEN 'PASS' ELSE 'FAIL' END AS Result,
 (SELECT Name,Result FROM @P WHERE Result='FAIL' FOR JSON PATH) AS ProcedureFailures,
 (SELECT Name,Pos,Param,Result FROM @A WHERE Result='FAIL' FOR JSON PATH) AS ParameterFailures,
 (SELECT Name,Pos,Col,Result FROM @O WHERE Result='FAIL' FOR JSON PATH) AS OutputFailures;
