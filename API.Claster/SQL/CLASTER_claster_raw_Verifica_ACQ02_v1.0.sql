-- ACQ.02 - Diagnostica di sola lettura. Non espone i contenuti dei documenti.
-- Eseguire con un account DBA autorizzato nell'ambiente isolato.
SET NOCOUNT ON;

SELECT DB_NAME() AS DatabaseName,
       SERVERPROPERTY('ProductVersion') AS ProductVersion,
       d.compatibility_level AS CompatibilityLevel
FROM sys.databases AS d WHERE d.database_id=DB_ID();

SELECT OBJECT_ID(N'claster_raw.PayloadReception',N'U') AS ReceptionTableId,
       OBJECT_ID(N'claster_raw.usp_RegisterPayloadReception',N'P') AS ProcedureId;

-- Limitare l'intervallo ai test appena eseguiti (UTC).
DECLARE @FromUtc datetime2(7) = DATEADD(minute,-15,SYSUTCDATETIME());

SELECT ReceptionId, ReceivedAt, DATALENGTH(RawPayload) AS PayloadBytes,
       CONVERT(varchar(64), ContentHash, 2) AS ContentHashHex,
       CASE WHEN ContentHash=HASHBYTES('SHA2_256',RawPayload)
            THEN 'MATCH' ELSE 'MISMATCH' END AS IntegrityResult,
       ClaimedRunId, RunId, ValidationStatus, ProcessingStatus, ProcessedAt
FROM claster_raw.PayloadReception
WHERE ReceivedAt >= @FromUtc
ORDER BY ReceptionId DESC;
