/* CLASTER - P04.4.4 - Collaudo automatico v1.0 - 10/12/2026
   Solo ambiente SQL Server di collaudo isolato. Autorizzazione esplicita obbligatoria.
   Crea esclusivamente un client e due credenziali sintetiche con digest casuali,
   non emette segreti. Il client viene abilitato durante alcune prove e
   disabilitato alla fine; entrambe le credenziali vengono revocate.
   Nessuna modifica diretta alle tabelle applicative, nessun DDL o GRANT.
   Le SP hanno transazioni autonome: non usare INSERT EXEC o transazione esterna.
   Salvare tutti i risultati e Messaggi. Non rieseguire in caso di errore.
   Concorrenza reale, scadenza naturale e fault injection: P04.4.5. */
SET NOCOUNT ON;
-- Configurare esplicitamente l'ambiente autorizzato.
DECLARE @ExpectedDatabase sysname = NULL;
DECLARE @ExpectedServer sysname = NULL;
DECLARE @ConfirmSyntheticWrite bit = 0;

-- Interrompe l'esecuzione in assenza di configurazione.
IF NULLIF(LTRIM(RTRIM(@ExpectedDatabase)), N'') IS NULL
   OR NULLIF(LTRIM(RTRIM(@ExpectedServer)), N'') IS NULL
    THROW 53940, N'Server e database attesi non configurati.', 1;

IF ISNULL(@ConfirmSyntheticWrite,0)<>1 OR DB_NAME() COLLATE Latin1_General_100_BIN2<>@ExpectedDatabase COLLATE Latin1_General_100_BIN2
 OR ISNULL(@@SERVERNAME,N'') COLLATE Latin1_General_100_BIN2<>@ExpectedServer COLLATE Latin1_General_100_BIN2
 OR @@TRANCOUNT<>0 OR (@@OPTIONS & 2)=2 OR @@LOCK_TIMEOUT<>-1
 THROW 53940,N'Collaudo non autorizzato o contesto non conforme.',1;
IF (SELECT compatibility_level FROM sys.databases WHERE database_id=DB_ID())<>140
 OR SCHEMA_ID(N'claster_security')<>18
 OR (SELECT COUNT(*) FROM sys.procedures WHERE schema_id=SCHEMA_ID(N'claster_security'))<>12
 OR (SELECT COUNT(*) FROM sys.tables WHERE schema_id=SCHEMA_ID(N'claster_security'))<>5
 OR (SELECT COUNT(*) FROM sys.columns c JOIN sys.tables t ON c.object_id=t.object_id WHERE t.schema_id=SCHEMA_ID(N'claster_security'))<>40
 OR EXISTS (SELECT 1 FROM sys.triggers tr JOIN sys.tables t ON tr.parent_id=t.object_id WHERE t.schema_id=SCHEMA_ID(N'claster_security') AND tr.is_disabled=0)
 OR EXISTS (SELECT 1 FROM sys.check_constraints WHERE schema_id=SCHEMA_ID(N'claster_security') AND (is_disabled=1 OR is_not_trusted=1))
 OR EXISTS (SELECT 1 FROM sys.foreign_keys WHERE schema_id=SCHEMA_ID(N'claster_security') AND (is_disabled=1 OR is_not_trusted=1))
 OR (SELECT COUNT(*) FROM claster_security.Permission)<>4
 OR (SELECT COUNT(*) FROM claster_security.Permission WHERE PermissionCode IN ('payload.read','payload.write','payload.status','payload.delete'))<>4
 THROW 53941,N'Dipendenze non conformi.',1;
IF EXISTS (SELECT 1 FROM (VALUES
 (N'usp_CreateApiClient'),(N'usp_SetApiClientEnabled'),(N'usp_UpdateApiClientMetadata'),
 (N'usp_CreateApiKeyCredential'),(N'usp_AssignApiKeyPermission'),(N'usp_RemoveApiKeyPermission'),
 (N'usp_ActivateApiKeyCredential'),(N'usp_SuspendApiKeyCredential'),(N'usp_ReactivateApiKeyCredential'),
 (N'usp_RevokeApiKeyCredential'),(N'usp_ShortenApiKeyExpiry'),(N'usp_UpdateApiKeyMetadata')) v(n)
 WHERE NOT EXISTS (SELECT 1 FROM sys.procedures p JOIN sys.extended_properties ep ON ep.class=1 AND ep.major_id=p.object_id AND ep.minor_id=0
 WHERE p.schema_id=SCHEMA_ID(N'claster_security') AND p.name COLLATE DATABASE_DEFAULT=v.n
 AND ep.name=N'CLASTER_SP_Revision' AND CONVERT(nvarchar(30),ep.value)=N'1.0'))
 THROW 53941,N'Procedure/revisioni non conformi.',1;
SET XACT_ABORT OFF;
DECLARE @Run uniqueidentifier=NEWID(),@Setup uniqueidentifier=NEWID(),@Corr uniqueidentifier,
 @Zero uniqueidentifier='00000000-0000-0000-0000-000000000000';
DECLARE @Suffix nvarchar(32)=REPLACE(CONVERT(nvarchar(36),@Run),N'-',N'');
DECLARE @C nvarchar(64)=N'p044-c-'+@Suffix,@K1 nvarchar(64)=N'p044-k1-'+@Suffix,
 @K2 nvarchar(64)=N'p044-k2-'+@Suffix,@Absent nvarchar(64)=N'p044-abs-'+@Suffix;
DECLARE @H1 varbinary(32)=HASHBYTES('SHA2_256',CONVERT(varbinary(16),NEWID())),
 @H2 varbinary(32)=HASHBYTES('SHA2_256',CONVERT(varbinary(16),NEWID()));
DECLARE @Expiry datetimeoffset(7)=TODATETIMEOFFSET(DATEADD(day,30,SYSUTCDATETIME()),'+00:00');
DECLARE @Short1 datetimeoffset(7)=DATEADD(day,-5,@Expiry),@Short2 datetimeoffset(7)=DATEADD(day,-10,@Expiry),
 @Past datetimeoffset(7)=DATEADD(day,-31,@Expiry),@Offset datetimeoffset(7)=SWITCHOFFSET(@Expiry,'+01:00');
DECLARE @RV binary(8),@ClientRV binary(8),@PrevRV binary(8),@InputRV varbinary(max),@Stale binary(8),
 @AfterRV binary(8),@Key nvarchar(64),@InputKey nvarchar(max),@Reason nvarchar(max),@Desc nvarchar(max),@NewExpiry datetimeoffset(7),
 @Actor nvarchar(256)=ORIGINAL_LOGIN(),@RunText varchar(36)=CONVERT(varchar(36),@Run);
DECLARE @Cases TABLE (Id int PRIMARY KEY, Op varchar(12), Slot int, Variant varchar(20), ExpectedError int, EventType varchar(40) NULL, Detail nvarchar(160));
INSERT @Cases VALUES
(1,'ACTIVATE',1,'badid',52001,NULL,N'KeyId non valido'),
(2,'ACTIVATE',1,'zero',52006,NULL,N'GUID nullo'),
(3,'ACTIVATE',1,'badrv',52007,NULL,N'RowVersion di lunghezza errata'),
(4,'SUSPEND',1,'blank',52002,NULL,N'Motivazione vuota'),
(5,'REVOKE',1,'longreason',52002,NULL,N'Motivazione troppo lunga'),
(6,'METADATA',1,'longdesc',52002,NULL,N'Descrizione troppo lunga'),
(7,'SHORTEN',1,'offset',52004,NULL,N'Scadenza con offset non UTC'),
(8,'ACTIVATE',1,'absent',52201,NULL,N'Credenziale inesistente'),
(9,'ACTIVATE',1,'normal',52103,NULL,N'Attivazione con client disabilitato'),
(10,'SUSPEND',1,'normal',52206,NULL,N'Sospensione DRAFT vietata'),
(11,'REACTIVATE',1,'normal',52206,NULL,N'Riattivazione DRAFT vietata'),
(12,'SHORTEN',1,'short1',0,'KEY_EXPIRY_SHORTENED',N'Riduzione scadenza DRAFT'),
(13,'SHORTEN',1,'short1',0,NULL,N'Scadenza identica: NO_CHANGE'),
(14,'SHORTEN',1,'extend',52208,NULL,N'Estensione scadenza vietata'),
(15,'SHORTEN',1,'past',52005,NULL,N'Scadenza nel passato'),
(16,'METADATA',1,'null',0,NULL,N'Descrizione NULL invariata'),
(17,'METADATA',1,'empty',0,'KEY_METADATA_UPDATED',N'NULL -> stringa vuota'),
(18,'METADATA',1,'empty',0,NULL,N'Stringa vuota invariata'),
(19,'METADATA',1,'lower',0,'KEY_METADATA_UPDATED',N'Descrizione minuscola'),
(20,'METADATA',1,'upper',0,'KEY_METADATA_UPDATED',N'Modifica solo maiuscole'),
(21,'METADATA',1,'space',0,'KEY_METADATA_UPDATED',N'Modifica solo spazio finale'),
(22,'METADATA',1,'stalespace',52401,NULL,N'Token obsoleto anche se descrizione uguale'),
(23,'ENABLE',1,'normal',0,'CLIENT_ENABLED',N'Abilitazione client sintetico'),
(24,'ACTIVATE',2,'normal',52302,NULL,N'Attivazione senza permessi'),
(25,'ACTIVATE',1,'normal',0,'KEY_ACTIVATED',N'Prima attivazione'),
(26,'ACTIVATE',1,'normal',0,NULL,N'Attivazione ripetuta'),
(27,'ACTIVATE',1,'stale',52401,NULL,N'Attivazione ripetuta con token obsoleto'),
(28,'ASSIGN',1,'normal',52303,NULL,N'Assegnazione dopo prima attivazione vietata'),
(29,'REMOVE',1,'normal',52303,NULL,N'Rimozione dopo prima attivazione vietata'),
(30,'REACTIVATE',1,'normal',0,NULL,N'Riattivazione di ACTIVE: NO_CHANGE'),
(31,'DISABLE',1,'normal',0,'CLIENT_DISABLED',N'Disabilitazione client sintetico'),
(32,'ACTIVATE',1,'normal',52103,NULL,N'Attivazione ripetuta con client disabilitato'),
(33,'SUSPEND',1,'normal',0,'KEY_SUSPENDED',N'Sospensione con client disabilitato'),
(34,'SUSPEND',1,'normal',0,NULL,N'Sospensione ripetuta'),
(35,'ACTIVATE',1,'normal',52206,NULL,N'Prima attivazione non riattiva SUSPENDED'),
(36,'REACTIVATE',1,'normal',52103,NULL,N'Riattivazione con client disabilitato'),
(37,'ASSIGN',1,'normal',52303,NULL,N'Immutabilita permessi in SUSPENDED'),
(38,'ENABLE',1,'normal',0,'CLIENT_ENABLED',N'Riabilitazione client sintetico'),
(39,'REACTIVATE',1,'normal',0,'KEY_REACTIVATED',N'Riattivazione conserva prima attivazione'),
(40,'REACTIVATE',1,'normal',0,NULL,N'Riattivazione ripetuta'),
(41,'SHORTEN',1,'short2',0,'KEY_EXPIRY_SHORTENED',N'Riduzione scadenza ACTIVE'),
(42,'SHORTEN',1,'staleshort2',52401,NULL,N'Riduzione identica con token obsoleto'),
(43,'REVOKE',1,'normal',0,'KEY_REVOKED',N'Revoca ACTIVE senza token'),
(44,'REVOKE',1,'otherreason',0,NULL,N'Revoca ripetuta conserva motivazione'),
(45,'ACTIVATE',1,'normal',52204,NULL,N'Rifiuto modifica su REVOKED: ACTIVATE'),
(46,'SUSPEND',1,'normal',52204,NULL,N'Rifiuto modifica su REVOKED: SUSPEND'),
(47,'REACTIVATE',1,'normal',52204,NULL,N'Rifiuto modifica su REVOKED: REACTIVATE'),
(48,'SHORTEN',1,'short2',52204,NULL,N'Rifiuto modifica su REVOKED: SHORTEN'),
(49,'ASSIGN',1,'normal',52204,NULL,N'Rifiuto modifica su REVOKED: ASSIGN'),
(50,'REMOVE',1,'normal',52204,NULL,N'Rifiuto modifica su REVOKED: REMOVE'),
(51,'METADATA',1,'null',0,'KEY_METADATA_UPDATED',N'Metadati modificabili su REVOKED'),
(52,'METADATA',1,'null',0,NULL,N'Metadati storici invariati'),
(53,'REVOKE',2,'normal',0,'KEY_REVOKED',N'Revoca DRAFT senza permessi'),
(54,'REVOKE',2,'otherreason',0,NULL,N'Revoca DRAFT ripetuta'),
(55,'DISABLE',1,'normal',0,'CLIENT_DISABLED',N'Disabilitazione finale client');

DECLARE @Log TABLE (Id int PRIMARY KEY, Detail nvarchar(160), ExpectedError int, ActualError int, ExpectedEvent varchar(40), CorrelationId uniqueidentifier, BeforeRV binary(8), AfterRV binary(8), AuditId bigint NULL);
DECLARE @i int=0,@Total int=(SELECT COUNT(*) FROM @Cases),@Op varchar(12),@Slot int,@Variant varchar(20),@ExpectedError int,@Event varchar(40),@Detail nvarchar(160),@Err int,@AuditId bigint,@Passed int,
 @Before nvarchar(max),@After nvarchar(max),@PermBefore nvarchar(max),@PermAfter nvarchar(max),@AuditBefore nvarchar(max),@AuditAfter nvarchar(max),
 @ClientBefore nvarchar(max),@ClientAfter nvarchar(max),@OtherBefore nvarchar(max),@OtherAfter nvarchar(max),@AuditCount int,@AuditAt datetimeoffset(7),
 @OldCreated datetimeoffset(7),@OldActivated datetimeoffset(7),@OldExpires datetimeoffset(7),@OldRevoked datetimeoffset(7),@OldModified datetimeoffset(7),
 @OldEnabled bit,@OldDesc nvarchar(500),@OldRevokedBy nvarchar(256),@OldReason nvarchar(500),@OldCreator nvarchar(256),@OldParent varchar(64),@OldHash varbinary(32),@OldReplaces varchar(64),
 @WantActivated datetimeoffset(7),@WantExpires datetimeoffset(7),@WantRevoked datetimeoffset(7),@WantEnabled bit,@WantDesc nvarchar(500),@WantRevokedBy nvarchar(256),@WantReason nvarchar(500),@ClientWant int;
RAISERROR(N'P04.4 START: run=%s; client=%s; key1=%s; key2=%s',10,1,@RunText,@C,@K1,@K2) WITH NOWAIT;
BEGIN TRY
 IF EXISTS (SELECT 1 FROM claster_security.ApiClient WHERE ClientId=@C COLLATE Latin1_General_100_BIN2)
 OR EXISTS (SELECT 1 FROM claster_security.ApiKeyCredential WHERE KeyId IN (@K1 COLLATE Latin1_General_100_BIN2,@K2 COLLATE Latin1_General_100_BIN2,@Absent COLLATE Latin1_General_100_BIN2) OR SecretHash IN (@H1,@H2))
 OR @H1=@H2 OR EXISTS (SELECT 1 FROM claster_security.ApiKeyAuditLog WHERE CorrelationId=@Setup OR CorrelationId=@Zero)
 THROW 53942,N'Fixture o correlazione non nuova.',1;
 EXEC claster_security.usp_CreateApiClient @ClientId=@C,@DisplayName=N'P04.4 fixture isolata',@Description=NULL,@CorrelationId=@Setup;
 EXEC claster_security.usp_CreateApiKeyCredential @KeyId=@K1,@ClientId=@C,@SecretHash=@H1,@Description=NULL,@ExpiresAtUtc=@Expiry,@ReplacesKeyId=NULL,@CorrelationId=@Setup;
 EXEC claster_security.usp_CreateApiKeyCredential @KeyId=@K2,@ClientId=@C,@SecretHash=@H2,@Description=NULL,@ExpiresAtUtc=@Expiry,@ReplacesKeyId=NULL,@CorrelationId=@Setup;
 SELECT @RV=[RowVersion] FROM claster_security.ApiKeyCredential WHERE KeyId=@K1 COLLATE Latin1_General_100_BIN2;
 EXEC claster_security.usp_AssignApiKeyPermission @KeyId=@K1,@PermissionCode=N'payload.read',@ExpectedRowVersion=@RV,@CorrelationId=@Setup;
 IF NOT EXISTS (SELECT 1 FROM claster_security.ApiClient WHERE ClientId=@C COLLATE Latin1_General_100_BIN2 AND Enabled=0)
 OR (SELECT COUNT(*) FROM claster_security.ApiKeyCredential WHERE ClientId=@C COLLATE Latin1_General_100_BIN2 AND Enabled=0 AND ActivatedAtUtc IS NULL AND RevokedAtUtc IS NULL AND ExpiresAtUtc=@Expiry AND Description IS NULL AND ReplacesKeyId IS NULL AND ((KeyId=@K1 COLLATE Latin1_General_100_BIN2 AND SecretHash=@H1) OR (KeyId=@K2 COLLATE Latin1_General_100_BIN2 AND SecretHash=@H2)))<>2
 OR (SELECT COUNT(*) FROM claster_security.ApiKeyPermission WHERE KeyId=@K1 COLLATE Latin1_General_100_BIN2)<>1
 OR NOT EXISTS (SELECT 1 FROM claster_security.ApiKeyPermission WHERE KeyId=@K1 COLLATE Latin1_General_100_BIN2 AND PermissionCode='payload.read')
 OR EXISTS (SELECT 1 FROM claster_security.ApiKeyPermission WHERE KeyId=@K2 COLLATE Latin1_General_100_BIN2)
 OR (SELECT COUNT(*) FROM claster_security.ApiKeyAuditLog WHERE ClientId=@C COLLATE Latin1_General_100_BIN2 AND CorrelationId=@Setup)<>4
 THROW 53943,N'Fixture iniziale non conforme.',1;
 WHILE @i<@Total
 BEGIN
  SET @i+=1;
  SELECT @Op=Op,@Slot=Slot,@Variant=Variant,@ExpectedError=ExpectedError,@Event=EventType,@Detail=Detail FROM @Cases WHERE Id=@i;
  SET @Key=CASE @Slot WHEN 1 THEN @K1 ELSE @K2 END;
  SET @InputKey=CASE @Variant WHEN 'badid' THEN N'invalid key' WHEN 'absent' THEN @Absent ELSE @Key END;
  SET @Corr=CASE WHEN @Variant='zero' THEN @Zero ELSE NEWID() END;
  IF EXISTS (SELECT 1 FROM claster_security.ApiKeyAuditLog WHERE CorrelationId=@Corr) THROW 53942,N'CorrelationId gia presente.',1;
  SET @Reason=CASE @Variant WHEN 'blank' THEN N'   ' WHEN 'longreason' THEN REPLICATE(CONVERT(nvarchar(max),N'x'),501) WHEN 'otherreason' THEN N'P04.4 motivazione alternativa' ELSE N'P04.4 prova sintetica' END;
  SET @Desc=CASE @Variant WHEN 'empty' THEN N'' WHEN 'lower' THEN N'x' WHEN 'upper' THEN N'X' WHEN 'space' THEN N'X ' WHEN 'stalespace' THEN N'X ' WHEN 'longdesc' THEN REPLICATE(CONVERT(nvarchar(max),N'x'),501) ELSE NULL END;
  SET @NewExpiry=CASE @Variant WHEN 'short1' THEN @Short1 WHEN 'short2' THEN @Short2 WHEN 'staleshort2' THEN @Short2 WHEN 'past' THEN @Past WHEN 'offset' THEN @Offset ELSE @Expiry END;
  SET @RV=NULL;
  SELECT @RV=[RowVersion],@OldCreated=CreatedAtUtc,@OldActivated=ActivatedAtUtc,@OldExpires=ExpiresAtUtc,@OldRevoked=RevokedAtUtc,@OldModified=ModifiedAtUtc,@OldEnabled=Enabled,@OldDesc=Description,@OldRevokedBy=RevokedBy,@OldReason=RevocationReason,@OldCreator=CreatedBy,@OldParent=ClientId,@OldHash=SecretHash,@OldReplaces=ReplacesKeyId
  FROM claster_security.ApiKeyCredential WHERE KeyId=@Key COLLATE Latin1_General_100_BIN2;
  IF @RV IS NULL THROW 53943,N'Fixture non disponibile.',1;
  SET @InputRV=@RV;
  IF @Variant='badrv' SET @InputRV=0x01;
  IF @Variant IN ('stale','stalespace','staleshort2') SET @InputRV=@Stale;
  IF @Variant IN ('stale','stalespace','staleshort2') AND (@Stale IS NULL OR @Stale=@RV) THROW 53943,N'Token obsoleto non disponibile.',1;
  SELECT @ClientRV=[RowVersion] FROM claster_security.ApiClient WHERE ClientId=@C COLLATE Latin1_General_100_BIN2;
  SELECT @Before=(SELECT * FROM claster_security.ApiKeyCredential WHERE ClientId=@C COLLATE Latin1_General_100_BIN2 ORDER BY KeyId FOR JSON PATH,INCLUDE_NULL_VALUES);
  SELECT @OtherBefore=(SELECT * FROM claster_security.ApiKeyCredential WHERE ClientId=@C COLLATE Latin1_General_100_BIN2 AND KeyId<>@Key COLLATE Latin1_General_100_BIN2 ORDER BY KeyId FOR JSON PATH,INCLUDE_NULL_VALUES);
  SELECT @PermBefore=(SELECT p.* FROM claster_security.ApiKeyPermission p WHERE p.KeyId IN (@K1 COLLATE Latin1_General_100_BIN2,@K2 COLLATE Latin1_General_100_BIN2) ORDER BY p.KeyId,p.PermissionCode FOR JSON PATH,INCLUDE_NULL_VALUES);
  SELECT @ClientBefore=(SELECT * FROM claster_security.ApiClient WHERE ClientId=@C COLLATE Latin1_General_100_BIN2 FOR JSON PATH,INCLUDE_NULL_VALUES);
  SELECT @AuditCount=COUNT(*) FROM claster_security.ApiKeyAuditLog WHERE ClientId=@C COLLATE Latin1_General_100_BIN2;
  SELECT @AuditBefore=(SELECT * FROM claster_security.ApiKeyAuditLog WHERE ClientId=@C COLLATE Latin1_General_100_BIN2 ORDER BY AuditId FOR JSON PATH,INCLUDE_NULL_VALUES);
  SET @Err=0; SET @AuditId=NULL; SET @AuditAt=NULL;
  RAISERROR(N'P04.4 T%02d: %s',10,1,@i,@Detail) WITH NOWAIT;
  BEGIN TRY
   IF @Op='ACTIVATE' EXEC claster_security.usp_ActivateApiKeyCredential @KeyId=@InputKey,@ExpectedRowVersion=@InputRV,@CorrelationId=@Corr;
   ELSE IF @Op='SUSPEND' EXEC claster_security.usp_SuspendApiKeyCredential @KeyId=@InputKey,@ExpectedRowVersion=@InputRV,@Reason=@Reason,@CorrelationId=@Corr;
   ELSE IF @Op='REACTIVATE' EXEC claster_security.usp_ReactivateApiKeyCredential @KeyId=@InputKey,@ExpectedRowVersion=@InputRV,@Reason=@Reason,@CorrelationId=@Corr;
   ELSE IF @Op='REVOKE' EXEC claster_security.usp_RevokeApiKeyCredential @KeyId=@InputKey,@Reason=@Reason,@CorrelationId=@Corr;
   ELSE IF @Op='SHORTEN' EXEC claster_security.usp_ShortenApiKeyExpiry @KeyId=@InputKey,@NewExpiresAtUtc=@NewExpiry,@ExpectedRowVersion=@InputRV,@Reason=@Reason,@CorrelationId=@Corr;
   ELSE IF @Op='METADATA' EXEC claster_security.usp_UpdateApiKeyMetadata @KeyId=@InputKey,@Description=@Desc,@ExpectedRowVersion=@InputRV,@CorrelationId=@Corr;
   ELSE IF @Op='ASSIGN' EXEC claster_security.usp_AssignApiKeyPermission @KeyId=@InputKey,@PermissionCode=N'payload.write',@ExpectedRowVersion=@InputRV,@CorrelationId=@Corr;
   ELSE IF @Op='REMOVE' EXEC claster_security.usp_RemoveApiKeyPermission @KeyId=@InputKey,@PermissionCode=N'payload.read',@ExpectedRowVersion=@InputRV,@CorrelationId=@Corr;
   ELSE IF @Op IN ('ENABLE','DISABLE')
   BEGIN
    SET @ClientWant=CASE @Op WHEN 'ENABLE' THEN 1 ELSE 0 END;
    EXEC claster_security.usp_SetApiClientEnabled @ClientId=@C,@Enabled=@ClientWant,@ExpectedRowVersion=@ClientRV,@Reason=@Reason,@CorrelationId=@Corr;
   END
   ELSE THROW 53944,N'Operazione non prevista.',1;
  END TRY
  BEGIN CATCH
   SET @Err=ERROR_NUMBER();
  END CATCH;
  IF @Err<>@ExpectedError OR @@TRANCOUNT<>0 OR XACT_STATE()<>0 THROW 53944,N'Errore o stato transazionale inatteso.',1;
  SET @AfterRV=NULL;
  SELECT @AfterRV=[RowVersion] FROM claster_security.ApiKeyCredential WHERE KeyId=@Key COLLATE Latin1_General_100_BIN2;
  SELECT @After=(SELECT * FROM claster_security.ApiKeyCredential WHERE ClientId=@C COLLATE Latin1_General_100_BIN2 ORDER BY KeyId FOR JSON PATH,INCLUDE_NULL_VALUES);
  SELECT @OtherAfter=(SELECT * FROM claster_security.ApiKeyCredential WHERE ClientId=@C COLLATE Latin1_General_100_BIN2 AND KeyId<>@Key COLLATE Latin1_General_100_BIN2 ORDER BY KeyId FOR JSON PATH,INCLUDE_NULL_VALUES);
  SELECT @PermAfter=(SELECT p.* FROM claster_security.ApiKeyPermission p WHERE p.KeyId IN (@K1 COLLATE Latin1_General_100_BIN2,@K2 COLLATE Latin1_General_100_BIN2) ORDER BY p.KeyId,p.PermissionCode FOR JSON PATH,INCLUDE_NULL_VALUES);
  SELECT @ClientAfter=(SELECT * FROM claster_security.ApiClient WHERE ClientId=@C COLLATE Latin1_General_100_BIN2 FOR JSON PATH,INCLUDE_NULL_VALUES);
  SELECT @AuditAfter=(SELECT * FROM claster_security.ApiKeyAuditLog WHERE ClientId=@C COLLATE Latin1_General_100_BIN2 AND CorrelationId<>@Corr ORDER BY AuditId FOR JSON PATH,INCLUDE_NULL_VALUES);
  IF @AfterRV IS NULL OR DATALENGTH(@OtherBefore)<>DATALENGTH(@OtherAfter) OR CONVERT(varbinary(max),@OtherBefore)<>CONVERT(varbinary(max),@OtherAfter)
     OR DATALENGTH(@PermBefore)<>DATALENGTH(@PermAfter) OR CONVERT(varbinary(max),@PermBefore)<>CONVERT(varbinary(max),@PermAfter)
     OR DATALENGTH(@AuditBefore)<>DATALENGTH(@AuditAfter) OR CONVERT(varbinary(max),@AuditBefore)<>CONVERT(varbinary(max),@AuditAfter)
     THROW 53945,N'Permessi o audit storico modificati.',1;
  IF (SELECT COUNT(*) FROM claster_security.ApiKeyAuditLog WHERE ClientId=@C COLLATE Latin1_General_100_BIN2)<>@AuditCount+CASE WHEN @Event IS NULL THEN 0 ELSE 1 END
     OR (SELECT COUNT(*) FROM claster_security.ApiKeyAuditLog WHERE CorrelationId=@Corr)<>CASE WHEN @Event IS NULL THEN 0 ELSE 1 END
     THROW 53945,N'Numero eventi audit inatteso.',1;
  IF @Event IS NULL
  BEGIN
   IF @AfterRV<>@RV OR DATALENGTH(@Before)<>DATALENGTH(@After) OR CONVERT(varbinary(max),@Before)<>CONVERT(varbinary(max),@After)
      OR DATALENGTH(@ClientBefore)<>DATALENGTH(@ClientAfter) OR CONVERT(varbinary(max),@ClientBefore)<>CONVERT(varbinary(max),@ClientAfter)
      THROW 53945,N'Scritture inattese per errore/NO_CHANGE.',1;
  END
  ELSE
  BEGIN
   SELECT @AuditId=AuditId,@AuditAt=EventAtUtc FROM claster_security.ApiKeyAuditLog
   WHERE CorrelationId=@Corr AND ClientId=@C COLLATE Latin1_General_100_BIN2 AND EventType=@Event COLLATE Latin1_General_100_BIN2
   AND ((@Op IN ('ENABLE','DISABLE') AND KeyId IS NULL) OR (@Op NOT IN ('ENABLE','DISABLE') AND KeyId=@Key COLLATE Latin1_General_100_BIN2))
   AND PerformedBy COLLATE Latin1_General_100_BIN2=@Actor COLLATE Latin1_General_100_BIN2
   AND JSON_VALUE(EventDetails,'$.eventSchemaVersion') COLLATE Latin1_General_100_BIN2=N'1.0' AND DATEPART(TZOFFSET,EventAtUtc)=0;
   IF @AuditId IS NULL THROW 53945,N'Evento audit non coerente.',1;
   IF @Op IN ('ACTIVATE','SUSPEND','REACTIVATE','REVOKE','ENABLE','DISABLE') AND NOT EXISTS (
      SELECT 1 FROM claster_security.ApiKeyAuditLog WHERE AuditId=@AuditId
      AND JSON_VALUE(EventDetails,'$.previousEnabled') COLLATE Latin1_General_100_BIN2=CASE WHEN @Op='DISABLE' THEN N'true' WHEN @Op='ENABLE' THEN N'false' WHEN @OldEnabled=1 THEN N'true' ELSE N'false' END
      AND JSON_VALUE(EventDetails,'$.newEnabled') COLLATE Latin1_General_100_BIN2=CASE WHEN @Op IN ('ACTIVATE','REACTIVATE','ENABLE') THEN N'true' ELSE N'false' END)
      THROW 53945,N'Flag audit non conformi.',1;
   IF @Op='ACTIVATE' AND NOT EXISTS (SELECT 1 FROM claster_security.ApiKeyAuditLog WHERE AuditId=@AuditId AND TRY_CONVERT(datetimeoffset(7),JSON_VALUE(EventDetails,'$.activatedAtUtc'))=@AuditAt) THROW 53945,N'Timestamp attivazione audit non conforme.',1;
   IF @Op='REVOKE' AND NOT EXISTS (SELECT 1 FROM claster_security.ApiKeyAuditLog WHERE AuditId=@AuditId AND TRY_CONVERT(datetimeoffset(7),JSON_VALUE(EventDetails,'$.revokedAtUtc'))=@AuditAt) THROW 53945,N'Timestamp revoca audit non conforme.',1;
   IF @Op='SHORTEN' AND NOT EXISTS (SELECT 1 FROM claster_security.ApiKeyAuditLog WHERE AuditId=@AuditId AND TRY_CONVERT(datetimeoffset(7),JSON_VALUE(EventDetails,'$.previousExpiresAtUtc'))=@OldExpires AND TRY_CONVERT(datetimeoffset(7),JSON_VALUE(EventDetails,'$.newExpiresAtUtc'))=@NewExpiry) THROW 53945,N'Scadenze audit non conformi.',1;
   IF @Op IN ('ENABLE','DISABLE')
   BEGIN
    IF DATALENGTH(@Before)<>DATALENGTH(@After) OR CONVERT(varbinary(max),@Before)<>CONVERT(varbinary(max),@After)
       OR NOT EXISTS (SELECT 1 FROM claster_security.ApiClient WHERE ClientId=@C COLLATE Latin1_General_100_BIN2 AND Enabled=@ClientWant AND [RowVersion]<>@ClientRV AND ModifiedAtUtc=@AuditAt AND ModifiedBy COLLATE Latin1_General_100_BIN2=@Actor COLLATE Latin1_General_100_BIN2)
       THROW 53945,N'Abilitazione/disabilitazione client non conforme.',1;
   END
   ELSE
   BEGIN
    IF @AfterRV=@RV OR DATALENGTH(@ClientBefore)<>DATALENGTH(@ClientAfter) OR CONVERT(varbinary(max),@ClientBefore)<>CONVERT(varbinary(max),@ClientAfter) THROW 53945,N'Versione o client non conforme.',1;
    SET @WantActivated=CASE WHEN @Op='ACTIVATE' THEN @AuditAt ELSE @OldActivated END;
    SET @WantExpires=CASE WHEN @Op='SHORTEN' THEN @NewExpiry ELSE @OldExpires END;
    SET @WantRevoked=CASE WHEN @Op='REVOKE' THEN @AuditAt ELSE @OldRevoked END;
    SET @WantEnabled=CASE WHEN @Op IN ('ACTIVATE','REACTIVATE') THEN 1 WHEN @Op IN ('SUSPEND','REVOKE') THEN 0 ELSE @OldEnabled END;
    SET @WantDesc=CASE WHEN @Op='METADATA' THEN @Desc ELSE @OldDesc END;
    SET @WantRevokedBy=CASE WHEN @Op='REVOKE' THEN @Actor ELSE @OldRevokedBy END;
    SET @WantReason=CASE WHEN @Op='REVOKE' THEN @Reason ELSE @OldReason END;
    IF NOT EXISTS (SELECT 1 FROM claster_security.ApiKeyCredential k WHERE k.KeyId=@Key COLLATE Latin1_General_100_BIN2
      AND k.ClientId=@OldParent COLLATE Latin1_General_100_BIN2 AND k.SecretHash=@OldHash AND k.CreatedAtUtc=@OldCreated AND k.CreatedBy COLLATE Latin1_General_100_BIN2=@OldCreator COLLATE Latin1_General_100_BIN2
      AND (k.ReplacesKeyId=@OldReplaces COLLATE Latin1_General_100_BIN2 OR (k.ReplacesKeyId IS NULL AND @OldReplaces IS NULL))
      AND k.Enabled=@WantEnabled AND k.ExpiresAtUtc=@WantExpires AND (k.ActivatedAtUtc=@WantActivated OR (k.ActivatedAtUtc IS NULL AND @WantActivated IS NULL))
      AND (k.RevokedAtUtc=@WantRevoked OR (k.RevokedAtUtc IS NULL AND @WantRevoked IS NULL))
      AND ((k.Description IS NULL AND @WantDesc IS NULL) OR (DATALENGTH(k.Description)=DATALENGTH(@WantDesc) AND CONVERT(varbinary(max),k.Description)=CONVERT(varbinary(max),@WantDesc)))
      AND ((k.RevokedBy IS NULL AND @WantRevokedBy IS NULL) OR (DATALENGTH(k.RevokedBy)=DATALENGTH(@WantRevokedBy) AND CONVERT(varbinary(max),k.RevokedBy)=CONVERT(varbinary(max),@WantRevokedBy)))
      AND ((k.RevocationReason IS NULL AND @WantReason IS NULL) OR (DATALENGTH(k.RevocationReason)=DATALENGTH(@WantReason) AND CONVERT(varbinary(max),k.RevocationReason)=CONVERT(varbinary(max),@WantReason)))
      AND k.ModifiedAtUtc=@AuditAt AND k.ModifiedBy COLLATE Latin1_General_100_BIN2=@Actor COLLATE Latin1_General_100_BIN2)
      THROW 53945,N'Stato credenziale non conforme alla transizione.',1;
    IF @Op IN ('SUSPEND','REACTIVATE','REVOKE','SHORTEN') AND NOT EXISTS (SELECT 1 FROM claster_security.ApiKeyAuditLog WHERE AuditId=@AuditId AND DATALENGTH(JSON_VALUE(EventDetails,'$.reason'))=DATALENGTH(@Reason) AND CONVERT(varbinary(max),JSON_VALUE(EventDetails,'$.reason'))=CONVERT(varbinary(max),@Reason)) THROW 53945,N'Motivazione audit non conforme.',1;
    IF @Op='METADATA' AND NOT EXISTS (SELECT 1 FROM claster_security.ApiKeyAuditLog WHERE AuditId=@AuditId AND JSON_VALUE(EventDetails,'$.descriptionChanged') COLLATE Latin1_General_100_BIN2=N'true' AND JSON_VALUE(EventDetails,'$.description') IS NULL) THROW 53945,N'Audit metadati non conforme.',1;
    SET @Stale=@RV;
   END;
  END;
  INSERT @Log VALUES (@i,@Detail,@ExpectedError,@Err,@Event,@Corr,@RV,@AfterRV,@AuditId);
 END;
 IF NOT EXISTS (SELECT 1 FROM claster_security.ApiClient WHERE ClientId=@C COLLATE Latin1_General_100_BIN2 AND Enabled=0)
 OR (SELECT COUNT(*) FROM claster_security.ApiKeyCredential WHERE ClientId=@C COLLATE Latin1_General_100_BIN2 AND KeyId IN (@K1 COLLATE Latin1_General_100_BIN2,@K2 COLLATE Latin1_General_100_BIN2) AND Enabled=0 AND RevokedAtUtc IS NOT NULL)<>2
 THROW 53946,N'Stato finale fixture non conforme.',1;
END TRY
BEGIN CATCH
 DECLARE @FailureNumber int=ERROR_NUMBER(),@FailureMessage nvarchar(2048)=ERROR_MESSAGE();
 -- Nessuna cancellazione o riesecuzione automatica. Se possibile disabilita
 -- solo il client sintetico creato da questa esecuzione (azione di sicurezza).
 IF XACT_STATE()<>0 ROLLBACK TRANSACTION;
 BEGIN TRY
  SET @ClientRV=NULL;
  SELECT @ClientRV=[RowVersion] FROM claster_security.ApiClient WHERE ClientId=@C COLLATE Latin1_General_100_BIN2 AND Enabled=1
  AND EXISTS (SELECT 1 FROM claster_security.ApiKeyAuditLog WHERE ClientId=@C COLLATE Latin1_General_100_BIN2 AND CorrelationId=@Setup AND EventType='CLIENT_CREATED');
  IF @ClientRV IS NOT NULL
  BEGIN
   DECLARE @CleanupCorr uniqueidentifier=NEWID();
   EXEC claster_security.usp_SetApiClientEnabled @ClientId=@C,@Enabled=0,@ExpectedRowVersion=@ClientRV,@Reason=N'P04.4 arresto collaudo sintetico',@CorrelationId=@CleanupCorr;
  END;
 END TRY
 BEGIN CATCH
  SELECT ERROR_NUMBER() AS CleanupError,ERROR_MESSAGE() AS CleanupMessage;
 END CATCH;
 SELECT * FROM @Log ORDER BY Id;
 SELECT 'FAIL' AS Result,@Run AS RunId,@Setup AS SetupCorrelationId,@C AS ClientId,@K1 AS Key1,@K2 AS Key2,@i AS FailedTest,@Err AS ActualCallError,@FailureNumber AS ErrorNumber,@FailureMessage AS ErrorMessage,@Corr AS FailedCorrelationId,(SELECT COUNT(*) FROM @Log) AS PassedChecks,@Total AS TotalChecks;
 RAISERROR(N'P04.4 FINAL: FAIL; consultare riepilogo; non rieseguire.',16,1);
 RETURN;
END CATCH;
SELECT * FROM @Log ORDER BY Id;
SELECT k.KeyId,k.ClientId,k.Enabled,k.ActivatedAtUtc,k.ExpiresAtUtc,k.RevokedAtUtc,k.[RowVersion],CONVERT(bigint,k.[RowVersion]) AS RowVersionNumeric,(SELECT COUNT(*) FROM claster_security.ApiKeyPermission p WHERE p.KeyId=k.KeyId) AS PermissionCount,(SELECT COUNT(*) FROM claster_security.ApiKeyAuditLog a WHERE a.KeyId=k.KeyId) AS AuditCount FROM claster_security.ApiKeyCredential k WHERE k.ClientId=@C COLLATE Latin1_General_100_BIN2 ORDER BY k.KeyId;
DECLARE @EndTran int=@@TRANCOUNT,@EndState int;
SET @EndState=XACT_STATE();
SET @Passed=(SELECT COUNT(*) FROM @Log);
SELECT 'PASS' AS Result,@Run AS RunId,@Setup AS SetupCorrelationId,@C AS ClientId,@K1 AS Key1,@K2 AS Key2,@Passed AS PassedChecks,@Total AS TotalChecks,@EndTran AS OpenTransactions,@EndState AS TransactionState,(SELECT Enabled FROM claster_security.ApiClient WHERE ClientId=@C COLLATE Latin1_General_100_BIN2) AS ClientEnabled;
RAISERROR(N'P04.4 FINAL: PASS; PassedChecks=%d/%d; run=%s',10,1,@Passed,@Total,@RunText) WITH NOWAIT;
