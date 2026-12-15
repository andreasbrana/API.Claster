/*
===============================================================================
 CLASTER Project REST API - claster_security
 DDL di prima installazione - Revisione 1.0 - 06/12/2026
 Baseline Git: claster-api-security-baseline-2026-12-06
 Commit: f5ce9d329c0c5fdeba3b2c153cf655f2a242b4a8
 Decisioni architetturali DA-01 - DA-15 approvate.
-------------------------------------------------------------------------------
 Prerequisiti proposti: SQL Server 2016 (13.x) o successivo, compatibility >=130.
 Eseguire in una nuova sessione SSMS, sul database di SVILUPPO/COLLAUDO,
 con un account di deployment autorizzato. Impostare @ExpectedDatabase, @ExpectedServer e @ConfirmInstall.
 Eseguire l'intero script, non singole selezioni. Non contiene GO, DROP, TRUNCATE,
 aggiornamenti delle tabelle esistenti, chiavi reali o hash di produzione.
 Se lo schema esiste già, lo script si arresta: non è una migrazione né un repair.
 Le stored procedure amministrative, le viste, i ruoli e i GRANT sono rinviati
 alla fase successiva. Non assegnare accessi applicativi alle tabelle ora.
 Le regole di transizione (immutabilità, revoca, permessi, audit atomico, ecc.)
 NON sono tutte garantite dal solo DDL. Vedere note finali.
 Validazione statica; esecuzione su SQL Server ancora da effettuare.
===============================================================================
*/
SET NOCOUNT ON;

-- Configurare esplicitamente l'ambiente autorizzato.
DECLARE @ExpectedDatabase sysname = NULL;
DECLARE @ExpectedServer sysname = NULL;
DECLARE @ConfirmInstall bit = 0;

-- Non interferire con transazioni già aperte nella sessione chiamante.
IF @@TRANCOUNT <> 0 OR (@@OPTIONS & 2) = 2
BEGIN
    RAISERROR(N'Usare una nuova sessione senza transazioni aperte o implicite.',16,1);
    RETURN;
END;

IF ISNULL(@ConfirmInstall, 0) <> 1
   OR NULLIF(LTRIM(RTRIM(@ExpectedDatabase)), N'') IS NULL
   OR NULLIF(LTRIM(RTRIM(@ExpectedServer)), N'') IS NULL
   OR DB_NAME() <> @ExpectedDatabase
   OR ISNULL(CONVERT(nvarchar(128), SERVERPROPERTY('ServerName')), N'') <> @ExpectedServer
    THROW 51000, N'Ambiente non confermato o installazione non autorizzata.', 1;
IF DB_ID() <= 4 OR COALESCE(CONVERT(nvarchar(60), DATABASEPROPERTYEX(DB_NAME(), 'Updateability')), N'') <> N'READ_WRITE'
    THROW 51001, N'Database di sistema o non scrivibile: operazione annullata.', 1;
IF TRY_CONVERT(int, SERVERPROPERTY('ProductMajorVersion')) IS NULL
   OR TRY_CONVERT(int, SERVERPROPERTY('ProductMajorVersion')) < 13
    THROW 51002, N'È richiesto SQL Server 2016 o successivo.', 1;
IF (SELECT compatibility_level FROM sys.databases WHERE database_id = DB_ID()) < 130
    THROW 51003, N'Compatibility level inferiore a 130: non modificato dallo script.', 1;
IF NOT EXISTS (SELECT 1 FROM sys.fn_helpcollations() WHERE name = N'Latin1_General_100_BIN2')
    THROW 51004, N'Collation Latin1_General_100_BIN2 non disponibile.', 1;
IF SCHEMA_ID(N'claster_security') IS NOT NULL
    THROW 51005, N'Lo schema claster_security esiste già. Nessuna modifica eseguita.', 1;

SET XACT_ABORT ON;
SET ANSI_NULLS ON;
SET QUOTED_IDENTIFIER ON;
SET ANSI_PADDING ON;
SET ANSI_WARNINGS ON;
SET ARITHABORT ON;
SET CONCAT_NULL_YIELDS_NULL ON;
SET NUMERIC_ROUNDABORT OFF;

BEGIN TRY
    BEGIN TRANSACTION;

    -- Il DDL è eseguito in batch interni per intercettare anche errori di
    -- compilazione al livello inferiore e garantire il rollback del deployment.
    EXEC sys.sp_executesql N'CREATE SCHEMA [claster_security] AUTHORIZATION [dbo];';

    -- 01 - Validazione identificativi ASCII (funzione ausiliaria)
    EXEC sys.sp_executesql N'CREATE FUNCTION [claster_security].[fn_IsApiIdentifier]
(
    @Value VARBINARY(8000)
)
RETURNS BIT
WITH SCHEMABINDING
AS
BEGIN
    -- Controllo byte per byte: solo ASCII [A-Za-z0-9_-], 1..64 byte.
    -- Non dipende dalle particolarità di LIKE (spazi finali, byte zero).
    IF @Value IS NULL OR DATALENGTH(@Value) NOT BETWEEN 1 AND 64
        RETURN 0;
    DECLARE @i INT = 1, @b INT;
    WHILE @i <= DATALENGTH(@Value)
    BEGIN
        SET @b = CONVERT(INT, SUBSTRING(@Value, @i, 1));
        IF NOT (@b BETWEEN 48 AND 57 OR @b BETWEEN 65 AND 90
             OR @b BETWEEN 97 AND 122 OR @b IN (45, 95))
            RETURN 0;
        SET @i += 1;
    END;
    RETURN 1;
END;';

    -- 02 - Identità applicative
    EXEC sys.sp_executesql N'CREATE TABLE [claster_security].[ApiClient]
(
    [ClientId]      VARCHAR(64) COLLATE Latin1_General_100_BIN2 NOT NULL,
    [DisplayName]   NVARCHAR(200) NOT NULL,
    [Description]   NVARCHAR(1000) NULL,
    [Enabled]       BIT NOT NULL CONSTRAINT [DF_ApiClient_Enabled] DEFAULT (0),
    [CreatedAtUtc]  DATETIMEOFFSET(7) NOT NULL CONSTRAINT [DF_ApiClient_CreatedAtUtc]
                    DEFAULT (TODATETIMEOFFSET(SYSUTCDATETIME(), ''+00:00'')),
    [CreatedBy]     NVARCHAR(256) NOT NULL,
    [ModifiedAtUtc] DATETIMEOFFSET(7) NULL,
    [ModifiedBy]    NVARCHAR(256) NULL,
    [RowVersion]    ROWVERSION NOT NULL,

    CONSTRAINT [PK_ApiClient] PRIMARY KEY CLUSTERED ([ClientId]),
    CONSTRAINT [CK_ApiClient_ClientId] CHECK
        ([claster_security].[fn_IsApiIdentifier](CONVERT(VARBINARY(64), [ClientId])) = 1),
    CONSTRAINT [CK_ApiClient_DisplayName] CHECK (LEN(LTRIM(RTRIM([DisplayName]))) > 0),
    CONSTRAINT [CK_ApiClient_CreatedBy] CHECK (LEN(LTRIM(RTRIM([CreatedBy]))) > 0),
    CONSTRAINT [CK_ApiClient_CreatedAtUtc] CHECK (DATEPART(TZOFFSET, [CreatedAtUtc]) = 0),
    CONSTRAINT [CK_ApiClient_Modification] CHECK
        (([ModifiedAtUtc] IS NULL AND [ModifiedBy] IS NULL)
        OR ([ModifiedAtUtc] IS NOT NULL AND [ModifiedBy] IS NOT NULL
            AND DATEPART(TZOFFSET, [ModifiedAtUtc]) = 0
            AND [ModifiedAtUtc] >= [CreatedAtUtc]
            AND LEN(LTRIM(RTRIM([ModifiedBy]))) > 0))
);';

    -- 03 - Credenziali e relazione di sostituzione
    EXEC sys.sp_executesql N'CREATE TABLE [claster_security].[ApiKeyCredential]
(
    [KeyId]            VARCHAR(64) COLLATE Latin1_General_100_BIN2 NOT NULL,
    [ClientId]         VARCHAR(64) COLLATE Latin1_General_100_BIN2 NOT NULL,
    [SecretHash]       VARBINARY(32) NOT NULL,
    [Description]      NVARCHAR(500) NULL,
    [Enabled]          BIT NOT NULL CONSTRAINT [DF_ApiKeyCredential_Enabled] DEFAULT (0),
    [CreatedAtUtc]     DATETIMEOFFSET(7) NOT NULL CONSTRAINT [DF_ApiKeyCredential_CreatedAtUtc]
                       DEFAULT (TODATETIMEOFFSET(SYSUTCDATETIME(), ''+00:00'')),
    [CreatedBy]        NVARCHAR(256) NOT NULL,
    [ActivatedAtUtc]   DATETIMEOFFSET(7) NULL,
    [ExpiresAtUtc]     DATETIMEOFFSET(7) NOT NULL,
    [RevokedAtUtc]     DATETIMEOFFSET(7) NULL,
    [RevokedBy]        NVARCHAR(256) NULL,
    [RevocationReason] NVARCHAR(500) NULL,
    [ReplacesKeyId]    VARCHAR(64) COLLATE Latin1_General_100_BIN2 NULL,
    [ModifiedAtUtc]    DATETIMEOFFSET(7) NULL,
    [ModifiedBy]       NVARCHAR(256) NULL,
    [RowVersion]       ROWVERSION NOT NULL,

    CONSTRAINT [PK_ApiKeyCredential] PRIMARY KEY CLUSTERED ([KeyId]),
    CONSTRAINT [UQ_ApiKeyCredential_SecretHash] UNIQUE NONCLUSTERED ([SecretHash]),
    -- Chiave univoca composta di supporto ai riferimenti allo stesso ClientId.
    CONSTRAINT [UQ_ApiKeyCredential_ClientId_KeyId] UNIQUE NONCLUSTERED ([ClientId], [KeyId]),
    CONSTRAINT [FK_ApiKeyCredential_ApiClient] FOREIGN KEY ([ClientId])
        REFERENCES [claster_security].[ApiClient] ([ClientId]) ON DELETE NO ACTION ON UPDATE NO ACTION,
    CONSTRAINT [FK_ApiKeyCredential_Replaces] FOREIGN KEY ([ClientId], [ReplacesKeyId])
        REFERENCES [claster_security].[ApiKeyCredential] ([ClientId], [KeyId]) ON DELETE NO ACTION ON UPDATE NO ACTION,
    CONSTRAINT [CK_ApiKeyCredential_KeyId] CHECK
        ([claster_security].[fn_IsApiIdentifier](CONVERT(VARBINARY(64), [KeyId])) = 1),
    CONSTRAINT [CK_ApiKeyCredential_ClientId] CHECK
        ([claster_security].[fn_IsApiIdentifier](CONVERT(VARBINARY(64), [ClientId])) = 1),
    CONSTRAINT [CK_ApiKeyCredential_SecretHash_Length] CHECK (DATALENGTH([SecretHash]) = 32),
    CONSTRAINT [CK_ApiKeyCredential_CreatedBy] CHECK (LEN(LTRIM(RTRIM([CreatedBy]))) > 0),
    CONSTRAINT [CK_ApiKeyCredential_CreatedAtUtc] CHECK (DATEPART(TZOFFSET, [CreatedAtUtc]) = 0),
    CONSTRAINT [CK_ApiKeyCredential_Expiry] CHECK
        (DATEPART(TZOFFSET, [ExpiresAtUtc]) = 0 AND [ExpiresAtUtc] > [CreatedAtUtc]),
    CONSTRAINT [CK_ApiKeyCredential_Activation] CHECK
        ([ActivatedAtUtc] IS NULL OR (DATEPART(TZOFFSET, [ActivatedAtUtc]) = 0
         AND [ActivatedAtUtc] >= [CreatedAtUtc] AND [ActivatedAtUtc] < [ExpiresAtUtc])),
    CONSTRAINT [CK_ApiKeyCredential_EnabledRequiresActivation] CHECK
        ([Enabled] = 0 OR [ActivatedAtUtc] IS NOT NULL),
    CONSTRAINT [CK_ApiKeyCredential_Revocation] CHECK
        (([RevokedAtUtc] IS NULL AND [RevokedBy] IS NULL AND [RevocationReason] IS NULL)
        OR ([RevokedAtUtc] IS NOT NULL AND [RevokedBy] IS NOT NULL AND [RevocationReason] IS NOT NULL
            AND DATEPART(TZOFFSET, [RevokedAtUtc]) = 0
            AND [RevokedAtUtc] >= [CreatedAtUtc]
            AND ([ActivatedAtUtc] IS NULL OR [RevokedAtUtc] >= [ActivatedAtUtc])
            AND LEN(LTRIM(RTRIM([RevokedBy]))) > 0
            AND LEN(LTRIM(RTRIM([RevocationReason]))) > 0 AND [Enabled] = 0)),
    CONSTRAINT [CK_ApiKeyCredential_Replaces] CHECK
        ([ReplacesKeyId] IS NULL OR
          ([claster_security].[fn_IsApiIdentifier](CONVERT(VARBINARY(64), [ReplacesKeyId])) = 1
           AND [ReplacesKeyId] <> [KeyId])),
    CONSTRAINT [CK_ApiKeyCredential_Modification] CHECK
        (([ModifiedAtUtc] IS NULL AND [ModifiedBy] IS NULL)
        OR ([ModifiedAtUtc] IS NOT NULL AND [ModifiedBy] IS NOT NULL
            AND DATEPART(TZOFFSET, [ModifiedAtUtc]) = 0
            AND [ModifiedAtUtc] >= [CreatedAtUtc]
            AND LEN(LTRIM(RTRIM([ModifiedBy]))) > 0))
);';

    -- 04 - Catalogo dei permessi
    EXEC sys.sp_executesql N'CREATE TABLE [claster_security].[Permission]
(
    [PermissionCode] VARCHAR(64) COLLATE Latin1_General_100_BIN2 NOT NULL,
    [DisplayName]    NVARCHAR(200) NOT NULL,
    [Description]    NVARCHAR(500) NULL,
    CONSTRAINT [PK_Permission] PRIMARY KEY CLUSTERED ([PermissionCode]),
    -- Catalogo chiuso nella revisione 1.0; estensioni solo tramite migrazione
    -- coordinata con ClasterPolicies e relative Authorization Policies.
    CONSTRAINT [CK_Permission_Code] CHECK
        (DATALENGTH([PermissionCode]) = LEN([PermissionCode])
         AND [PermissionCode] IN (''payload.write'', ''payload.read'', ''payload.status'', ''payload.delete'')),
    CONSTRAINT [CK_Permission_DisplayName] CHECK (LEN(LTRIM(RTRIM([DisplayName]))) > 0)
);';

    -- 05 - Associazione credenziali / permessi
    EXEC sys.sp_executesql N'CREATE TABLE [claster_security].[ApiKeyPermission]
(
    [KeyId]          VARCHAR(64) COLLATE Latin1_General_100_BIN2 NOT NULL,
    [PermissionCode] VARCHAR(64) COLLATE Latin1_General_100_BIN2 NOT NULL,
    [AssignedAtUtc]  DATETIMEOFFSET(7) NOT NULL CONSTRAINT [DF_ApiKeyPermission_AssignedAtUtc]
                     DEFAULT (TODATETIMEOFFSET(SYSUTCDATETIME(), ''+00:00'')),
    [AssignedBy]     NVARCHAR(256) NOT NULL,
    CONSTRAINT [PK_ApiKeyPermission] PRIMARY KEY CLUSTERED ([KeyId], [PermissionCode]),
    CONSTRAINT [FK_ApiKeyPermission_ApiKeyCredential] FOREIGN KEY ([KeyId])
        REFERENCES [claster_security].[ApiKeyCredential] ([KeyId]) ON DELETE NO ACTION ON UPDATE NO ACTION,
    CONSTRAINT [FK_ApiKeyPermission_Permission] FOREIGN KEY ([PermissionCode])
        REFERENCES [claster_security].[Permission] ([PermissionCode]) ON DELETE NO ACTION ON UPDATE NO ACTION,
    CONSTRAINT [CK_ApiKeyPermission_KeyId] CHECK
        ([claster_security].[fn_IsApiIdentifier](CONVERT(VARBINARY(64), [KeyId])) = 1),
    CONSTRAINT [CK_ApiKeyPermission_PermissionCode] CHECK
        (DATALENGTH([PermissionCode]) = LEN([PermissionCode]) AND LEN([PermissionCode]) > 0),
    CONSTRAINT [CK_ApiKeyPermission_AssignedAtUtc] CHECK (DATEPART(TZOFFSET, [AssignedAtUtc]) = 0),
    CONSTRAINT [CK_ApiKeyPermission_AssignedBy] CHECK (LEN(LTRIM(RTRIM([AssignedBy]))) > 0)
);';

    -- 06 - Audit amministrativo
    EXEC sys.sp_executesql N'CREATE TABLE [claster_security].[ApiKeyAuditLog]
(
    [AuditId]       BIGINT IDENTITY(1,1) NOT NULL,
    [ClientId]      VARCHAR(64) COLLATE Latin1_General_100_BIN2 NOT NULL,
    [KeyId]         VARCHAR(64) COLLATE Latin1_General_100_BIN2 NULL,
    [EventType]     VARCHAR(40) COLLATE Latin1_General_100_BIN2 NOT NULL,
    [EventAtUtc]    DATETIMEOFFSET(7) NOT NULL CONSTRAINT [DF_ApiKeyAuditLog_EventAtUtc]
                    DEFAULT (TODATETIMEOFFSET(SYSUTCDATETIME(), ''+00:00'')),
    [PerformedBy]   NVARCHAR(256) NOT NULL,
    [CorrelationId] UNIQUEIDENTIFIER NOT NULL,
    [EventDetails]  NVARCHAR(MAX) NULL,
    CONSTRAINT [PK_ApiKeyAuditLog] PRIMARY KEY CLUSTERED ([AuditId]),
    CONSTRAINT [FK_ApiKeyAuditLog_ApiClient] FOREIGN KEY ([ClientId])
        REFERENCES [claster_security].[ApiClient] ([ClientId]) ON DELETE NO ACTION ON UPDATE NO ACTION,
    CONSTRAINT [FK_ApiKeyAuditLog_ApiKeyCredential] FOREIGN KEY ([ClientId], [KeyId])
        REFERENCES [claster_security].[ApiKeyCredential] ([ClientId], [KeyId]) ON DELETE NO ACTION ON UPDATE NO ACTION,
    CONSTRAINT [CK_ApiKeyAuditLog_ClientId] CHECK
        ([claster_security].[fn_IsApiIdentifier](CONVERT(VARBINARY(64), [ClientId])) = 1),
    CONSTRAINT [CK_ApiKeyAuditLog_KeyId] CHECK
        ([KeyId] IS NULL OR [claster_security].[fn_IsApiIdentifier](CONVERT(VARBINARY(64), [KeyId])) = 1),
    CONSTRAINT [CK_ApiKeyAuditLog_EventType] CHECK
        (DATALENGTH([EventType]) = LEN([EventType]) AND [EventType] IN
        (''CLIENT_CREATED'', ''CLIENT_UPDATED'', ''CLIENT_ENABLED'', ''CLIENT_DISABLED'',
         ''KEY_CREATED'', ''KEY_ACTIVATED'', ''KEY_SUSPENDED'', ''KEY_REACTIVATED'',
         ''KEY_REVOKED'', ''KEY_EXPIRY_SHORTENED'', ''KEY_PERMISSION_ASSIGNED'', ''KEY_PERMISSION_REMOVED'', ''KEY_METADATA_UPDATED'')),
    CONSTRAINT [CK_ApiKeyAuditLog_EventScope] CHECK
        (([KeyId] IS NULL AND [EventType] IN (''CLIENT_CREATED'', ''CLIENT_UPDATED'', ''CLIENT_ENABLED'', ''CLIENT_DISABLED''))
          OR ([KeyId] IS NOT NULL AND [EventType] LIKE ''KEY[_]%'')),
    CONSTRAINT [CK_ApiKeyAuditLog_EventAtUtc] CHECK (DATEPART(TZOFFSET, [EventAtUtc]) = 0),
    CONSTRAINT [CK_ApiKeyAuditLog_PerformedBy] CHECK (LEN(LTRIM(RTRIM([PerformedBy]))) > 0),
    CONSTRAINT [CK_ApiKeyAuditLog_CorrelationId] CHECK
        ([CorrelationId] <> CONVERT(UNIQUEIDENTIFIER, ''00000000-0000-0000-0000-000000000000'')),
    -- ISJSON verifica la sintassi (oggetto o array), NON l''assenza di segreti.
    CONSTRAINT [CK_ApiKeyAuditLog_EventDetails] CHECK
        ([EventDetails] IS NULL OR ISJSON([EventDetails]) = 1)
);';

    -- 07 - Indici aggiuntivi (PK e UQ generano già i loro indici)
    EXEC sys.sp_executesql N'CREATE NONCLUSTERED INDEX [IX_ApiKeyCredential_ClientId_ExpiresAtUtc]
    ON [claster_security].[ApiKeyCredential] ([ClientId], [ExpiresAtUtc]);
CREATE NONCLUSTERED INDEX [IX_ApiKeyCredential_ExpiresAtUtc]
    ON [claster_security].[ApiKeyCredential] ([ExpiresAtUtc])
    INCLUDE ([ClientId], [Enabled], [ActivatedAtUtc], [RevokedAtUtc]);
CREATE NONCLUSTERED INDEX [IX_ApiKeyCredential_ClientId_ReplacesKeyId]
    ON [claster_security].[ApiKeyCredential] ([ClientId], [ReplacesKeyId]);
CREATE NONCLUSTERED INDEX [IX_ApiKeyPermission_PermissionCode_KeyId]
    ON [claster_security].[ApiKeyPermission] ([PermissionCode], [KeyId]);
CREATE NONCLUSTERED INDEX [IX_ApiKeyAuditLog_ClientId_EventAtUtc]
    ON [claster_security].[ApiKeyAuditLog] ([ClientId], [EventAtUtc]);
CREATE NONCLUSTERED INDEX [IX_ApiKeyAuditLog_KeyId_EventAtUtc]
    ON [claster_security].[ApiKeyAuditLog] ([KeyId], [EventAtUtc]);
CREATE NONCLUSTERED INDEX [IX_ApiKeyAuditLog_CorrelationId]
    ON [claster_security].[ApiKeyAuditLog] ([CorrelationId]);';

    -- 08 - Seed: esclusivamente i quattro permessi già implementati
    EXEC sys.sp_executesql N'INSERT INTO [claster_security].[Permission] ([PermissionCode], [DisplayName], [Description])
VALUES
    (''payload.write'', N''Acquisizione dei payload'', N''Consente la trasmissione dei payload di analisi del traffico.''),
    (''payload.read'', N''Consultazione dei payload'', N''Consente la lettura dei payload acquisiti.''),
    (''payload.status'', N''Consultazione dello stato dei payload'', N''Consente la lettura dello stato di elaborazione dei payload.''),
    (''payload.delete'', N''Cancellazione dei payload'', N''Consente la cancellazione dei payload; non conferisce privilegi di amministrazione delle API Key.'');';

    -- 09 - Extended Properties: dizionario dati integrato nel database.
    EXEC sys.sp_addextendedproperty @name = N'MS_Description',
        @value = N'CLASTER: identità applicative, credenziali API Key, permessi e audit amministrativo. DDL revisione 1.0.',
        @level0type = N'SCHEMA', @level0name = N'claster_security';
    EXEC sys.sp_addextendedproperty @name = N'CLASTER_DDL_Revision',
        @value = N'1.0',
        @level0type = N'SCHEMA', @level0name = N'claster_security';
    EXEC sys.sp_addextendedproperty @name = N'CLASTER_SourceCommit',
        @value = N'f5ce9d329c0c5fdeba3b2c153cf655f2a242b4a8',
        @level0type = N'SCHEMA', @level0name = N'claster_security';
    EXEC sys.sp_addextendedproperty @name = N'MS_Description',
        @value = N'Valida la sequenza di byte di un identificativo: ASCII alfanumerico, trattino o underscore; lunghezza 1-64.',
        @level0type = N'SCHEMA', @level0name = N'claster_security',
        @level1type = N'FUNCTION', @level1name = N'fn_IsApiIdentifier';

    -- ApiClient
    EXEC sys.sp_addextendedproperty @name = N'MS_Description',
        @value = N'Anagrafica delle identità applicative; il client è distinto dalle singole API Key.',
        @level0type = N'SCHEMA', @level0name = N'claster_security',
        @level1type = N'TABLE', @level1name = N'ApiClient';
    EXEC sys.sp_addextendedproperty @name = N'MS_Description',
        @value = N'Identificativo applicativo stabile e immutabile. ASCII da 1 a 64 caratteri, confronto case-sensitive.',
        @level0type = N'SCHEMA', @level0name = N'claster_security',
        @level1type = N'TABLE', @level1name = N'ApiClient',
        @level2type = N'COLUMN', @level2name = N'ClientId';
    EXEC sys.sp_addextendedproperty @name = N'MS_Description',
        @value = N'Denominazione leggibile del client.',
        @level0type = N'SCHEMA', @level0name = N'claster_security',
        @level1type = N'TABLE', @level1name = N'ApiClient',
        @level2type = N'COLUMN', @level2name = N'DisplayName';
    EXEC sys.sp_addextendedproperty @name = N'MS_Description',
        @value = N'Descrizione facoltativa dell’identità applicativa.',
        @level0type = N'SCHEMA', @level0name = N'claster_security',
        @level1type = N'TABLE', @level1name = N'ApiClient',
        @level2type = N'COLUMN', @level2name = N'Description';
    EXEC sys.sp_addextendedproperty @name = N'MS_Description',
        @value = N'Abilitazione globale del client; 0 blocca tutte le credenziali. Default 0.',
        @level0type = N'SCHEMA', @level0name = N'claster_security',
        @level1type = N'TABLE', @level1name = N'ApiClient',
        @level2type = N'COLUMN', @level2name = N'Enabled';
    EXEC sys.sp_addextendedproperty @name = N'MS_Description',
        @value = N'Istante di creazione in UTC, attribuito dal DB in assenza di valore esplicito.',
        @level0type = N'SCHEMA', @level0name = N'claster_security',
        @level1type = N'TABLE', @level1name = N'ApiClient',
        @level2type = N'COLUMN', @level2name = N'CreatedAtUtc';
    EXEC sys.sp_addextendedproperty @name = N'MS_Description',
        @value = N'Identità dell’operatore di creazione; da ricavare da un contesto amministrativo attendibile.',
        @level0type = N'SCHEMA', @level0name = N'claster_security',
        @level1type = N'TABLE', @level1name = N'ApiClient',
        @level2type = N'COLUMN', @level2name = N'CreatedBy';
    EXEC sys.sp_addextendedproperty @name = N'MS_Description',
        @value = N'Istante UTC dell’ultima modifica amministrativa; NULL se non modificato.',
        @level0type = N'SCHEMA', @level0name = N'claster_security',
        @level1type = N'TABLE', @level1name = N'ApiClient',
        @level2type = N'COLUMN', @level2name = N'ModifiedAtUtc';
    EXEC sys.sp_addextendedproperty @name = N'MS_Description',
        @value = N'Identità dell’ultimo operatore di modifica; NULL insieme a ModifiedAtUtc.',
        @level0type = N'SCHEMA', @level0name = N'claster_security',
        @level1type = N'TABLE', @level1name = N'ApiClient',
        @level2type = N'COLUMN', @level2name = N'ModifiedBy';
    EXEC sys.sp_addextendedproperty @name = N'MS_Description',
        @value = N'Token binario di concorrenza ottimistica; non rappresenta una data.',
        @level0type = N'SCHEMA', @level0name = N'claster_security',
        @level1type = N'TABLE', @level1name = N'ApiClient',
        @level2type = N'COLUMN', @level2name = N'RowVersion';

    -- ApiKeyCredential
    EXEC sys.sp_addextendedproperty @name = N'MS_Description',
        @value = N'Credenziali individuali e relativo ciclo di vita. Nessuna chiave originale; stato logico derivato.',
        @level0type = N'SCHEMA', @level0name = N'claster_security',
        @level1type = N'TABLE', @level1name = N'ApiKeyCredential';
    EXEC sys.sp_addextendedproperty @name = N'MS_Description',
        @value = N'Identificativo pubblico della credenziale, case-sensitive, non riutilizzabile secondo le procedure future.',
        @level0type = N'SCHEMA', @level0name = N'claster_security',
        @level1type = N'TABLE', @level1name = N'ApiKeyCredential',
        @level2type = N'COLUMN', @level2name = N'KeyId';
    EXEC sys.sp_addextendedproperty @name = N'MS_Description',
        @value = N'Identità applicativa titolare della credenziale.',
        @level0type = N'SCHEMA', @level0name = N'claster_security',
        @level1type = N'TABLE', @level1name = N'ApiKeyCredential',
        @level2type = N'COLUMN', @level2name = N'ClientId';
    EXEC sys.sp_addextendedproperty @name = N'MS_Description',
        @value = N'Digest binario di 32 byte SHA-256 dell’intera stringa UTF-8 keyId.secret. Non è il segreto originale.',
        @level0type = N'SCHEMA', @level0name = N'claster_security',
        @level1type = N'TABLE', @level1name = N'ApiKeyCredential',
        @level2type = N'COLUMN', @level2name = N'SecretHash';
    EXEC sys.sp_addextendedproperty @name = N'MS_Description',
        @value = N'Descrizione facoltativa della finalità della credenziale.',
        @level0type = N'SCHEMA', @level0name = N'claster_security',
        @level1type = N'TABLE', @level1name = N'ApiKeyCredential',
        @level2type = N'COLUMN', @level2name = N'Description';
    EXEC sys.sp_addextendedproperty @name = N'MS_Description',
        @value = N'Abilitazione individuale; non implica validità temporale né abilitazione del client. Default 0.',
        @level0type = N'SCHEMA', @level0name = N'claster_security',
        @level1type = N'TABLE', @level1name = N'ApiKeyCredential',
        @level2type = N'COLUMN', @level2name = N'Enabled';
    EXEC sys.sp_addextendedproperty @name = N'MS_Description',
        @value = N'Istante UTC di emissione della credenziale.',
        @level0type = N'SCHEMA', @level0name = N'claster_security',
        @level1type = N'TABLE', @level1name = N'ApiKeyCredential',
        @level2type = N'COLUMN', @level2name = N'CreatedAtUtc';
    EXEC sys.sp_addextendedproperty @name = N'MS_Description',
        @value = N'Identità attendibile dell’operatore che registra la credenziale.',
        @level0type = N'SCHEMA', @level0name = N'claster_security',
        @level1type = N'TABLE', @level1name = N'ApiKeyCredential',
        @level2type = N'COLUMN', @level2name = N'CreatedBy';
    EXEC sys.sp_addextendedproperty @name = N'MS_Description',
        @value = N'Istante UTC della prima attivazione; NULL finché non attivata. Da rendere immutabile tramite procedure.',
        @level0type = N'SCHEMA', @level0name = N'claster_security',
        @level1type = N'TABLE', @level1name = N'ApiKeyCredential',
        @level2type = N'COLUMN', @level2name = N'ActivatedAtUtc';
    EXEC sys.sp_addextendedproperty @name = N'MS_Description',
        @value = N'Scadenza obbligatoria UTC, successiva alla creazione e alla prima attivazione. Nessuna proroga tramite procedure.',
        @level0type = N'SCHEMA', @level0name = N'claster_security',
        @level1type = N'TABLE', @level1name = N'ApiKeyCredential',
        @level2type = N'COLUMN', @level2name = N'ExpiresAtUtc';
    EXEC sys.sp_addextendedproperty @name = N'MS_Description',
        @value = N'Istante UTC della revoca definitiva; NULL in assenza di revoca.',
        @level0type = N'SCHEMA', @level0name = N'claster_security',
        @level1type = N'TABLE', @level1name = N'ApiKeyCredential',
        @level2type = N'COLUMN', @level2name = N'RevokedAtUtc';
    EXEC sys.sp_addextendedproperty @name = N'MS_Description',
        @value = N'Identità dell’operatore di revoca; obbligatoria in caso di revoca.',
        @level0type = N'SCHEMA', @level0name = N'claster_security',
        @level1type = N'TABLE', @level1name = N'ApiKeyCredential',
        @level2type = N'COLUMN', @level2name = N'RevokedBy';
    EXEC sys.sp_addextendedproperty @name = N'MS_Description',
        @value = N'Motivazione della revoca; non deve contenere segreti.',
        @level0type = N'SCHEMA', @level0name = N'claster_security',
        @level1type = N'TABLE', @level1name = N'ApiKeyCredential',
        @level2type = N'COLUMN', @level2name = N'RevocationReason';
    EXEC sys.sp_addextendedproperty @name = N'MS_Description',
        @value = N'Identificativo della credenziale precedente dello stesso client; NULL per prima emissione o chiave indipendente.',
        @level0type = N'SCHEMA', @level0name = N'claster_security',
        @level1type = N'TABLE', @level1name = N'ApiKeyCredential',
        @level2type = N'COLUMN', @level2name = N'ReplacesKeyId';
    EXEC sys.sp_addextendedproperty @name = N'MS_Description',
        @value = N'Istante UTC dell’ultima modifica amministrativa; NULL se non modificata.',
        @level0type = N'SCHEMA', @level0name = N'claster_security',
        @level1type = N'TABLE', @level1name = N'ApiKeyCredential',
        @level2type = N'COLUMN', @level2name = N'ModifiedAtUtc';
    EXEC sys.sp_addextendedproperty @name = N'MS_Description',
        @value = N'Identità dell’ultimo operatore di modifica; coerente con ModifiedAtUtc.',
        @level0type = N'SCHEMA', @level0name = N'claster_security',
        @level1type = N'TABLE', @level1name = N'ApiKeyCredential',
        @level2type = N'COLUMN', @level2name = N'ModifiedBy';
    EXEC sys.sp_addextendedproperty @name = N'MS_Description',
        @value = N'Token binario per rilevare modifiche concorrenti; non è un timestamp temporale.',
        @level0type = N'SCHEMA', @level0name = N'claster_security',
        @level1type = N'TABLE', @level1name = N'ApiKeyCredential',
        @level2type = N'COLUMN', @level2name = N'RowVersion';

    -- Permission
    EXEC sys.sp_addextendedproperty @name = N'MS_Description',
        @value = N'Catalogo dei permessi riconosciuti dalle Authorization Policies di API.Claster. Estensioni mediante migrazione versionata.',
        @level0type = N'SCHEMA', @level0name = N'claster_security',
        @level1type = N'TABLE', @level1name = N'Permission';
    EXEC sys.sp_addextendedproperty @name = N'MS_Description',
        @value = N'Codice case-sensitive del permesso applicativo; corrisponde al valore del claim permission.',
        @level0type = N'SCHEMA', @level0name = N'claster_security',
        @level1type = N'TABLE', @level1name = N'Permission',
        @level2type = N'COLUMN', @level2name = N'PermissionCode';
    EXEC sys.sp_addextendedproperty @name = N'MS_Description',
        @value = N'Denominazione leggibile del permesso.',
        @level0type = N'SCHEMA', @level0name = N'claster_security',
        @level1type = N'TABLE', @level1name = N'Permission',
        @level2type = N'COLUMN', @level2name = N'DisplayName';
    EXEC sys.sp_addextendedproperty @name = N'MS_Description',
        @value = N'Descrizione facoltativa dell’ambito funzionale del permesso.',
        @level0type = N'SCHEMA', @level0name = N'claster_security',
        @level1type = N'TABLE', @level1name = N'Permission',
        @level2type = N'COLUMN', @level2name = N'Description';

    -- ApiKeyPermission
    EXEC sys.sp_addextendedproperty @name = N'MS_Description',
        @value = N'Relazione N:M fra credenziali e permessi; profilo da congelare dopo la prima attivazione tramite procedure.',
        @level0type = N'SCHEMA', @level0name = N'claster_security',
        @level1type = N'TABLE', @level1name = N'ApiKeyPermission';
    EXEC sys.sp_addextendedproperty @name = N'MS_Description',
        @value = N'Credenziale alla quale è assegnato il permesso.',
        @level0type = N'SCHEMA', @level0name = N'claster_security',
        @level1type = N'TABLE', @level1name = N'ApiKeyPermission',
        @level2type = N'COLUMN', @level2name = N'KeyId';
    EXEC sys.sp_addextendedproperty @name = N'MS_Description',
        @value = N'Permesso appartenente al catalogo autorizzato.',
        @level0type = N'SCHEMA', @level0name = N'claster_security',
        @level1type = N'TABLE', @level1name = N'ApiKeyPermission',
        @level2type = N'COLUMN', @level2name = N'PermissionCode';
    EXEC sys.sp_addextendedproperty @name = N'MS_Description',
        @value = N'Istante UTC dell’assegnazione iniziale.',
        @level0type = N'SCHEMA', @level0name = N'claster_security',
        @level1type = N'TABLE', @level1name = N'ApiKeyPermission',
        @level2type = N'COLUMN', @level2name = N'AssignedAtUtc';
    EXEC sys.sp_addextendedproperty @name = N'MS_Description',
        @value = N'Identità attendibile dell’operatore che assegna il permesso.',
        @level0type = N'SCHEMA', @level0name = N'claster_security',
        @level1type = N'TABLE', @level1name = N'ApiKeyPermission',
        @level2type = N'COLUMN', @level2name = N'AssignedBy';

    -- ApiKeyAuditLog
    EXEC sys.sp_addextendedproperty @name = N'MS_Description',
        @value = N'Registro degli eventi amministrativi; append-only da garantire mediante ruoli e procedure future. Non registra ogni richiesta HTTP.',
        @level0type = N'SCHEMA', @level0name = N'claster_security',
        @level1type = N'TABLE', @level1name = N'ApiKeyAuditLog';
    EXEC sys.sp_addextendedproperty @name = N'MS_Description',
        @value = N'Identificativo progressivo tecnico dell’evento; non garantisce assenza di salti né ordine di commit.',
        @level0type = N'SCHEMA', @level0name = N'claster_security',
        @level1type = N'TABLE', @level1name = N'ApiKeyAuditLog',
        @level2type = N'COLUMN', @level2name = N'AuditId';
    EXEC sys.sp_addextendedproperty @name = N'MS_Description',
        @value = N'Identità applicativa oggetto dell’evento.',
        @level0type = N'SCHEMA', @level0name = N'claster_security',
        @level1type = N'TABLE', @level1name = N'ApiKeyAuditLog',
        @level2type = N'COLUMN', @level2name = N'ClientId';
    EXEC sys.sp_addextendedproperty @name = N'MS_Description',
        @value = N'Credenziale oggetto dell’evento, obbligatoria per eventi KEY e assente per eventi CLIENT.',
        @level0type = N'SCHEMA', @level0name = N'claster_security',
        @level1type = N'TABLE', @level1name = N'ApiKeyAuditLog',
        @level2type = N'COLUMN', @level2name = N'KeyId';
    EXEC sys.sp_addextendedproperty @name = N'MS_Description',
        @value = N'Codice case-sensitive appartenente al dominio degli eventi amministrativi.',
        @level0type = N'SCHEMA', @level0name = N'claster_security',
        @level1type = N'TABLE', @level1name = N'ApiKeyAuditLog',
        @level2type = N'COLUMN', @level2name = N'EventType';
    EXEC sys.sp_addextendedproperty @name = N'MS_Description',
        @value = N'Istante UTC dell’evento amministrativo.',
        @level0type = N'SCHEMA', @level0name = N'claster_security',
        @level1type = N'TABLE', @level1name = N'ApiKeyAuditLog',
        @level2type = N'COLUMN', @level2name = N'EventAtUtc';
    EXEC sys.sp_addextendedproperty @name = N'MS_Description',
        @value = N'Identità attendibile dell’operatore responsabile dell’evento.',
        @level0type = N'SCHEMA', @level0name = N'claster_security',
        @level1type = N'TABLE', @level1name = N'ApiKeyAuditLog',
        @level2type = N'COLUMN', @level2name = N'PerformedBy';
    EXEC sys.sp_addextendedproperty @name = N'MS_Description',
        @value = N'UUID non nullo e non vuoto condiviso dagli eventi di una stessa operazione.',
        @level0type = N'SCHEMA', @level0name = N'claster_security',
        @level1type = N'TABLE', @level1name = N'ApiKeyAuditLog',
        @level2type = N'COLUMN', @level2name = N'CorrelationId';
    EXEC sys.sp_addextendedproperty @name = N'MS_Description',
        @value = N'Dettagli opzionali JSON (oggetto o array); escludere chiavi, hash e altri segreti tramite procedure controllate.',
        @level0type = N'SCHEMA', @level0name = N'claster_security',
        @level1type = N'TABLE', @level1name = N'ApiKeyAuditLog',
        @level2type = N'COLUMN', @level2name = N'EventDetails';

    -- 10 - Controlli finali del deployment prima del COMMIT.
    IF (SELECT COUNT(*) FROM sys.tables WHERE schema_id = SCHEMA_ID(N'claster_security')) <> 5
        THROW 51006, N'Numero inatteso di tabelle create.', 1;
    IF EXISTS (SELECT 1 FROM sys.check_constraints
               WHERE schema_id = SCHEMA_ID(N'claster_security') AND (is_disabled = 1 OR is_not_trusted = 1))
        THROW 51007, N'CHECK disabilitato o non trusted.', 1;
    IF EXISTS (SELECT 1 FROM sys.foreign_keys
               WHERE schema_id = SCHEMA_ID(N'claster_security') AND (is_disabled = 1 OR is_not_trusted = 1))
        THROW 51008, N'FK disabilitata o non trusted.', 1;
    EXEC sys.sp_executesql N'
        IF (SELECT COUNT(*) FROM [claster_security].[Permission]) <> 4
            THROW 51009, N''Popolamento iniziale dei permessi non conforme.'', 1;
        IF EXISTS (SELECT 1 FROM [claster_security].[ApiClient])
           OR EXISTS (SELECT 1 FROM [claster_security].[ApiKeyCredential])
           OR EXISTS (SELECT 1 FROM [claster_security].[ApiKeyPermission])
           OR EXISTS (SELECT 1 FROM [claster_security].[ApiKeyAuditLog])
            THROW 51010, N''Dati inattesi al termine della prima installazione.'', 1;';
    IF EXISTS
    (
        SELECT 1 FROM sys.tables t JOIN sys.columns c ON t.object_id = c.object_id
        LEFT JOIN sys.extended_properties ep ON ep.class = 1 AND ep.major_id = c.object_id
            AND ep.minor_id = c.column_id AND ep.name = N'MS_Description'
        WHERE t.schema_id = SCHEMA_ID(N'claster_security') AND ep.major_id IS NULL
    )
        THROW 51011, N'Descrizioni delle colonne incomplete.', 1;

    COMMIT TRANSACTION;
    SELECT DB_NAME() AS [DatabaseName], N'claster_security' AS [SchemaName],
           N'1.0' AS [DdlRevision], N'OK - Installazione strutturale completata' AS [Result];
END TRY
BEGIN CATCH
    IF XACT_STATE() <> 0 ROLLBACK TRANSACTION;
    THROW;
END CATCH;

/*
===============================================================================
 LIMITI INTENZIONALI DEL DDL E REQUISITI DELLA FASE SUCCESSIVA
-------------------------------------------------------------------------------
 VI-01..VI-16: vincoli strutturali e temporali sulla singola riga.
 VI-17: immutabilità KeyId, ClientId, hash, dati di emissione, ReplacesKeyId;
        non garantita da PK/UQ/CHECK. Procedure e privilegi.
 VI-18: almeno un permesso prima dell'attivazione; transazione e lock coordinati.
 VI-19..VI-21: revoca irreversibile, divieto di riattivare scadute e prorogare;
        verifica stato precedente e UTC autorevole nelle procedure.
 VI-22: stesso client per sostituzione: FK composta.
 VI-23: auto-riferimento vietato dal CHECK; cicli indiretti e ordine storico
        da impedire nelle procedure (precedente esistente, non modificabile).
 VI-24: congelare i permessi alla prima attivazione; controllo transazionale.
 VI-25: coerenza audit client/credenziale: FK composta + FK cliente obbligatoria.
 VI-26: ROWVERSION è disponibile; confronto del token e lock nelle procedure.
 VI-27: NO ACTION evita cancellazioni a cascata, non vieta ogni DELETE;
        nessun DML diretto ai ruoli operativi, retention da definire.
 VI-28: atomicità audit e modifica amministrativa da garantire in ogni procedura.
 VI-29: coppia ModifiedAtUtc/ModifiedBy e UTC controllate.
 VI-30: JSON sintatticamente valido non equivale a contenuto privo di segreti;
        usare dettagli da allowlist, senza input grezzi, chiavi o hash.

 Il DDL controlla i valori memorizzati. Le procedure dovranno validare gli input
 prima di convertirli nei tipi delle colonne (lunghezze, ASCII Unicode originale,
 valori BIT, hash, whitespace, date e metadati); evitare troncamento/conversioni
 implicite. Validare l'identità dell'operatore da una fonte attendibile.
 Non esiste una colonna Status: la scadenza si valuta all'istante di verifica.
 Enabled=1 può permanere dopo la scadenza: non equivale ad autenticabilità.
 Non sono implementati authentication store, viste, ruoli, grant o trigger.
 La protezione append-only e fail-closed non è ancora operativa.
 Non utilizzare lo schema come credential store di produzione in questa fase.
===============================================================================
*/
