EXEC sys.sp_executesql N'CREATE TABLE [claster_core].[Place] (
    [PlaceId] uniqueidentifier NOT NULL,
    [Name] nvarchar(512) NOT NULL,
    CONSTRAINT [PK_Place] PRIMARY KEY CLUSTERED ([PlaceId])
);';
    
EXEC sys.sp_executesql N'CREATE TABLE [claster_raw].[PayloadReception] (
    [ReceptionId] bigint IDENTITY(1,1) NOT NULL,
    [ReceivedAt] datetime2(7) NOT NULL,
    [RawPayload] varbinary(max) NOT NULL,
    [ContentHash] binary(32) NOT NULL,
    [ClaimedRunId] nvarchar(max) NULL,
    [RunId] uniqueidentifier NULL,
    [SchemaRevisionId] bigint NULL,
    [ValidationProfile] nvarchar(max) NULL,
    [ValidationStatus] varchar(16) COLLATE Latin1_General_100_BIN2 NOT NULL CONSTRAINT [DF_PayloadReception_ValidationStatus] DEFAULT (''PENDING''),
    [ProcessingStatus] varchar(16) COLLATE Latin1_General_100_BIN2 NOT NULL CONSTRAINT [DF_PayloadReception_ProcessingStatus] DEFAULT (''PENDING''),
    [ValidationDetails] nvarchar(max) NULL,
    [ProcessedAt] datetime2(7) NULL,
    CONSTRAINT [PK_PayloadReception] PRIMARY KEY CLUSTERED ([ReceptionId])
);';