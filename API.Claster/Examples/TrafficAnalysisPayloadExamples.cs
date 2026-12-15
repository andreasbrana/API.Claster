using API.Claster.Constants;
using API.Claster.Contracts;
using API.Claster.DTOs;

namespace API.Claster.Examples;

// Dati dimostrativi fissi: non provengono da ARPAT o dalla base dati.
// Le factory restituiscono nuove istanze, senza stato condiviso mutabile.
public static class TrafficAnalysisPayloadExamples
{
    public static readonly Guid PayloadId =
        Guid.Parse("550e8400-e29b-41d4-a716-446655440001");

    public static readonly Guid MissingPayloadId =
        Guid.Parse("550e8400-e29b-41d4-a716-446655440004");

    private static DateTimeOffset Utc(int hour, int minute, int second = 0) =>
        new(2026, 11, 25, hour, minute, second, TimeSpan.Zero);

    public static Place StudyArea() => new(
        Guid.Parse("550e8400-e29b-41d4-a716-446655440000"),
        "Marina di Pisa");

    public static ReferencePeriod Period() => new(Utc(8, 0), Utc(9, 0));

    public static DirectionRating Rating() => new(
        Overall: 0.8,
        TravelTime: 0.9,
        Noise: 0.7,
        Safety: null);

    public static Direction FirstDirection() => new(
        Id: Guid.Parse("550e8400-e29b-41d4-a716-446655440002"),
        Name: "Demonstration direction A",
        DistanceM: 600,
        TravelTimeS: 60,
        AverageSpeedKmh: 36,
        TrafficLevel: TrafficLevel.LOW,
        Rating: Rating(),
        Rank: 1);

    private static Direction SecondDirection() => new(
        Id: Guid.Parse("550e8400-e29b-41d4-a716-446655440003"),
        Name: "Demonstration direction B",
        DistanceM: 600,
        TravelTimeS: 90,
        AverageSpeedKmh: 24,
        TrafficLevel: TrafficLevel.MEDIUM,
        Rating: new DirectionRating(0.6, 0.5, 0.7, null),
        Rank: 2);

    // Distanza, tempo, velocità, rating e rank sono coerenti
    // con i controlli formali e semantici del contratto CLASTER.
    public static TrafficAnalysisPayload Payload() => new(
        SchemaVersion: "1.0",
        Id: PayloadId,
        GeneratedAt: Utc(9, 0, 10),
        ReferencePeriod: Period(),
        Place: StudyArea(),
        Directions: new[] { FirstDirection(), SecondDirection() });

    // Esempio di stato iniziale; PENDING è previsto dal DDL.
    public static TrafficAnalysisPayloadStatusResponse Status() => new(
        Id: PayloadId,
        SchemaVersion: "1.0",
        ReceivedAt: Utc(9, 1),
        ValidatedAt: null,
        StoredAt: null,
        ProcessedAt: null,
        ValidationStatus: "PENDING",
        ProcessingStatus: "PENDING",
        ReceptionCount: 1,
        ValidationDetails: null);

    public static TrafficAnalysisPayloadWriteResponse Created() =>
        new(TrafficAnalysisPayloadMessages.Created);

    public static TrafficAnalysisPayloadWriteResponse AlreadyExists() =>
        new(TrafficAnalysisPayloadMessages.AlreadyExists);
}
