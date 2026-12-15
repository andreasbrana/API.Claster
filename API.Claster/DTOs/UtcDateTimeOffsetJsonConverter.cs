using System.Text.Json;
using System.Text.Json.Serialization;

namespace API.Claster.DTOs;

/// <summary>Serializza i timestamp CLASTER in UTC con il suffisso Z.</summary>
/// <remarks>
/// In lettura mantiene l'offset originario per la verifica applicativa.
/// Non sostituisce la validazione lessicale del JSON originario.
/// </remarks>
public sealed class UtcDateTimeOffsetJsonConverter : JsonConverter<DateTimeOffset>
{
    public override DateTimeOffset Read(
        ref Utf8JsonReader reader,
        Type typeToConvert,
        JsonSerializerOptions options)
    {
        if (reader.TokenType != JsonTokenType.String ||
            !reader.TryGetDateTimeOffset(out DateTimeOffset value))
        {
            throw new JsonException("Invalid date-time value.");
        }

        return value;
    }

    public override void Write(
        Utf8JsonWriter writer,
        DateTimeOffset value,
        JsonSerializerOptions options)
    {
        // UtcDateTime ha DateTimeKind.Utc: System.Text.Json scrive Z.
        writer.WriteStringValue(value.UtcDateTime);
    }
}
