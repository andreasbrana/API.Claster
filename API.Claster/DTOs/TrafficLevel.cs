// Importa i tipi per l'elaborazione dei dati JSON
using System.Text.Json;
// Importa le funzionalità di serializzazione e deserializzazione JSON
using System.Text.Json.Serialization;

// Dichiara lo spazio dei nomi dei DTO di CLASTER
using API.Claster.Constants;
using Swashbuckle.AspNetCore.Annotations;

namespace API.Claster.DTOs;

// Associa all'enumerazione il convertitore JSON personalizzato
[JsonConverter(typeof(TrafficLevelJsonConverter))]
// Dichiara l'enumerazione dei livelli di congestione del traffico
[SwaggerSchema(Description = SwaggerSchemaDescriptions.TrafficLevel)]
public enum TrafficLevel
{
    // Identifica un livello di congestione molto basso
    VERY_LOW,
    // Identifica un livello di congestione basso
    LOW,
    // Identifica un livello di congestione medio
    MEDIUM,
    // Identifica un livello di congestione alto
    HIGH,
    // Identifica un livello di congestione molto alto
    VERY_HIGH
}

// Conversione stretta: nessun valore numerico, alias o confronto case-insensitive.
public sealed class TrafficLevelJsonConverter : JsonConverter<TrafficLevel>
{
    // Ridefinisce il metodo di deserializzazione del livello di traffico
    public override TrafficLevel Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        // Verifica che il token JSON sia di tipo stringa
        if (reader.TokenType != JsonTokenType.String)
            // Genera un'eccezione se il token non è una stringa
            throw new JsonException("Traffic level must be a JSON string.");

        // Legge la stringa JSON e restituisce il valore enumerativo corrispondente
        return reader.GetString() switch
        {
            // Converte la stringa VERY_LOW nel corrispondente valore enumerativo
            "VERY_LOW" => TrafficLevel.VERY_LOW,
            // Converte la stringa LOW nel corrispondente valore enumerativo
            "LOW" => TrafficLevel.LOW,
            // Converte la stringa MEDIUM nel corrispondente valore enumerativo
            "MEDIUM" => TrafficLevel.MEDIUM,
            // Converte la stringa HIGH nel corrispondente valore enumerativo
            "HIGH" => TrafficLevel.HIGH,
            // Converte la stringa VERY_HIGH nel corrispondente valore enumerativo
            "VERY_HIGH" => TrafficLevel.VERY_HIGH,
            // Genera un'eccezione se la stringa non è riconosciuta
            _ => throw new JsonException("Unknown traffic level.")
        };
    }

    // Ridefinisce il metodo di serializzazione del livello di traffico
    public override void Write(Utf8JsonWriter writer, TrafficLevel value, JsonSerializerOptions options)
    {
        // Converte il valore enumerativo e scrive la stringa JSON corrispondente
        writer.WriteStringValue(value switch
        {
            // Converte il valore enumerativo VERY_LOW nella corrispondente stringa
            TrafficLevel.VERY_LOW => "VERY_LOW",
            // Converte il valore enumerativo LOW nella corrispondente stringa
            TrafficLevel.LOW => "LOW",
            // Converte il valore enumerativo MEDIUM nella corrispondente stringa
            TrafficLevel.MEDIUM => "MEDIUM",
            // Converte il valore enumerativo HIGH nella corrispondente stringa
            TrafficLevel.HIGH => "HIGH",
            // Converte il valore enumerativo VERY_HIGH nella corrispondente stringa
            TrafficLevel.VERY_HIGH => "VERY_HIGH",
            // Genera un'eccezione se il valore enumerativo non è riconosciuto
            _ => throw new JsonException("Unknown traffic level.")
        });
    }
}