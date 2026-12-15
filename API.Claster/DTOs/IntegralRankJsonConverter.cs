// Importa i tipi per la gestione delle impostazioni culturali
using System.Globalization;
// Importa i tipi numerici a precisione arbitraria
using System.Numerics;
// Importa i tipi per l'elaborazione dei dati JSON
using System.Text.Json;
// Importa le funzionalità di serializzazione e deserializzazione JSON
using System.Text.Json.Serialization;

// Dichiara lo spazio dei nomi dei DTO di CLASTER
namespace API.Claster.DTOs;

// JSON Schema integer ammette anche 1.0 e 1e0. Nessun arrotondamento.
// Il limite Int32 riguarda la rappresentazione applicativa, non il dominio.
public sealed class IntegralRankJsonConverter : JsonConverter<int>
{
    // Ridefinisce il metodo di deserializzazione del valore intero
    public override int Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        // Verifica che il token JSON sia di tipo numerico
        if (reader.TokenType != JsonTokenType.Number)
            // Genera un'eccezione se il token non è numerico
            throw new JsonException("Rank must be a JSON number.");
        // Restituisce il valore se direttamente rappresentabile come Int32
        if (reader.TryGetInt32(out int rank)) return rank;

        // Acquisisce il valore JSON garantendo il rilascio delle risorse
        using var document = JsonDocument.ParseValue(ref reader);
        // Recupera la rappresentazione testuale originale del valore numerico
        string token = document.RootElement.GetRawText();
        // Individua la posizione del separatore della notazione esponenziale
        int e = token.IndexOfAny(new[] { 'e', 'E' });
        // Estrae la mantissa escludendo l'eventuale parte esponenziale
        string mantissa = e < 0 ? token : token[..e];
        // Determina l'esponente utilizzando un intero a precisione arbitraria
        BigInteger exponent = e < 0 ? BigInteger.Zero :
            BigInteger.Parse(token[(e + 1)..], CultureInfo.InvariantCulture);
        // Verifica se la mantissa presenta il segno negativo
        bool negative = mantissa.StartsWith("-", StringComparison.Ordinal);
        // Rimuove l'eventuale segno negativo dalla mantissa
        if (negative) mantissa = mantissa[1..];
        // Individua la posizione del separatore decimale
        int dot = mantissa.IndexOf('.');
        // Determina il numero di cifre della parte frazionaria
        int fractionalDigits = dot < 0 ? 0 : mantissa.Length - dot - 1;
        // Rimuove il separatore decimale e gli zeri iniziali
        string digits = mantissa.Replace(".", "").TrimStart('0');
        // Restituisce zero se non rimangono cifre significative
        if (digits.Length == 0) return 0;
        // Calcola la scala decimale effettiva del valore numerico
        BigInteger scale = exponent - fractionalDigits;
        // Verifica se la scala decimale effettiva è negativa
        if (scale < 0)
        {
            // Determina il numero di cifre finali da rimuovere
            BigInteger remove = -scale;
            // Genera un'eccezione se il valore non può essere intero
            if (remove > digits.Length) throw new JsonException("Rank is not an integer.");
            // Converte in Int32 il numero di cifre da rimuovere
            int count = (int)remove;
            // Scorre le cifre finali corrispondenti alla parte frazionaria
            for (int i = digits.Length - count; i < digits.Length; i++)
                // Genera un'eccezione se una cifra frazionaria è diversa da zero
                if (digits[i] != '0') throw new JsonException("Rank is not an integer.");
            // Rimuove le cifre finali della parte frazionaria nulla
            digits = digits[..(digits.Length - count)];
        }
        // Gestisce il caso di scala decimale nulla o positiva
        else
        {
            // Verifica che il numero di cifre non ecceda la capacità di Int32
            if (scale + digits.Length > 10) throw new JsonException("Rank exceeds Int32 capacity.");
            // Aggiunge gli zeri finali richiesti dalla scala decimale
            digits += new string('0', (int)scale);
        }
        // Tenta la conversione in Int32 ripristinando l'eventuale segno negativo
        if (!int.TryParse((negative ? "-" : "") + digits, NumberStyles.AllowLeadingSign,
            CultureInfo.InvariantCulture, out rank))
            // Genera un'eccezione se il valore eccede l'intervallo di Int32
            throw new JsonException("Rank exceeds Int32 capacity.");
        // Restituisce il valore intero risultante dalla deserializzazione
        return rank;
    }

    // Ridefinisce il metodo di serializzazione del valore intero
    public override void Write(Utf8JsonWriter writer, int value, JsonSerializerOptions options)
        // Scrive il valore intero come token numerico JSON
        => writer.WriteNumberValue(value);
}