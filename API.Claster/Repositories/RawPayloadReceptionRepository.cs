using Microsoft.Data.SqlClient;
using System.Data;

namespace API.Claster.Repositories;

/// <summary>Registra una singola ricezione documentale, indipendente dall'area di staging.</summary>
public sealed class RawPayloadReceptionRepository
{
    // Limite operativo iniziale condiviso con la stored procedure.
    public const int MaxPayloadBytes = 1_048_576;
    private readonly string _connectionString;

    public RawPayloadReceptionRepository(IConfiguration configuration)
    {
        _connectionString = configuration.GetConnectionString("ClasterSqlServer")
            ?? throw new InvalidOperationException("ConnectionStrings:ClasterSqlServer mancante.");
    }

    /// <summary>Restituisce l'identificativo della ricezione soltanto dopo il commit SQL.</summary>
    public async Task<long> RegisterAsync(
        byte[] rawPayload, DateTimeOffset receivedAt, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(rawPayload);
        if (rawPayload.Length > MaxPayloadBytes)
            throw new ArgumentOutOfRangeException(nameof(rawPayload));

        await using var connection = new SqlConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);

        using var command = new SqlCommand("[claster_raw].[usp_RegisterPayloadReception]", connection)
        {
            CommandType = CommandType.StoredProcedure,
            CommandTimeout = 15
        };

        command.Parameters.Add("@ReceivedAt", SqlDbType.DateTime2).Scale = 7;
        command.Parameters["@ReceivedAt"].Value = receivedAt.UtcDateTime;
        command.Parameters.Add("@RawPayload", SqlDbType.VarBinary, -1).Value = rawPayload;

        object? result = await command.ExecuteScalarAsync(cancellationToken);
        if (result is not long receptionId || receptionId <= 0)
            throw new InvalidOperationException("Invalid RAW reception identifier.");

        return receptionId;
    }
}
