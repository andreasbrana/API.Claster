namespace API.Claster.Security.Authentication;

// Nomi condivisi dallo schema ASP.NET Core e dal contratto OpenAPI.
public static class ApiKeyDefaults
{
    public const string Scheme = "ApiKey";
    public const string HeaderName = "X-API-Key";
    public const string ClientIdClaim = "client_id";
}
