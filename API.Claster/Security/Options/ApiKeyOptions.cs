namespace API.Claster.Security.Options;

/// <summary>Configurazione delle credenziali applicative. Non contiene chiavi in chiaro.</summary>
public sealed class ApiKeyOptions
{
    public const string SectionName = "Security:ApiKeys";

    public List<ApiKeyCredential> Credentials { get; set; } = new();
}

public sealed class ApiKeyCredential
{
    // Identificativo pubblico della singola credenziale (consente la rotazione).
    public string KeyId { get; set; } = "";

    // Identità applicativa stabile, distinta dall'identificativo della chiave.
    public string ClientId { get; set; } = "";

    // SHA-256 esadecimale dell'intera stringa keyId.secret.
    public string Sha256 { get; set; } = "";

    // Abilitazione esplicita e scadenza obbligatoria.
    public bool Enabled { get; set; }
    public DateTimeOffset ExpiresAtUtc { get; set; }

    public string[] Permissions { get; set; } = Array.Empty<string>();
}
