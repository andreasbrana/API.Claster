using API.Claster.Security.Authentication;
using API.Claster.Security.Authorization;
using Microsoft.Extensions.Options;

namespace API.Claster.Security.Options;

// Rifiuta configurazioni ambigue o incomplete senza riportare segreti nei log.
public sealed class ApiKeyOptionsValidator : IValidateOptions<ApiKeyOptions>
{
    public ValidateOptionsResult Validate(string? name, ApiKeyOptions options)
    {
        var ids = new HashSet<string>(StringComparer.Ordinal);
        var hashes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var credential in options.Credentials)
        {
            if (credential is null ||
                !ApiKeyFormat.IsIdentifier(credential.KeyId) ||
                !ApiKeyFormat.IsIdentifier(credential.ClientId) ||
                !ApiKeyFormat.IsHex256(credential.Sha256) ||
                !ids.Add(credential.KeyId) ||
                !hashes.Add(credential.Sha256) ||
                credential.ExpiresAtUtc == default ||
                credential.ExpiresAtUtc.Offset != TimeSpan.Zero ||
                credential.Permissions is null ||
                credential.Permissions.Length == 0 ||
                !credential.Permissions.All(ClasterPolicies.IsKnownPermission))
            {
                return ValidateOptionsResult.Fail(
                    "Invalid Security:ApiKeys:Credentials configuration. Check identifiers, SHA-256, UTC expiry and permissions.");
            }
        }

        // Nessuna credenziale configurata: l'applicazione si avvia ma non autentica alcun client.
        return ValidateOptionsResult.Success;
    }
}
