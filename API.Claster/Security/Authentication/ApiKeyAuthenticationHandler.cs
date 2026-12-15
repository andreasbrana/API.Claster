using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using API.Claster.Security.Authorization;
using API.Claster.Security.Options;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Options;

namespace API.Claster.Security.Authentication;

/// <summary>Autentica applicazioni mediante una credenziale API Key individuale.</summary>
public sealed class ApiKeyAuthenticationHandler : AuthenticationHandler<AuthenticationSchemeOptions>
{
    private readonly ApiKeyOptions _credentials;

    public ApiKeyAuthenticationHandler(
        IOptionsMonitor<AuthenticationSchemeOptions> options,
        ILoggerFactory logger,
        UrlEncoder encoder,
        IOptions<ApiKeyOptions> credentials)
        : base(options, logger, encoder)
    {
        // Snapshot di configurazione: rotazione e revoca diventano effettive al riavvio.
        _credentials = credentials.Value;
    }

    protected override Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        if (!Request.Headers.TryGetValue(ApiKeyDefaults.HeaderName, out var values))
            return Task.FromResult(AuthenticateResult.NoResult());

        // Rifiuta credenziali su canali non HTTPS e header ripetuti o malformati.
        if (!Request.IsHttps || values.Count != 1 || values[0] is not string key ||
            !ApiKeyFormat.TryGetKeyId(key, out string keyId))
            return InvalidCredential();

        var credential = _credentials.Credentials.FirstOrDefault(c =>
            string.Equals(c.KeyId, keyId, StringComparison.Ordinal));

        if (credential is null || !credential.Enabled ||
            credential.ExpiresAtUtc <= DateTimeOffset.UtcNow)
            return InvalidCredential();

        // Il valore originale non è persistito. Confronto a tempo costante degli hash.
        byte[] suppliedHash = SHA256.HashData(Encoding.UTF8.GetBytes(key));
        byte[] expectedHash = Convert.FromHexString(credential.Sha256);

        if (!CryptographicOperations.FixedTimeEquals(suppliedHash, expectedHash))
            return InvalidCredential();

        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, credential.ClientId),
            new(ClaimTypes.Name, credential.ClientId),
            new(ApiKeyDefaults.ClientIdClaim, credential.ClientId)
        };

        claims.AddRange(credential.Permissions.Distinct(StringComparer.Ordinal)
            .Select(permission => new Claim(ClasterPolicies.PermissionClaim, permission)));

        var identity = new ClaimsIdentity(claims, Scheme.Name);
        var principal = new ClaimsPrincipal(identity);

        Logger.LogInformation("API client authenticated: {ClientId}; trace {TraceId}.",
            credential.ClientId, Context.TraceIdentifier);

        return Task.FromResult(AuthenticateResult.Success(
            new AuthenticationTicket(principal, Scheme.Name)));
    }

    private Task<AuthenticateResult> InvalidCredential() =>
        Task.FromResult(AuthenticateResult.Fail("Invalid API key."));

    protected override Task HandleChallengeAsync(AuthenticationProperties properties)
    {
        Logger.LogWarning("API authentication required or failed; trace {TraceId}.",
            Context.TraceIdentifier);

        Response.StatusCode = StatusCodes.Status401Unauthorized;
        Response.Headers["WWW-Authenticate"] = "ApiKey realm=\"ClasterAPI\"";
        return Task.CompletedTask;
    }

    protected override Task HandleForbiddenAsync(AuthenticationProperties properties)
    {
        Logger.LogWarning("API permission denied for {ClientId}; trace {TraceId}.",
            Context.User.FindFirst(ApiKeyDefaults.ClientIdClaim)?.Value,
            Context.TraceIdentifier);

        Response.StatusCode = StatusCodes.Status403Forbidden;
        return Task.CompletedTask;
    }
}
