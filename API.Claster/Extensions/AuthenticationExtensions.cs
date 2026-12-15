using API.Claster.Security.Authentication;
using API.Claster.Security.Options;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Options;

namespace API.Claster.Extensions;

public static class AuthenticationExtensions
{
    // Registra configurazione, validazione all'avvio e schema di autenticazione.
    public static IServiceCollection AddClasterAuthentication(
        this IServiceCollection services, IConfiguration configuration)
    {
        services.AddSingleton<IValidateOptions<ApiKeyOptions>, ApiKeyOptionsValidator>();

        services.AddOptions<ApiKeyOptions>()
            .Bind(configuration.GetSection(ApiKeyOptions.SectionName))
            .ValidateOnStart();

        services.AddAuthentication(ApiKeyDefaults.Scheme)
            .AddScheme<AuthenticationSchemeOptions, ApiKeyAuthenticationHandler>(
                ApiKeyDefaults.Scheme, _ => { });

        return services;
    }
}
