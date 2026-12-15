using API.Claster.Security.Authorization;
using Microsoft.AspNetCore.Authorization;

namespace API.Claster.Extensions;

public static class AuthorizationExtensions
{
    // Applica il principio del minimo privilegio alle operazioni applicative.
    public static IServiceCollection AddClasterAuthorization(this IServiceCollection services)
    {
        services.AddAuthorization(options =>
        {
            var authenticated = new AuthorizationPolicyBuilder()
                .RequireAuthenticatedUser()
                .Build();

            options.DefaultPolicy = authenticated;
            options.FallbackPolicy = authenticated;

            void AddPermission(string policyName, string permission) =>
                options.AddPolicy(policyName, policy => policy
                    .RequireAuthenticatedUser()
                    .RequireClaim(ClasterPolicies.PermissionClaim, permission));

            AddPermission(ClasterPolicies.PayloadWrite, ClasterPolicies.WritePermission);
            AddPermission(ClasterPolicies.PayloadRead, ClasterPolicies.ReadPermission);
            AddPermission(ClasterPolicies.PayloadStatus, ClasterPolicies.StatusPermission);
            AddPermission(ClasterPolicies.PayloadDelete, ClasterPolicies.DeletePermission);
        });

        return services;
    }
}
