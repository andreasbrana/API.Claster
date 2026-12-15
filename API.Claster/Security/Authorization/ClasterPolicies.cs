namespace API.Claster.Security.Authorization;

// Policy e claim indipendenti dal meccanismo di autenticazione.
public static class ClasterPolicies
{
    public const string PermissionClaim = "permission";
    public const string PayloadWrite = "PayloadWrite";
    public const string PayloadRead = "PayloadRead";
    public const string PayloadStatus = "PayloadStatus";
    public const string PayloadDelete = "PayloadDelete";

    public const string WritePermission = "payload.write";
    public const string ReadPermission = "payload.read";
    public const string StatusPermission = "payload.status";
    public const string DeletePermission = "payload.delete";

    public static bool IsKnownPermission(string permission) =>
        permission is WritePermission or ReadPermission or StatusPermission or DeletePermission;
}
