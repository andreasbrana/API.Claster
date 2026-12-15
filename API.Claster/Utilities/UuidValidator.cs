namespace API.Claster.Utilities;

/// <summary>Verifica gli identificativi UUID v4 del contratto dati CLASTER.</summary>
public static class UuidValidator
{
    /// <summary>Verifica la versione 4 e la variante RFC dell'UUID.</summary>
    /// <remarks>
    /// Opera sul Guid già interpretato, non sulla forma lessicale
    /// della stringa originaria (di competenza del JSON Schema).
    /// </remarks>
    public static bool IsUuidV4(Guid id)
    {
        string value = id.ToString("D");

        return value[14] == '4' &&
               (value[19] is '8' or '9' or 'a' or 'b');
    }
}
