namespace API.Claster.Security.Authentication;

// Formato: identificativo pubblico (1-64 caratteri ASCII) + "." + 32 byte casuali in esadecimale.
internal static class ApiKeyFormat
{
    internal static bool IsIdentifier(string? value) =>
        value is { Length: >= 1 and <= 64 } &&
        value.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');

    internal static bool IsHex256(string? value) =>
        value is { Length: 64 } && value.All(Uri.IsHexDigit);

    internal static bool TryGetKeyId(string value, out string keyId)
    {
        keyId = "";
        if (value.Length is < 66 or > 129)
            return false;

        int separator = value.IndexOf('.');
        if (separator <= 0)
            return false;

        string id = value[..separator];
        if (!IsIdentifier(id) || !IsHex256(value[(separator + 1)..]))
            return false;

        keyId = id;
        return true;
    }
}
