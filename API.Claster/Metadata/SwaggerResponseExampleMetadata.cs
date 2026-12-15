namespace API.Claster.Metadata;

// Associa un esempio tipizzato al codice HTTP e al formato della risposta.
public sealed record SwaggerResponseExampleMetadata(
    int StatusCode,
    Type ResponseType,
    object Example,
    string ContentType = "application/json");
