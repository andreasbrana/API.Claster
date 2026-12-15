// Importa le descrizioni condivise degli schemi.
using API.Claster.Constants;

// Importa i tipi di risposta HTTP del framework.
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;

// Importa i tipi OpenAPI e le estensioni Swagger.
using Microsoft.OpenApi.Models;
using Swashbuckle.AspNetCore.SwaggerGen;

namespace API.Claster.Filters;

// Arricchisce la documentazione degli schemi di ASP.NET Core.
public sealed class FrameworkSchemaDescriptionFilter : ISchemaFilter
{
    public void Apply(
        OpenApiSchema schema,
        SchemaFilterContext context)
    {
        if (context.Type == typeof(HttpValidationProblemDetails))
        {
            schema.Description =
                SwaggerSchemaDescriptions.HttpValidationProblemDetails;
        }
        else if (context.Type == typeof(ProblemDetails))
        {
            schema.Description =
                SwaggerSchemaDescriptions.ProblemDetails;
        }
    }
}
