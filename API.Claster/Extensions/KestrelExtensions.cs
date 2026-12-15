// Dichiara lo spazio dei nomi delle estensioni di CLASTER
namespace API.Claster.Extensions;

// Definisce i metodi di estensione per la configurazione del server web Kestrel
public static class KestrelExtensions
{
    // Espone il metodo di estensione per la configurazione del server web Kestrel
    public static WebApplicationBuilder ConfigureClasterKestrel(this WebApplicationBuilder builder)
    {
        // Configura le opzioni del server web Kestrel
        builder.WebHost.ConfigureKestrel(options =>
        {
            // Abilita l'header HTTP Server esclusivamente nell'ambiente di sviluppo
            options.AddServerHeader = builder.Environment.IsDevelopment();

            // oppure, se vuoi disabilitarlo sempre, puoi usare:
            // Disabilita l'aggiunta dell'header HTTP Server da parte di Kestrel
            //options.AddServerHeader = false;
        });

        // Restituisce il builder dell'applicazione web configurato
        return builder;
    }
}




//