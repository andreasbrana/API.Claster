/* ==========================================
   CLASTER Project API - Operations Sorter
   ========================================== */

(function (window) {

    // Acquisisce il riferimento originale alla funzione
    // di inizializzazione di Swagger UI.
    const originalBundle = window.SwaggerUIBundle;

    // Determina la priorità di ciascuna operazione HTTP.
    function getPriority(operation) {

        const method = String(
            operation.get("method") ?? ""
        ).toUpperCase();

        const path = String(
            operation.get("path") ?? ""
        );

        switch (method) {
            case "POST":
                return 1;

            case "GET":
                return /\/status$/i.test(path) ? 3 : 2;

            case "PUT":
                return 4;

            case "DELETE":
                return 5;

            default:
                return 99;
        }
    }

    // Confronta le operazioni per priorità e, a parità
    // di priorità, per percorso.
    function compareOperations(a, b) {

        const priorityDifference =
            getPriority(a) - getPriority(b);

        if (priorityDifference !== 0) {
            return priorityDifference;
        }

        const pathA = String(a.get("path") ?? "");
        const pathB = String(b.get("path") ?? "");

        return pathA.localeCompare(pathB);
    }

    // Intercetta l'inizializzazione di Swagger UI,
    // preservando la configurazione e le proprietà originali.
    window.SwaggerUIBundle = new Proxy(originalBundle, {
        apply(target, thisArg, args) {

            const config = {
                ...args[0],
                operationsSorter: compareOperations
            };

            return Reflect.apply(
                target,
                thisArg,
                [config, ...args.slice(1)]
            );
        }
    });

})(window);
