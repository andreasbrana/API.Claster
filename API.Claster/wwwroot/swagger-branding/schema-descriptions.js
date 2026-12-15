/* ==========================================
   CLASTER Project API - Schema Descriptions
   ========================================== */

(function () {
    "use strict";

    // Legge la specifica già caricata da Swagger UI:
    // nessuna richiesta aggiuntiva e nessuna duplicazione dei testi.
    function decorateSchemas(root) {
        const selectors = window.ui?.specSelectors;
        const schemas = selectors?.specJson?.()?.getIn(["components", "schemas"]);

        if (!schemas) {
            return;
        }

        root.querySelectorAll("section.models .model-container[data-name]")
            .forEach(container => {
                // Il controllo esterno esiste soltanto a schema chiuso.
                // A schema aperto Swagger mostra la descrizione nativa.
                const heading = container.querySelector(
                    ":scope > .model-box > .model-box-control > .pointer > .model-box"
                );

                if (!heading) {
                    return;
                }

                const description = schemas.getIn([
                    container.dataset.name, "description"
                ]);

                let text = heading.querySelector(
                    ":scope > .claster-schema-description"
                );

                if (typeof description !== "string" || !description.trim()) {
                    if (text) {
                        text.remove();
                    }
                    heading.classList.remove("claster-schema-heading");
                    return;
                }

                heading.classList.add("claster-schema-heading");

                if (!text) {
                    text = document.createElement("span");
                    text.className = "claster-schema-description";
                    // textContent evita di interpretare HTML dalla specifica.
                    text.textContent = description;
                    heading.appendChild(text);
                } else if (text.textContent !== description) {
                    text.textContent = description;
                }
            });
    }

    function initialize() {
        const root = document.getElementById("swagger-ui");
        if (!root) {
            return;
        }

        // Raggruppa le mutazioni di React in un unico aggiornamento per frame.
        let pending = false;
        function schedule() {
            if (pending) {
                return;
            }
            pending = true;
            window.requestAnimationFrame(() => {
                pending = false;
                decorateSchemas(root);
            });
        }

        const observer = new MutationObserver(schedule);
        observer.observe(root, {
            childList: true,
            subtree: true,
            characterData: true
        });

        // Copre anche l'inizializzazione asincrona di window.ui.
        window.addEventListener("load", schedule, { once: true });
        schedule();
    }

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", initialize, { once: true });
    } else {
        initialize();
    }
})();
