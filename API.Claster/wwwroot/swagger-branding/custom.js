(function () {

    const baseUrl = new URL(
        ".", document.currentScript.src
    );

    function insertClasterHeader() {

        const swaggerRoot =
            document.getElementById("swagger-ui");

        if (!swaggerRoot ||
            document.getElementById("claster-header")) {

            return;
        }

        const header = document.createElement("header");

        header.id = "claster-header";
        header.className = "claster-header";

        header.innerHTML = `
            <div class="claster-header-content">

                <strong data-branding-fallback>
                    CLASTER Project API
                </strong>

                <img
                    data-logo="images/logo-claster.svg"
                    data-branding-primary
                    class="claster-logo-left"
                    alt="Progetto CLASTER - Interreg"
                    style="display: none;"
                />

                <div class="claster-header-partners">

                    <img
                        data-logo="images/logo-arpat.svg"
                        class="claster-logo-arpat"
                        alt="ARPAT - Agenzia regionale per la protezione ambientale della Toscana"
                        style="display: none;"
                    />

                    <img
                        data-logo="images/logo-comune-pisa-normalizzato.svg"
                        class="claster-logo-right"
                        alt="Comune di Pisa"
                        style="display: none;"
                    />

                </div>

            </div>
        `;

        swaggerRoot.before(header);

        const fallback = header.querySelector(
            "[data-branding-fallback]"
        );

        header.querySelectorAll("img[data-logo]")
            .forEach(function (image) {

                image.addEventListener("load", function () {

                    image.style.removeProperty("display");

                    if (
                        image.hasAttribute(
                            "data-branding-primary"
                        ) && fallback
                    ) {
                        fallback.remove();
                    }

                }, { once: true });

                image.addEventListener("error", function () {

                    image.remove();

                }, { once: true });

                image.src = new URL(
                    image.dataset.logo,
                    baseUrl
                ).href;
            });
    }

    if (document.readyState === "loading") {

        document.addEventListener(
            "DOMContentLoaded",
            insertClasterHeader
        );

    } else {

        insertClasterHeader();
    }

})();
