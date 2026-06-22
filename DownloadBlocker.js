/**
 * DownloadBlocker.js
 * A comprehensive script to block unauthorized and automatic downloads in
 * HTML5 emails.
 * Developed by Email 5.
 *
 * Covers:
 *  HTML elements:
 *    - <a download> — download attribute removed
 *    - <a href="blob:…"> / <a href="data:…"> — direct download via unsafe schemes
 *    - <a> with downloadable MIME type file extensions
 *    - <form> actions pointing to downloadable resources
 *
 *  JavaScript interception:
 *    - window.open() — wrapped to block download attempts (blob:, data:, file:, javascript:, blocked extensions)
 *    - navigator.msSaveBlob() — legacy download API blocked
 *    - navigator.msSaveOrOpenBlob() — legacy download API blocked
 *
 *  Element MIME type blocking:
 *    - Elements carrying harmful MIME types removed from the DOM
 *
 *  onload neutralization:
 *    - onload handlers stripped from <img>, <audio>, <video>, <script>, <link>
 *
 *  Runtime protection:
 *    - MutationObserver watches new nodes and attribute changes
 *    - Audit log exposed on window.DownloadBlocker.blocked
 *    - Parent frame notified via configurable postMessage origin
 */

(function () {
    "use strict";

    // -------------------------------------------------------------------------
    // Configuration
    // -------------------------------------------------------------------------

    const CONFIG = {
        parentOrigin: "*",   // Set to the email client's origin in production (e.g. "https://mail.example.com")
    };

    // MIME types considered harmful for download
    const BLOCKED_MIME_TYPES = new Set([
        "application/x-msdownload",
        "application/x-msdos-program",
        "application/octet-stream",
        "application/x-executable",
        "application/x-sh",
        "application/x-bat",
        "application/java-archive",
        "application/vnd.microsoft.portable-executable",
    ]);

    // File extensions considered harmful for download
    const BLOCKED_EXTENSIONS = new Set([
        ".exe", ".bat", ".cmd", ".com", ".msi", ".sh", ".jar",
        ".ps1", ".vbs", ".scr", ".pif", ".dmg", ".pkg", ".deb", ".rpm",
    ]);

    // Elements that should not fire onload events in an email context
    const ONLOAD_ELEMENTS = ["img", "audio", "video", "script", "link"];

    // -------------------------------------------------------------------------
    // Public API / audit log
    // -------------------------------------------------------------------------

    window.DownloadBlocker = {
        blocked: [],        // { type, value, element } — readable by parent frame
        _log(type, value, element) {
            const entry = { type, value, element };
            this.blocked.push(entry);
            console.log(`[DownloadBlocker] Blocked ${type}: ${value}`);
            try {
                window.parent.postMessage({ downloadBlocker: true, type, value }, CONFIG.parentOrigin);
            } catch (_) {}
        },
    };

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    /** True if the URL uses a scheme that triggers a download or is otherwise unsafe. */
    function isDownloadScheme(url) {
        if (!url) return false;
        const u = url.trim().toLowerCase();
        return (
            u.startsWith("blob:")        ||
            u.startsWith("data:")        ||
            u.startsWith("file:")        ||
            u.startsWith("javascript:")
        );
    }

    /** True if the URL path ends with a blocked file extension. */
    function hasBlockedExtension(url) {
        if (!url) return false;
        try {
            const path = new URL(url, document.baseURI).pathname.toLowerCase();
            return Array.from(BLOCKED_EXTENSIONS).some(ext => path.endsWith(ext));
        } catch (_) {
            // Relative or unparseable URL — check raw string
            const lower = url.toLowerCase();
            return Array.from(BLOCKED_EXTENSIONS).some(ext => lower.endsWith(ext));
        }
    }

    /** True if the MIME type is in the blocked list. */
    function isBlockedMime(type) {
        return type && BLOCKED_MIME_TYPES.has(type.trim().toLowerCase());
    }

    // -------------------------------------------------------------------------
    // <a> element processing
    // -------------------------------------------------------------------------

    function processAnchor(a) {
        // Remove download attribute — its sole purpose is to trigger a download
        if (a.hasAttribute("download")) {
            window.DownloadBlocker._log("<a download>", a.getAttribute("download") || a.href, a);
            a.removeAttribute("download");
        }

        const href = a.getAttribute("href");
        if (!href) return;

        // Block unsafe href schemes that can trigger downloads or unsafe navigation
        if (isDownloadScheme(href)) {
            window.DownloadBlocker._log("<a href> unsafe scheme", href, a);
            a.removeAttribute("href");
            a.setAttribute("aria-disabled", "true");
            return;
        }

        // Block links pointing to known executable/harmful file extensions
        if (hasBlockedExtension(href)) {
            window.DownloadBlocker._log("<a href> blocked extension", href, a);
            a.removeAttribute("href");
            a.setAttribute("aria-disabled", "true");
        }
    }

    // -------------------------------------------------------------------------
    // <form> processing — block forms targeting downloadable resources
    // -------------------------------------------------------------------------

    function processForm(form) {
        const action = form.getAttribute("action");
        if (!action) return;
        if (isDownloadScheme(action) || hasBlockedExtension(action)) {
            window.DownloadBlocker._log("<form action> blocked", action, form);
            form.removeAttribute("action");
        }
    }

    // -------------------------------------------------------------------------
    // MIME type check — remove elements carrying harmful MIME types
    // -------------------------------------------------------------------------

    function processMimeType(el) {
        const type = el.getAttribute("type");
        if (isBlockedMime(type)) {
            window.DownloadBlocker._log("blocked MIME type", type, el);
            el.remove();
        }
    }

    // -------------------------------------------------------------------------
    // onload neutralization
    // -------------------------------------------------------------------------

    /**
     * Strips declarative onload handlers from elements that should not
     * auto-execute on load in an email context.
     * Note: this only covers declarative handlers (the onload attribute and
     * the onload property). Listeners added via addEventListener("load", …)
     * are not visible to this script and would require a sandbox-level
     * EventBlocker to intercept.
     */
    function neutralizeOnload(el) {
        if (el.onload !== null) {
            window.DownloadBlocker._log("onload neutralized", el.tagName, el);
            el.onload = null;
        }
        // Also remove the attribute form in case it was set declaratively
        if (el.hasAttribute("onload")) {
            el.removeAttribute("onload");
        }
    }

    // -------------------------------------------------------------------------
    // JavaScript API interception
    // -------------------------------------------------------------------------

    /**
     * Wrap window.open to block calls that target downloadable resources.
     * Legitimate popup calls (no URL, or safe URLs) are passed through.
     */
    const _originalOpen = window.open.bind(window);
    window.open = function (url, ...rest) {
        if (url && (isDownloadScheme(url) || hasBlockedExtension(url))) {
            window.DownloadBlocker._log("window.open blocked", url, null);
            return null;
        }
        return _originalOpen(url, ...rest);
    };

    /**
     * Block legacy Microsoft download APIs available in older Edge/IE.
     */
    if (navigator.msSaveBlob) {
        navigator.msSaveBlob = function (blob, fileName) {
            window.DownloadBlocker._log("navigator.msSaveBlob blocked", fileName || "", null);
        };
    }
    if (navigator.msSaveOrOpenBlob) {
        navigator.msSaveOrOpenBlob = function (blob, fileName) {
            window.DownloadBlocker._log("navigator.msSaveOrOpenBlob blocked", fileName || "", null);
        };
    }

    // -------------------------------------------------------------------------
    // Full subtree scan
    // -------------------------------------------------------------------------

    function processSubtree(root) {
        const q = (root && root.querySelectorAll) ? root : document;

        q.querySelectorAll("a").forEach(processAnchor);
        q.querySelectorAll("form").forEach(processForm);

        ONLOAD_ELEMENTS.forEach(tag => {
            q.querySelectorAll(tag).forEach(el => {
                neutralizeOnload(el);
                processMimeType(el);
            });
        });
    }

    // -------------------------------------------------------------------------
    // Initial pass — run immediately, then again on DOMContentLoaded
    // -------------------------------------------------------------------------

    if (document.body) {
        processSubtree(document);
    }

    document.addEventListener("DOMContentLoaded", () => processSubtree(document));

    // -------------------------------------------------------------------------
    // MutationObserver — catch dynamically added or modified content
    // -------------------------------------------------------------------------

    const observer = new MutationObserver(mutations => {
        mutations.forEach(mutation => {

            // New nodes
            if (mutation.type === "childList") {
                mutation.addedNodes.forEach(node => {
                    if (node.nodeType !== Node.ELEMENT_NODE) return;

                    const tag = node.tagName.toUpperCase();

                    switch (tag) {
                        case "A":    processAnchor(node); break;
                        case "FORM": processForm(node);   break;
                        default:
                            if (ONLOAD_ELEMENTS.includes(tag.toLowerCase())) {
                                neutralizeOnload(node);
                                processMimeType(node);
                            } else {
                                processSubtree(node);
                            }
                    }
                });
            }

            // Attribute mutations on existing nodes
            if (mutation.type === "attributes") {
                const el   = mutation.target;
                const attr = mutation.attributeName;
                const tag  = el.tagName.toUpperCase();

                if (tag === "A" && (attr === "href" || attr === "download")) {
                    processAnchor(el);
                }
                if (tag === "FORM" && attr === "action") {
                    processForm(el);
                }
                if (attr === "onload") {
                    neutralizeOnload(el);
                }
                if (attr === "type") {
                    processMimeType(el);
                }
            }
        });
    });

    function startObserver() {
        observer.observe(document.documentElement, {
            childList:      true,
            subtree:        true,
            attributes:     true,
            attributeFilter: ["href", "download", "action", "onload", "type"],
        });
    }

    if (document.body) {
        startObserver();
    } else {
        document.addEventListener("DOMContentLoaded", startObserver);
    }

    console.log("[DownloadBlocker] Active.");

})();
