/**
 * DownloadBlocker.js v1.1
 * A lightweight script to help prevent unauthorized and automatic downloads in
 * HTML5 and XHTML emails.
 * Developed by Email 5.
 *
 * Covers:
 *  HTML elements:
 *    - <a download> and <area download> — client-mediated downloads
 *    - <a href="blob:…"> / <a href="data:…"> — direct download via unsafe schemes
 *    - Links with blocked file extensions or declared MIME types
 *    - Unsafe form actions removed and cancelable submissions checked
 *
 *  JavaScript interception:
 *    - window.open() — wrapped to block download attempts (blob:, data:, file:, javascript:, blocked extensions)
 *    - navigator.msSaveBlob() — legacy download API blocked
 *    - navigator.msSaveOrOpenBlob() — legacy download API blocked
 *
 *  Element MIME type blocking:
 *    - Declared types checked on resource elements and links
 *
 *  onload neutralization:
 *    - Declarative onload attributes stripped without clearing property-only handlers
 *
 *  Runtime protection:
 *    - MutationObserver watches new nodes and attribute changes
 *    - Audit log exposed on window.DownloadBlocker.blocked
 *    - Optional notifications to the immediate parent at an exact HTTPS origin
 */

(function () {
    "use strict";

    // -------------------------------------------------------------------------
    // Configuration
    // -------------------------------------------------------------------------

    // Set these values in the trusted viewer, never from the email.
    const CONFIG = {
        parentOrigin: "",
        maxLogEntries: 100,
    };

    const installed = Symbol.for("email5.DownloadBlocker.installed");
    if (window.DownloadBlocker && window.DownloadBlocker[installed]) return;
    const HTML = "http://www.w3.org/1999/xhtml";

    // Declared MIME types subject to download restrictions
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

    const MIME_ELEMENTS = new Set(["img", "audio", "video", "source", "script", "link", "object", "embed"]);

    // -------------------------------------------------------------------------
    // Public API / audit log
    // -------------------------------------------------------------------------

    const blocked = [];
    const limit = Number.isSafeInteger(CONFIG.maxLogEntries) && CONFIG.maxLogEntries >= 0
        ? CONFIG.maxLogEntries : 100;
    let parentOrigin = "";
    if (window.parent !== window && CONFIG.parentOrigin) {
        try {
            const parent = new URL(CONFIG.parentOrigin);
            if (parent.protocol === "https:" && parent.origin === CONFIG.parentOrigin) {
                parentOrigin = parent.origin;
            }
        } catch (_) { /* Invalid origins disable notifications. */ }
    }

    window.DownloadBlocker = {
        blocked,
        _log(type, value, element) {
            if (limit) {
                blocked.push({ type, value, element });
                if (blocked.length > limit) blocked.splice(0, blocked.length - limit);
            }
            if (parentOrigin) {
                try {
                    window.parent.postMessage({ downloadBlocker: true, type, value }, parentOrigin);
                } catch (_) { /* Reporting must not interrupt download protection. */ }
            }
        },
    };
    Object.defineProperty(window.DownloadBlocker, installed, { value: true });

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    // Classify only the destination. Never reserialize the original URL in the log.
    function downloadReason(url) {
        if (!url) return "";
        const value = url.replace(/[\t\n\r]/g, "").replace(/^[\u0000-\u0020]+/, "");
        if (/^(?:blob|data|file|javascript):/i.test(value)) return "unsafe scheme";
        if (!value || /^[?#]/.test(value)) return "";
        // A mail address ending in .com is not a file. Parse web paths separately
        // from the authority, query and fragment, even in an about:srcdoc viewer.
        if (/^(?:mailto|tel|cid):/i.test(value)) return "";
        let path;
        try {
            path = new URL(value, "https://relative.invalid/").pathname;
        } catch (_) {
            path = value.split(/[?#]/, 1)[0].trim();
        }
        // Decode one level of ASCII escapes in the filename only.
        const name = path.slice(path.lastIndexOf("/") + 1)
            .replace(/%([0-7][a-f0-9])/gi, (_, hex) => String.fromCharCode(parseInt(hex, 16)));
        const dot = name.lastIndexOf(".");
        return dot >= 0 && BLOCKED_EXTENSIONS.has(name.slice(dot).toLowerCase())
            ? "blocked extension" : "";
    }

    function isBlockedMime(type) {
        return !!type && BLOCKED_MIME_TYPES.has(type.split(";", 1)[0].trim().toLowerCase());
    }

    // -------------------------------------------------------------------------
    // <a> and <area> element processing
    // -------------------------------------------------------------------------

    const disabled = new WeakMap();
    const downloads = new WeakMap();

    function linkReason(a, href) {
        return downloadReason(href) || (isBlockedMime(a.getAttribute("type")) ? "blocked MIME type" : "");
    }

    function processAnchor(a) {
        const href = a.getAttribute("href");
        const filename = a.getAttribute("download");
        if (filename !== null) {
            a.removeAttribute("download");
            // Do not turn a download into a normal navigation. A trusted client
            // listener can still handle this action outside the message frame.
            if (href !== null) downloads.set(a, href);
            window.DownloadBlocker._log("<" + a.localName + " download>", href || filename, a);
        }
        if (downloads.has(a) && downloads.get(a) !== href) downloads.delete(a);
        if (!href || !href.trim()) return;

        const reason = linkReason(a, href);
        if (reason) {
            a.removeAttribute("href");
            downloads.delete(a);
            const previous = a.getAttribute("aria-disabled");
            if (previous !== "true") {
                disabled.set(a, { previous, pending: true });
                a.setAttribute("aria-disabled", "true");
            }
            window.DownloadBlocker._log("<" + a.localName + " href> " + reason, href, a);
        } else if (disabled.has(a)) {
            const { previous } = disabled.get(a);
            disabled.delete(a);
            if (a.getAttribute("aria-disabled") === "true") {
                if (previous === null) a.removeAttribute("aria-disabled");
                else a.setAttribute("aria-disabled", previous);
            }
        }
    }

    // Recheck the live destination even when the observer has not run yet.
    function guardLink(event) {
        if (!event.cancelable) return;
        const a = event.composedPath().find(node => node.namespaceURI === HTML &&
            (node.localName === "a" || node.localName === "area"));
        if (!a) return;
        const href = a.getAttribute("href");
        if (a.hasAttribute("download") || (href !== null && downloads.get(a) === href) ||
            (href && linkReason(a, href))) event.preventDefault();
    }

    // -------------------------------------------------------------------------
    // <form> processing
    // -------------------------------------------------------------------------

    function processForm(form) {
        const action = form.getAttribute("action");
        if (downloadReason(action)) {
            form.removeAttribute("action");
            window.DownloadBlocker._log("<form action> blocked", action, form);
        }
    }

    // Removing action alone would submit to the message document. Cancel the
    // default operation, leaving component listeners and valid forms intact.
    function guardSubmit(event) {
        const form = event.target;
        if (!event.cancelable || form.namespaceURI !== HTML || form.localName !== "form") return;
        const action = form.getAttribute("action");
        const override = event.submitter?.getAttribute("formaction");
        if (!action?.trim() || downloadReason(action) ||
            (override != null && (!override.trim() || downloadReason(override)))) {
            event.preventDefault();
        }
    }

    // -------------------------------------------------------------------------
    // MIME type check and declarative onload neutralization
    // -------------------------------------------------------------------------

    function processMimeType(el) {
        const type = el.getAttribute("type");
        if (isBlockedMime(type)) {
            el.remove();
            window.DownloadBlocker._log("blocked MIME type", type, el);
        }
    }

    function neutralizeOnload(el) {
        const value = el.getAttribute("onload");
        if (value === null) return;
        el.removeAttribute("onload");
        window.DownloadBlocker._log("onload neutralized", value, el);
    }

    // -------------------------------------------------------------------------
    // JavaScript API interception
    // -------------------------------------------------------------------------

    try {
        if (typeof window.open === "function") {
            const _originalOpen = window.open.bind(window);
            window.open = function (url, ...rest) {
                if (url === undefined) return _originalOpen(...arguments);
                // Convert an object once. Delegate the exact string that was checked.
                const value = `${url}`;
                if (downloadReason(value)) {
                    window.DownloadBlocker._log("window.open blocked", value, null);
                    return null;
                }
                return _originalOpen(value, ...rest);
            };
        }
    } catch (_) { /* A host-owned, read-only opener must not disable DOM checks. */ }

    // Legacy APIs are optional. A read-only binding must not stop installation.
    for (const name of ["msSaveBlob", "msSaveOrOpenBlob"]) {
        try {
            if (typeof navigator[name] !== "function") continue;
            navigator[name] = function (blob, fileName) {
                window.DownloadBlocker._log("navigator." + name + " blocked", fileName || "", null);
            };
        } catch (_) { /* Native downloads remain subject to the client policy. */ }
    }

    // -------------------------------------------------------------------------
    // Full subtree scan
    // -------------------------------------------------------------------------

    function processSubtree(root, elements) {
        if (root.nodeType === Node.ELEMENT_NODE) elements.add(root);
        for (const el of root.querySelectorAll("a,area,form,[onload],[type]")) elements.add(el);
    }

    function processElement(el) {
        if (!el.isConnected || el.ownerDocument !== document) return;
        neutralizeOnload(el);
        if (el.namespaceURI !== HTML) return;
        const tag = el.localName;
        if (tag === "a" || tag === "area") processAnchor(el);
        else if (tag === "form") processForm(el);
        else if (MIME_ELEMENTS.has(tag)) processMimeType(el);
    }

    // -------------------------------------------------------------------------
    // MutationObserver — catch dynamically added or modified content
    // -------------------------------------------------------------------------

    const observer = new MutationObserver(mutations => {
        const roots = new Set();
        const elements = new Set();
        for (const mutation of mutations) {
            if (mutation.type === "childList") {
                for (const node of mutation.addedNodes) {
                    if (node.nodeType === Node.ELEMENT_NODE && node.isConnected) roots.add(node);
                }
                continue;
            }
            const el = mutation.target;
            if (mutation.attributeName === "aria-disabled") {
                const state = disabled.get(el);
                // Respect later author edits, including an explicit same-value edit.
                if (state?.pending) state.pending = false;
                else disabled.delete(el);
                continue;
            }
            elements.add(el);
        }
        for (const root of roots) {
            let parent = root.parentElement;
            while (parent && !roots.has(parent)) parent = parent.parentElement;
            if (!parent) processSubtree(root, elements);
        }
        elements.forEach(processElement);
    });

    document.addEventListener("click", guardLink, true);
    document.addEventListener("auxclick", guardLink, true);
    document.addEventListener("submit", guardSubmit, true);
    observer.observe(document, {
        childList: true,
        subtree: true,
        attributes: true,
        attributeFilter: ["href", "download", "action", "onload", "type", "aria-disabled"],
    });
    const initial = new Set();
    processSubtree(document, initial);
    initial.forEach(processElement);
    initial.clear();

    window.addEventListener("pagehide", event => {
        blocked.length = 0;
        if (!event.persisted) {
            observer.disconnect();
            document.removeEventListener("click", guardLink, true);
            document.removeEventListener("auxclick", guardLink, true);
            document.removeEventListener("submit", guardSubmit, true);
        }
    });
})();
