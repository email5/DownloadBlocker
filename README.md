# DownloadBlocker.js

**DownloadBlocker.js** is a lightweight client-side enforcement script for HTML5 and XHTML emails. It helps prevent unauthorized and automatic file downloads triggered through HTML, JavaScript, and dynamic content.

Modern HTML5 emails can trigger downloads through multiple vectors such as `<a download>`, `blob:` URLs, `data:` URLs, executable file links, and JavaScript APIs. These can expose users to malicious files or unintended downloads. DownloadBlocker.js provides runtime protection against these vectors.

Developed by **Email 5** as part of the **Open Email Standards** security layer.

---

## Features

### Link and Download Protection

- Removes the `download` attribute from `<a>` and `<area>` elements
- Blocks unsafe schemes:
  - `blob:`
  - `data:`
  - `javascript:`
  - `file:`
- Blocks links pointing to harmful file extensions:
  - `.exe`, `.bat`, `.cmd`, `.msi`, `.sh`, `.jar`, etc.

The original destination remains available for legitimate links. When a download attribute is removed, the script cancels the default click action for that destination so the email client can mediate the request. Client listeners still run. The script restores its own `aria-disabled` changes when a blocked link is corrected.

### Form Protection

- Removes form actions targeting unsafe schemes or blocked file extensions
- Cancels the default action of cancelable `submit` events when the destination is missing, empty or blocked, including blocked submitter overrides

The client must validate forms before rendering and control direct calls to `form.submit()`, which do not dispatch a `submit` event.

### JavaScript Protection

- Wraps `window.open()` to block download-triggering URLs
- Blocks these legacy download APIs where available and writable:
  - `navigator.msSaveBlob()`
  - `navigator.msSaveOrOpenBlob()`

The `window.open()` wrapper accepts strings and `URL` objects, returns `null` for blocked calls and delegates allowed calls with their other arguments intact. The browser retains control of window permissions.

### MIME-Type Filtering

- Removes resource elements with blocked MIME types and disables affected link destinations without removing their contents

Checks use the declared MIME type without its parameters. The client must check the actual response, including `Content-Type` and `Content-Disposition`, before allowing a download.

### onload Neutralization

- Removes declarative `onload` attributes from initial and dynamically generated elements
- Preserves property-only handlers and listeners added via `addEventListener`

Only the trusted client should bind verified actions. Remove unauthorized code before rendering.

### Runtime Protection

- Uses `MutationObserver` to monitor DOM changes
- Handles dynamically added or modified elements
- Maintains an audit log at `window.DownloadBlocker.blocked`
- Optional `postMessage` integration with parent frame

The script installs once per window. Entries keep the original `{ type, value, element }` structure. Blocked URLs are retained in full. For `download` attributes the original destination takes precedence over the suggested filename. The log is cleared on `pagehide`. No values are printed to the console.

---

## Requirements and Compatibility

DownloadBlocker.js requires a JavaScript-enabled rendering environment with:

- `MutationObserver`
- `querySelectorAll`
- standard DOM APIs
- `URL`, `Set`, `WeakMap` and `Symbol`

It is intended for sandboxed HTML5 (`text/html`) and XHTML (`application/xhtml+xml`) email rendering environments. It is not designed for legacy email clients that do not support JavaScript.

DownloadBlocker.js runs independently and requires no external libraries. It can be installed before or after ImageBlocker.js, SecureLink.js and RedirectBlocker.js v1.1.

---

## Configuration

```javascript
const CONFIG = {
  parentOrigin: "",
  maxLogEntries: 100
};
```

- `parentOrigin` disables notifications when empty. Set an exact HTTPS origin such as `https://mail.example.com` for the immediate parent only. Wildcards, paths and trailing slashes are rejected.
- `maxLogEntries` limits local retention to the most recent entries. Set it to `0` to disable local retention independently of authorized notifications.

Configure these values in the trusted client. Notifications contain `{ downloadBlocker: true, type, value }`. The DOM node stays local. Validate the sending window, origin where available and message fields. Treat complete values as sensitive data.

---

## Usage

```html
<script src="DownloadBlocker.js"></script>
```

Install the script in the controlled viewer before rendering the validated message. Use a well-formed document served as `application/xhtml+xml` for XHTML.

Apply sanitization and sandbox restrictions before parsing. `MutationObserver` processes changes asynchronously. Keep native downloads disabled in the message frame. Handle authorized downloads through the trusted client after explicit user approval, destination validation and response checks. Message attributes and log entries cannot authorize a download.

---

## Part of Open Email Standards

DownloadBlocker.js is part of the Email 5 client-side enforcement layer, alongside:

- ImageBlocker.js
- RedirectBlocker.js
- SecureLink.js

---

## Version

Current release: `v1.1`

---

## Contributing

Contributions are welcome.

To contribute:

1. Fork the repository.
2. Create a new branch.
3. Submit a pull request with a clear description of the change.

---

## License

This project is licensed under the **MIT License**.
