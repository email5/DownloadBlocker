# DownloadBlocker.js

**DownloadBlocker.js** is a lightweight client-side enforcement script for HTML5 emails. It prevents unauthorized and automatic file downloads triggered through HTML, JavaScript, and dynamic content.

Modern HTML5 emails can trigger downloads through multiple vectors such as `<a download>`, `blob:` URLs, `data:` URLs, executable file links, and JavaScript APIs. These can expose users to malicious files or unintended downloads. DownloadBlocker.js provides runtime protection against these vectors.

Developed by **Email 5** as part of the **Open Email Standards** security layer.

---

## Features

### Link and Download Protection

- Removes `<a download>` attribute
- Blocks unsafe schemes:
  - `blob:`
  - `data:`
  - `javascript:`
  - `file:`
- Blocks links pointing to harmful file extensions:
  - `.exe`, `.bat`, `.cmd`, `.msi`, `.sh`, `.jar`, etc.

### Form Protection

- Blocks `<form>` submissions targeting unsafe schemes or downloadable resources

### JavaScript Protection

- Wraps `window.open()` to block download-triggering URLs
- Blocks legacy download APIs:
  - `navigator.msSaveBlob()`
  - `navigator.msSaveOrOpenBlob()`

### MIME-Type Filtering

- Removes elements with harmful `type` attributes (best-effort, not authoritative)

### onload Neutralization

- Removes declarative `onload` handlers from:
  - `<img>`, `<audio>`, `<video>`, `<script>`, `<link>`
- Note: does not block listeners added via `addEventListener`

### Runtime Protection

- Uses `MutationObserver` to monitor DOM changes
- Handles dynamically added or modified elements
- Maintains an audit log at `window.DownloadBlocker.blocked`
- Optional `postMessage` integration with parent frame

---

## Requirements and Compatibility

DownloadBlocker.js requires a JavaScript-enabled rendering environment with:

- `MutationObserver`
- `querySelectorAll`
- standard DOM APIs

It is intended for sandboxed HTML5 email rendering environments. It is not designed for legacy email clients that do not support JavaScript.

---

## Configuration

```javascript
const CONFIG = {
  parentOrigin: "*"
};
```

---

## Usage

```html
<script src="DownloadBlocker.js"></script>
```

---

## Part of Open Email Standards

DownloadBlocker.js is part of the Email 5 client-side enforcement layer, alongside:

- ImageBlocker.js
- RedirectBlocker.js
- SecureLink.js

---

## License

This project is licensed under the **MIT License**.
