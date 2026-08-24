## Frontend A –  (HTML/CSS Only)

This frontend is the **JS-free** Shadow Vault interface.

- Pure HTML + CSS templates.
- No `<script>` tags, inline event handlers, or external JS.
- Designed to be served by the Go backend with a strict CSP:
  `script-src 'none'; object-src 'none'; frame-src 'none';`.

Templates live under `templates/` and are rendered server-side. Shared
styling lives under `styles/` and is intended to be mirrored into the
backend `/static` tree for serving.

