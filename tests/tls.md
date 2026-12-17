# Direct HTTPS

Keep the default pair for clients without a matching SNI name. Add an
exact DNS name per extra pair on the same management and distribution
listeners. For example, add these settings to the server TOML.

```toml
tls_cert = "/etc/pkgpod/default.pem"
tls_key = "/etc/pkgpod/default.key"
tls_name = "console.example.test"
tls_sni = ["packages.example.test=/etc/pkgpod/packages.pem,/etc/pkgpod/packages.key"]
tls_reload_seconds = 60
tls_warn_days = "30,14,7,1"
```

Use `--tls-name` for a DNS name or IP on the default certificate. Repeat
`--tls-sni NAME=CERT,KEY` for additional names. Paths in these entries
cannot contain commas. `PKGPOD_TLS_SNI` accepts a JSON array of strings.

Preview staged files with `pkgpod config check --host --config staged.toml`.
Use available ports such as `--listen 127.0.0.1:0` and, for split listeners,
`--distribution-listen 127.0.0.1:0`. Check the displayed names and earliest
expiry in each PEM chain. Supply the server certificate first. The default
pair gets a name check when `tls_name` is set. Clients must trust the
issuing CA. Install your internal root in their trust stores if necessary.

With `tls_reload_seconds` set, replace PEM files at the configured paths.
A failed read, mismatched key, wrong configured name or invalid date
keeps the last working set on both listeners. Correct the files to retry.
After a successful reload only new connections use the replacement.
Earlier connections continue. Changes to options or paths require a
restart, as does replacing files when polling is omitted.

Expiry warnings and failed reloads are reported separately on stderr.
Adjust the comma-separated warning thresholds for short-lived certificates.
Renew through your CA or external tool. When a reverse proxy manages TLS,
use `--public-https` and configure certificates at the proxy.

Run `python3 tests/startup.py --bin target/debug/pkgpod` with OpenSSL to
exercise local SNI selection, partial replacement and live HTTP reuse.
