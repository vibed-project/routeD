Test-only certificates for `tests` in `src/tls.rs`: a private CA and a
`localhost` / `127.0.0.1` server certificate it signed, valid for 100 years.
The CA's key was thrown away. Never use them anywhere else.
