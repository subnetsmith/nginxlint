# nginxlint

[![tests](https://github.com/subnetsmith/nginxlint/actions/workflows/ci.yml/badge.svg)](https://github.com/subnetsmith/nginxlint/actions/workflows/ci.yml)

Reads an nginx config file and flags settings that leak files, weaken TLS or quietly drop security headers.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/demo-dark.svg">
  <img alt="Terminal: java -jar nginxlint.jar sample/nginx.conf, with its real output on the included sample" src="docs/demo-light.svg">
</picture>

## Install

```
curl -LO https://github.com/subnetsmith/nginxlint/releases/latest/download/nginxlint.jar
```

Run it with `java -jar nginxlint.jar` (Java 17 or newer). No other dependencies.

## Use

Check a config. The sample is in `sample/nginx.conf` and uses made-up names.

```
$ java -jar nginxlint.jar nginx.conf
    5  LOW     server-tokens     nginx version is shown in headers and error pages; add 'server_tokens off;'
   11  HIGH    ssl-protocols     TLSv1 is allowed; use TLSv1.2 TLSv1.3 only
   11  HIGH    ssl-protocols     TLSv1.1 is allowed; use TLSv1.2 TLSv1.3 only
   12  HIGH    ssl-ciphers       weak cipher 'RC4-SHA' is enabled
   18  HIGH    alias-traversal   location '/downloads' has no trailing slash but alias '/srv/downloads/' does: '/downloads../' reaches the parent folder
   19  MEDIUM  autoindex         directory listing is on: anyone can see every file in the folder
   23  MEDIUM  header-dropped    'location /api/' sets its own add_header, so 'Strict-Transport-Security' from line 14 no longer applies here
   23  MEDIUM  header-dropped    'location /api/' sets its own add_header, so 'X-Frame-Options' from line 15 no longer applies here
   27  MEDIUM  open-status       stub_status page has no 'deny' rule, so anyone can read it

9 findings: 4 high, 4 medium, 1 low
```

The first column is the line number. Exit code 1 means something was found.

A clean config (`sample/good.conf`) gives exit code 0:

```
$ java -jar nginxlint.jar good.conf

0 findings: 0 high, 0 medium, 0 low
```

Read from a pipe with `-`. Broken syntax gives exit code 2 and the line:

```
$ printf 'http {\n  server {\n    listen 80\n  }\n}\n' | java -jar nginxlint.jar -
nginxlint: cannot parse -: line 3: missing ';' after 'listen'
```

## What it checks

| Rule | Why it matters |
|------|----------------|
| `alias-traversal` | `location /x` with `alias /dir/;` lets `/x../` read the folder above `/dir/`. |
| `header-dropped` | nginx only inherits `add_header` if a block has none of its own, so one `add_header` in a location drops the server's security headers there. |
| `ssl-protocols` | SSLv2, SSLv3, TLSv1 and TLSv1.1 are broken or deprecated. |
| `ssl-ciphers` | RC4, DES, MD5, NULL, EXPORT and anonymous ciphers are enabled. |
| `autoindex` | Directory listing shows every file in the folder. |
| `open-status` | A `stub_status` page with no `deny` rule. |
| `hsts` | An HTTPS server with no `Strict-Transport-Security` header. |
| `server-tokens` | `server_tokens` is on (the default), so the version is public. |

## Why it's useful

The alias and add_header traps look fine when you read the config, and `nginx -t` accepts them.
This finds them in a second, so you can run it before every reload on a home server or Pi.

## Limits

- It reads one file. It does not follow `include` lines, so check included files one by one.
- It does not know which settings your nginx version defaults to beyond `server_tokens`.
- It does not check `if` blocks, `map`, Lua or variables.
- It does not talk to a running server. It only reads the file.

Build from source with `sh build.sh` (runs the tests, then makes `nginxlint.jar`).
