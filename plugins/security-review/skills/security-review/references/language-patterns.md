# Language and framework patterns

Load when: a language or framework is detected. Sources, sinks, and sanitizers
are the vocabulary a taint rule needs and a manual review uses to confirm one.

## Python

### Sources

| Pattern | Kind |
| --- | --- |
| `request.args`, `request.form`, `request.values`, `request.json` | http_parameter |
| `request.headers`, `request.cookies` | header |
| `request.data`, `request.get_data()` | body |
| `request.files`, uploaded filename | file |
| `sys.argv`, `input()` | local |
| `os.environ`, `os.getenv` | env |

### Sinks

| Sink | Category |
| --- | --- |
| `cursor.execute`, `engine.execute`, `text()` with concatenation | MAP-001 |
| `os.system`, `os.popen`, `subprocess.*` with `shell=True` | MAP-002 |
| `render_template_string`, `Markup`, `|safe` | MAP-003 |
| `requests.get/post`, `urllib.request.urlopen`, `httpx.*` | MAP-004 |
| `open`, `shutil.copy`, `send_file`, `os.path.join` with request data | MAP-010 |
| `pickle.loads`, `yaml.load` (no SafeLoader), `marshal.loads`, `eval` | MAP-009 |
| `hashlib.md5`, `hashlib.sha1`, `random.random` for tokens | MAP-011 |
| `jwt.decode(..., verify=False)` or header-selected algorithm | MAP-028 |

### Framework notes

- **Flask/FastAPI/Starlette**: route decorators are entry points. A handler
  without a guard is a candidate only if no blueprint middleware or dependency
  supplies authentication.
- **Django/DRF**: `@login_required`, permission classes, and `get_queryset`
  overrides are the guard and ownership mechanisms. Check them before claiming
  IDOR.
- **SQLAlchemy**: a bound parameter is safe; `text()` with an f-string is not.
- **Jinja2**: autoescaping is on for `.html` templates. `|safe`, `Markup`, and
  `render_template_string` bypass it.

### Sanitizers

`shlex.quote`, `sqlalchemy.text` with bound parameters, `ipaddress.ip_address`,
`bleach.clean`, `werkzeug.utils.secure_filename`, `Path.resolve` plus a prefix
check, `yaml.safe_load`.

## TypeScript and JavaScript

### Sources

`req.query`, `req.body`, `req.params`, `req.headers`, `location.search`,
`location.hash`, `document.URL`, `postMessage` payloads, `process.env` for
deployment-controlled values.

### Sinks

`child_process.exec`, `execSync`, `eval`, `new Function`, `setTimeout(string)`,
`element.innerHTML`, `dangerouslySetInnerHTML`, `res.send` with concatenated
HTML, `sequelize.query` with interpolation, `knex.raw`, `fetch`/`axios` with a
request URL, `fs.readFile` with a joined path, `Object.assign`/deep merge on a
request body (MAP-030).

### Sanitizers and guards

Parameterised queries (`?` placeholders), `helmet`, DOMPurify, `escape-html`,
Express `csurf` or a SameSite cookie plus origin check, `joi`/`zod` schemas,
`path.basename` plus an allowlist, `execFile` with an argument array.

## Go

### Sources

`r.URL.Query()`, `r.FormValue`, `r.Header.Get`, `r.Body` decoded into a struct,
`os.Getenv`.

### Sinks

`db.Query` with `fmt.Sprintf`, `exec.Command("sh", "-c", ...)`,
`text/template` with unescaped data, `http.Get` with a request URL,
`os.Open`/`filepath.Join` with request data, `gob.NewDecoder` on untrusted input,
`math/rand` for tokens.

### Sanitizers

`db.Query` with placeholders, `exec.Command` with separate arguments,
`html/template` (contextual escaping), `filepath.Base` plus an allowlist,
`crypto/rand`.

## Terraform, Kubernetes, Docker

| Signal | Category |
| --- | --- |
| `cidr_blocks = ["0.0.0.0/0"]` on a sensitive port | MAP-019 |
| container `securityContext.privileged: true` or root user | MAP-020 |
| `hostPath` mount of `/`, `/var/run/docker.sock` | MAP-020 |
| wildcard CORS origin with `allow_credentials` | MAP-026 |
| `FROM` a floating tag with no digest | MAP-018 |

## Coverage honesty

A framework that is not modelled keeps its language tier for generic rules and
is reported as `coverage: generic` for framework-specific findings. Never claim
framework-level taint coverage for a framework in this list's gap.
