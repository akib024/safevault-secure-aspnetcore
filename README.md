# SafeVault: Secure Coding, Authentication & Authorization in ASP.NET Core

SafeVault is a web application for storing sensitive data, built for the Coursera course
**Microsoft: Security and Authentication**, Module 4, *Writing Secure Code*. It is developed
across three activities, each building on the last:

| Activity | Focus | Where to look |
|---|---|---|
| 1. Secure coding | Input validation, parameterized SQL, XSS protection, OWASP Top 10 review | [`SafeVault/`](SafeVault/) |
| 2. Authentication & authorization | ASP.NET Identity, Argon2id hashing, JWT with refresh tokens, role-based access control | [`SafeVault.Web/`](SafeVault.Web/) |
| 3. Debugging & fixing vulnerabilities | Code review, fixes for SQL injection and XSS risks, attack-simulation tests | [`SafeVault.Tests/`](SafeVault.Tests/) |

**Tech stack:** .NET 10, ASP.NET Core Razor Pages and minimal APIs, ASP.NET Core Identity, EF Core with SQLite,
NUnit, AngleSharp.

## Security features

| Area | What SafeVault does |
|---|---|
| **SQL injection** | All SQL is parameterized (ADO.NET with typed parameters, or EF Core). `LIKE` wildcards are escaped. A source-scan test fails the build if SQL is ever built from strings. |
| **XSS** | All output goes through Razor encoding, with no `Html.Raw`. User content is stored raw and encoded on output. Links must be `http(s)`. A strict Content Security Policy (`script-src 'self'`) is sent. JSON responses escape `< > & ' "`. |
| **Input validation** | Allow-lists at the edge: ASCII-only usernames (blocks look-alikes like `аdmin`), strict JSON shape (unknown and duplicate properties rejected), GUID route constraints, a 16 KB API body limit, and log sanitization. |
| **Password storage** | Argon2id (19 MiB memory, 2 iterations), a 128-bit random salt, a secret pepper with key rotation, NFKC normalization, and automatic re-hashing of outdated hashes. |
| **Authentication** | ASP.NET Identity with lockout after 5 failures, per-IP rate limiting, a generic error for every failure with uniform timing, and hardened cookies (`HttpOnly`, `Secure`, `SameSite=Strict`). |
| **Tokens** | 5-minute JWT access tokens (HS256 only) and opaque refresh tokens. Refresh tokens are rotated on every use and stored only as hashes; reusing an old one revokes its whole chain. Logout, a password change or a role change revokes all of a user's tokens. |
| **Authorization** | Admin, User and Guest roles. Access is denied by default unless a page opts out. Roles and session revocation are checked against the database on every request. Users can only access their own records (IDOR protection). |
| **Transport** | HTTPS only: HSTS for one year, TLS 1.2 and 1.3 only, and plain-HTTP API calls are refused rather than redirected. |
| **Logging** | Structured security events with fixed IDs (e.g. `1004 auth.lockout`, `1013 auth.refresh.reuse`), recording who, from which IP and through which channel. Secrets are never logged. |

## Project structure

```
SafeVault/              Activity 1 class library: validation, sanitization, Argon2id hashing, ADO.NET data access
SafeVault.Web/          ASP.NET Core app: Identity, Razor Pages, JWT API, RBAC, vault
  Security/             Authorization policies and handlers, token and refresh services, rate limiting, security logging
  Endpoints/            Minimal API endpoints (/api/auth, /api/vault, /api/users, /api/admin)
  Pages/                Razor Pages (login, registration, vault, admin dashboard)
  Data/                 EF Core context, entities and migrations
SafeVault.Tests/        NUnit unit, integration and attack-simulation tests
```

## Running the application

Prerequisite: the [.NET 10 SDK](https://dotnet.microsoft.com/download).

The app refuses to start without its secrets. Set them once with .NET user-secrets, which keeps them outside the repository:

```bash
# A random 256-bit key, base64-encoded, for signing JWTs and another for the password pepper
dotnet user-secrets set "Jwt:SigningKey" "<base64 32-byte key>" --project SafeVault.Web
dotnet user-secrets set "PasswordHashing:CurrentPepperId" "1" --project SafeVault.Web
dotnet user-secrets set "PasswordHashing:Peppers:1" "<base64 32-byte key>" --project SafeVault.Web

# Optional: create the first administrator
dotnet user-secrets set "Seed:AdminUsername" "admin" --project SafeVault.Web
dotnet user-secrets set "Seed:AdminEmail" "admin@example.com" --project SafeVault.Web
dotnet user-secrets set "Seed:AdminPassword" "<a passphrase of 12+ characters>" --project SafeVault.Web
```

To generate a key in PowerShell:
`[Convert]::ToBase64String((1..32 | ForEach-Object { Get-Random -Maximum 256 }) -as [byte[]])`.
For production, use a cryptographically secure generator and a key vault.

Then run:

```bash
dotnet run --project SafeVault.Web --launch-profile https
```

Open https://localhost:7243. The SQLite database and its schema are created automatically on first run.

## Running the tests

```bash
dotnet test SafeVault.slnx
```

The suite has **1,019 tests**. They run the real application in memory, with in-memory databases, so no setup is needed. They include:

- **Attack simulation (388 tests):** 20 SQL injection payloads, 18 XSS payloads and 10 malicious URLs fired at every input:
  form fields, JSON bodies, route values, query strings and stored content. Each attack must cause no login bypass, no data
  leak, no server error and no active content (the HTML is checked with a real HTML5 parser), and the database must be unchanged.
- **Control experiments:** the same payloads succeed against deliberately vulnerable code (string-built SQL, unencoded HTML),
  which proves the attack tests would catch a real vulnerability.
- **Access-control matrix:** every endpoint, tested as every role. An inventory test fails if a new endpoint has no access rule.

Run only the attack simulation with `dotnet test SafeVault.slnx --filter "TestCategory~Attack"`.
