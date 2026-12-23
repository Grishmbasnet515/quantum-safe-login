# pq-login

A small login service that signs its access tokens with **ML-DSA**, the post-quantum
signature standard (FIPS 204), using the token format from RFC 9964.

It explores one question: **what changes in identity and access management when
RSA and elliptic-curve signatures have to go?**

> Research demo. Not audited, not for production. See [limitations](#limitations).

## What it shows

- **Post-quantum tokens:** JWTs signed with ML-DSA-44, ML-DSA-65 or ML-DSA-87.
- **Crypto-agility:** move from ES256 to ML-DSA with one command, without logging anyone out.
- **Key rotation:** planned (old tokens keep working until they expire) or emergency (all stop at once).
- **Attack tests:** `alg: none`, algorithm confusion, downgrade, injected keys, forged claims and more.
- **Measurements:** where larger tokens break cookies and nginx.

## How it works

```mermaid
sequenceDiagram
    participant U as User
    participant L as pq-login
    participant K as Key store
    U->>L: POST /login (username, password)
    L->>L: Check password (Argon2id)
    L->>K: Get active key
    L-->>U: JWT signed with ML-DSA-65
    U->>L: GET /me (Bearer token)
    L->>K: Find key by kid
    L->>L: Check algorithm, signature, claims
    L-->>U: Username and roles
```

| Endpoint | Purpose |
|---|---|
| `POST /login` | Exchange a username and password for a token |
| `GET /.well-known/jwks.json` | Public keys, so other services can verify tokens |
| `GET /me` | Any valid token |
| `GET /admin/users` | Needs the `admin` role |
| `GET /health` | Status and current signing algorithm |

## Run it

Needs Python 3.11 or newer.

```bash
python -m venv .venv
source .venv/bin/activate        # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -e ".[dev]"

pqlogin init                     # create the first ML-DSA-65 key
pqlogin add-user alice --role admin
pqlogin serve
```

Open <http://127.0.0.1:8000/docs>. Run `POST /login`, copy the `access_token`, press
**Authorize**, paste it, and try `GET /me`.

With Docker:

```bash
docker compose build
docker compose run --rm pqlogin init
docker compose run --rm pqlogin add-user alice --role admin
docker compose up
```

Run the tests with `pytest`.

## Try a migration

```bash
pqlogin init --alg ES256         # start classical (needs an empty data folder)
pqlogin serve                    # leave running, log in, keep the token
```

In a second terminal:

```bash
pqlogin rotate --alg ML-DSA-65
pqlogin keys                     # ML-DSA-65 active, ES256 retiring
```

The old ES256 token still works until it expires, and new logins get ML-DSA tokens. Then
finish the migration by refusing classical signatures completely:

```bash
PQLOGIN_ACCEPTED_ALGS=ML-DSA-65 pqlogin serve
# Windows PowerShell: $env:PQLOGIN_ACCEPTED_ALGS="ML-DSA-65"; pqlogin serve
```

## Results

Measured with `python scripts/benchmark.py --nginx` on a 2-core 2.1 GHz Xeon VM, with
Python 3.13, cryptography 51.0.1 and nginx 1.24. Times are the median of 500 runs.

| Algorithm | Token (chars) | Fits one cookie | Issue (ms) | Verify (ms) |
|---|---|---|---|---|
| ES256 | 434 | yes | 0.17 | 0.38 |
| ML-DSA-44 | 3,580 | yes | 0.34 | 0.31 |
| ML-DSA-65 | 4,765 | **no** | 0.46 | 0.34 |
| ML-DSA-87 | 6,523 | **no** | 0.51 | 0.33 |

**Speed is not the problem. Size is.**

- **Cookies:** browsers limit a cookie to 4,096 bytes for its name and value. An ML-DSA-65
  token is too big before any extra claims. Apps that keep a JWT in a cookie need a
  different design, such as a server-side session.
- **Headers:** nginx by default refuses a header line above about 8 KB. The signature uses up
  much of that, so fewer roles fit (20-character role names):

| Algorithm | Most roles default nginx accepts |
|---|---|
| ES256 | 246 |
| ML-DSA-44 | 147 |
| ML-DSA-65 | 110 |
| ML-DSA-87 | 53 |

In a large organisation, where users can belong to many groups, this limit matters. Raising
it means changing every proxy on the path. Keeping roles out of the token avoids that.

Times cover the full issue or verify step, including JSON handling, not only the signature.

## Design decisions

- **ML-DSA-65 by default.** It is the middle parameter set (NIST security category 3).
- **`jwcrypto` instead of my own token code.** Custom JWT parsers are a common source of
  vulnerabilities.
- **The key decides the algorithm, never the token.** This is what stops algorithm confusion.
- **Ten-minute tokens.** A stolen token stops working soon, and a retiring key can go quickly.

[docs/threat-model.md](docs/threat-model.md) covers threats, defences and the test for each one.

## Limitations

- **No rate limiting on `/login`.** Passwords can be guessed online.
- **No logout or revocation** for a single token. Only emergency rotation, which ends all sessions.
- **Roles are fixed until the token expires.**
- **Private keys sit in a local file.** A real service would use an HSM or KMS.
- **Plain HTTP.** Put it behind TLS, ideally with hybrid X25519MLKEM768 key exchange.
- **ML-DSA only, not hybrid.** Combined ECDSA + ML-DSA signatures for JWTs were still an IETF
  draft (`draft-ietf-jose-pq-composite-sigs`) in October 2026.

## Roadmap

- [ ] Rate limiting on `/login`
- [ ] Token revocation by `jti`
- [ ] Separate resource server that verifies tokens using only the JWKS endpoint
- [ ] Hybrid post-quantum TLS in front of the service
- [ ] Composite signatures once the draft becomes a standard

## References

- [FIPS 204: ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [RFC 9964: ML-DSA for JOSE and COSE](https://www.rfc-editor.org/info/rfc9964)
- [RFC 8725: JWT Best Current Practices](https://www.rfc-editor.org/info/rfc8725)
- [RFC 7638: JWK Thumbprint](https://www.rfc-editor.org/info/rfc7638)

## License

MIT
