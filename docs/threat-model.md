# Threat model

## Why post-quantum signatures here?

"Harvest now, decrypt later" is a threat to **encryption**: traffic recorded today can be read
once a large quantum computer exists. It does **not** apply to these tokens. A ten-minute token
forged in ten years is useless.

The risk for signatures is different. On the day an attacker can run Shor's algorithm at scale,
they can take the public key from the JWKS endpoint, compute an ES256 private key, and log in as
anyone. Every service that trusts the key must have moved **before** that day. Changing all of
them takes years, which is why the work starts early.

So for one system, protect encryption first (hybrid TLS), then signatures.

## What we protect

1. The private signing key. Whoever has it can be any user.
2. Passwords.
3. Tokens in use.

## Who we defend against

| Attacker | Can | In scope |
|---|---|---|
| Outsider | Send any request, read the public keys | Yes |
| Normal user | Also hold a valid token and try to become admin | Yes |
| Quantum attacker | Also break ECDSA and RSA | Yes, once ES256 is no longer accepted |
| Network attacker | Read or change traffic | No, needs TLS in front |
| Server administrator | Read the data folder | No, needs an HSM or KMS |

## Threats and defences

| Threat | Defence | Test |
|---|---|---|
| Edit the claims, for example `roles: admin` | Signature covers them | `test_changed_claims` |
| Remove the signature (`alg: none`) | Algorithm must match the stored key | `test_alg_none` |
| Use the public key as an HMAC secret | Same | `test_hmac_with_public_key` |
| Switch to a weaker parameter set | Same | `test_downgrade_to_smaller_parameter_set` |
| Supply your own key in the header | Only `alg`, `typ` and `kid` are allowed | `test_key_embedded_in_header` |
| Sign with your own key, using our `kid` | Key comes from our store | `test_attacker_key_with_our_kid` |
| Reuse an expired token | `exp` is required and checked | `test_bad_claims_with_valid_signature` |
| Use a token meant for another service | `aud` and `iss` are checked | `test_bad_claims_with_valid_signature` |
| Keep using a leaked key | Emergency rotation drops it | `test_emergency_rotation_kills_existing_tokens` |
| Forge ES256 after the migration | Policy refuses ES256 | `test_policy_refuses_classical_tokens_and_keys` |
| Learn which usernames exist | Same reply, and a password hash is always checked | `test_wrong_password_and_unknown_user_look_the_same` (reply only, not timing) |
| Send huge input | Tokens above 16,384 characters are refused unread | `test_garbage` |

## Not solved

- Online password guessing: there is no rate limit.
- A stolen token works until it expires.
- During a migration, ES256 stays accepted for one token lifetime. A quantum attacker could use
  that window. Emergency rotation closes it, at the price of logging everyone out.
