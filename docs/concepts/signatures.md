---
title: "Digital Signatures: the shared wax seal"
description: "How PyCrypt signs and verifies messages with a shared secret key, and how real signatures with public and private keys differ."
---

# Digital Signatures

!!! warning "For learning, not real security"
    This is a teaching version of signing. Never use it to protect
    real messages or money -- use a vetted library for that.

## The Shared Wax Seal

Imagine you and your best friend share a secret wax stamp that only the
two of you know how to press. When your friend gets a letter sealed
with that stamp, they know it's really from you (nobody else can make
the seal) and that no one tampered with it on the way (a changed letter
breaks the seal).

A **digital signature** in PyCrypt works exactly like that shared
stamp -- the *same* secret key is used to make (sign) and to check
(verify) the seal:

1. The signer combines the message with the shared secret key.
2. That produces a signature (under the hood, an HMAC tag).
3. Anyone who holds the *same* key recomputes it and checks it matches.

If the recomputed signature matches, two things are proven:

- **Authenticity** -- only someone with the shared key could have made it
- **Integrity** -- the message hasn't been changed since signing

Real systems like RSA and ECDSA (two well-known signature methods) use
a **pair** of keys instead: a *private* key to sign and a *public* key
anyone can verify with, so the whole world can check a signature without
knowing your secret. That needs more maths: modular arithmetic, which
is sums where the numbers wrap round, like hours on a clock. The
[tutorial](../tutorial.md) builds tiny toy RSA keys by hand and signs
with them, if you want a taste.

## Signatures in PyCrypt

```python
import os

from pycrypt.signatures import sign, verify

# Create a shared secret key: 32 random bytes.
key = os.urandom(32)

# Sign a message with the key.
signature = sign("I approve this transfer", key)

# Verify with the same key.
print(verify("I approve this transfer", signature, key))
# True

print(verify("I approve a DIFFERENT transfer", signature, key))
# False -- message was changed!
```

## What We Test

- Signing produces a hex-string signature.
- Verification succeeds for the correct message + signature.
- Verification fails if the message is changed.
- Verification fails if a different key is used.
- Signing the same message with the same key is deterministic.
- The signature really is an HMAC tag (not a homemade hash).

## What's Next

You've met the core ideas of cryptography: hashing, the Caesar cipher,
XOR encryption, key derivation, HMAC and signatures. Real systems
combine stronger versions of these same ideas to protect messages,
payments and websites.

Want to see how PyCrypt checks itself? [Property Testing](../property-testing.md)
shows how it tests its rules with lots of random inputs.

To look back over every page, return to the [home page](../index.md).
