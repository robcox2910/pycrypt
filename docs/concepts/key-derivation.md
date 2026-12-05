---
title: "Key Derivation: turning a password into a strong key"
description: "How PBKDF2 mixes a password with salt and many rounds of HMAC to make a long, strong key that is slow to guess."
---

# Key Derivation

## From Simple Ingredients to a Gourmet Key

Your password is "pizza123". That's only 8 characters -- way too
short and predictable for a real encryption key. **Key derivation**
takes your simple password and mixes it with salt (random data) and
many rounds of hashing to produce a long, strong key.

Think of it like cooking: you start with simple ingredients (flour,
eggs, sugar) and through a complex recipe, you get a cake. You can't
easily reverse a cake back into flour.

## Why Not Just Use the Password?

1. **Too short** -- passwords are usually 8-20 characters; a key for a
   modern cipher is usually 16 or 32 bytes that look completely random.
2. **Too predictable** -- people use common words; keys should look
   random.
3. **No salt** -- without salt, the same password always produces the
   same key. An attacker can then work out the hashes of millions of
   common passwords once, store them in a big lookup table (a **rainbow
   table** is one clever kind), and look up each stolen hash in a
   moment.

## Salt: The Secret Ingredient

A **salt** is random data mixed in before hashing. Even if two users
have the same password, their salts are different, so their keys are
different.

```
password + salt1 → key_A
password + salt2 → key_B  (different key, same password!)
```

## Rounds: Making Guessing Slow

PBKDF2 (Password-Based Key Derivation Function 2) seals the password
and salt with [HMAC](hmac.md), then seals the
result again, and again, for many **rounds**, mixing every result
together. One check takes a moment for you, but someone trying millions
of guesses has to pay that cost millions of times.

Real systems use hundreds of thousands of rounds (OWASP, the Open Worldwide
Application Security Project, a group that publishes security advice,
recommends 600,000 for PBKDF2-HMAC-SHA256), because they run the hash in fast C
code. PyCrypt's version is plain Python you can read, which is thousands
of times slower (about 3,000 times on the computer we measured), so its
default is 1,000 rounds. That took about half a second there. Try
`rounds=10_000` and you can feel the slowness that protects real
passwords.

## How It Works in PyCrypt

```python
from pycrypt.kdf import derive_key

# Derive a 32-byte key from a password. A random 16-byte salt is made
# for you, and handed back so you can store it.
key, salt = derive_key("pizza123")
print(len(key), len(salt))
# 32 16

# Later, derive the same key using the stored salt.
same_key, _ = derive_key("pizza123", salt=salt)
print(key == same_key)
# True
```

The salt doesn't need to be secret. Keep it next to the hash or the
encrypted data, so you can make the same key again.

## What We Test

- Same password + same salt = same key.
- Same password + different salt = different key.
- The derived key is the requested length.
- More rounds produce a different key.
- Keys match the published PBKDF2-HMAC-SHA256 answers, and Python's own
  `hashlib.pbkdf2_hmac` for any password, salt, round count and length.

## What's Next

We have a strong key. Now let's use it to prove a message hasn't
been tampered with. Head to [HMAC](hmac.md).
