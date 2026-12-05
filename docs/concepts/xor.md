---
title: "XOR Cipher: flipping switches"
description: "How XOR flips bits to scramble a message, why doing it twice gets the message back, and why a short repeating key is weak."
---

# XOR Cipher

## Flipping Switches

XOR (short for "exclusive or") is a simple operation: compare two
**bits** (single 0s and 1s, the smallest pieces of computer data). If
they're different, the result is 1. If they're the same, the result is
0. Each English letter is stored as a group of eight bits (a **byte**),
so XOR can work on text one byte at a time.

```
0 XOR 0 = 0  (same → 0)
0 XOR 1 = 1  (different → 1)
1 XOR 0 = 1  (different → 1)
1 XOR 1 = 0  (same → 0)
```

The magic trick: XOR is its own inverse! If you XOR something twice
with the same key, you get back the original:

```
message XOR key = ciphertext
ciphertext XOR key = message  (back to the original!)
```

It's like flipping a light switch: flip once to turn it on (encrypt),
flip again to turn it off (decrypt).

## How It Works in PyCrypt

```python
from pycrypt.xor import xor_decrypt, xor_encrypt

# Encrypt: the result is bytes that look like nonsense.
ciphertext = xor_encrypt("Hello!", key="secret")
print(ciphertext)
# b';\x00\x0f\x1e\nU'

# To decrypt, XOR the bytes again with the same key.
plaintext = xor_decrypt(ciphertext, key="secret")
print(plaintext)
# Hello!
```

The **ciphertext** is the scrambled message, and the **plaintext** is
the readable one. `\x00` and friends are how Python shows a byte that
isn't a printable letter.

## Why XOR Matters

XOR is a building block inside almost all modern encryption. AES (the
Advanced Encryption Standard) uses XOR to mix the key into the data in
every round. ChaCha20 makes a long stream of key bytes from a short key
and XORs that stream with the message.

## Why Our XOR Is for Learning Only

Our key is short and **repeats**: "key" becomes "keykeykey..." to cover a
long message. Repeating patterns are a codebreaker's best friend. If you can
guess even a little of the message -- most letters start with "Dear" --
XOR-ing your guess with the secret text reveals that part of the key, and
because the key repeats, it unlocks the same spots all the way through.

Ciphers like ChaCha20 avoid this by generating a key stream that is as
long as the message and never repeats. That's the clever (and hard) part
we skip here.

## What We Test

- Encrypting then decrypting returns the original.
- Different keys produce different ciphertexts.
- The key repeats if shorter than the message.

## What's Next

XOR with a short key that repeats is still weak. We need a way to
turn a password into a long, strong key. Head to
[Key Derivation](key-derivation.md).
