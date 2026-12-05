---
title: "Caesar Cipher: the secret decoder ring"
description: "How the Caesar cipher shifts each letter along the alphabet, and why trying all 26 shifts breaks it in a blink."
---

# Caesar Cipher

## The Secret Decoder Ring

The Roman writer Suetonius tells us that Julius Caesar wrote some of his
private letters in code, by shifting each letter three places along the
alphabet. With a shift of 3:

```
A B C D E F G H I J K L M N O P Q R S T U V W X Y Z
↓ ↓ ↓ ↓ ↓ ↓ ↓ ↓ ↓ ↓ ↓ ↓ ↓ ↓ ↓ ↓ ↓ ↓ ↓ ↓ ↓ ↓ ↓ ↓ ↓ ↓
D E F G H I J K L M N O P Q R S T U V W X Y Z A B C
```

"HELLO" becomes "KHOOR". To decrypt, shift back by 3.

This is the simplest cipher -- a **secret decoder ring** that every
kid can understand. It's also easy to break (only 26 possible shifts),
which teaches us why we need stronger methods.

## How It Works in PyCrypt

```python
from pycrypt.caesar import decrypt, encrypt

secret = encrypt("HELLO WORLD", shift=3)
print(secret)
# KHOOR ZRUOG

original = decrypt(secret, shift=3)
print(original)
# HELLO WORLD
```

Only the 26 letters A to Z (and a to z) move. Spaces, digits,
punctuation and accented letters like `À` stay as they are.

## Why It's Weak

There are only 26 possible shifts (and a shift of 0 changes nothing). A
computer can try all of them in a blink. PyCrypt has a `brute_force`
function that does exactly that. "Brute force" means trying every
possible key until one works:

```python
from pycrypt.caesar import brute_force

for shift, text in brute_force("KHOOR ZRUOG")[:5]:
    print(shift, text)
# 0 KHOOR ZRUOG
# 1 JGNNQ YQTNF
# 2 IFMMP XPSME
# 3 HELLO WORLD
# 4 GDKKN VNQKC
```

`brute_force` gives back all 26 tries. We only print the first five
here, and you can spot the real message at shift 3. Real encryption
needs keys with so many possibilities that trying them all would take
longer than anyone could wait.

## What We Test

- Encrypting shifts letters correctly.
- Decrypting reverses the shift.
- Non-letter characters (spaces, numbers) are left unchanged, and so are
  letters from other alphabets, like À.
- Wrapping works (Z + 1 = A).
- `brute_force` gives back all 26 shifts, and one of them is the
  original message.

## What's Next

The Caesar cipher shifts letters. What if we worked with individual
**bits** instead? Head to [XOR Cipher](xor.md).
