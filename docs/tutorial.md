---
title: "Build your own cryptography toolkit in Python, step by step"
description: "A hands-on tutorial: build a tiny cryptography toolkit in about 60 lines of plain Python, with a Caesar cipher and a way to crack it, a one-time pad, and toy RSA keys that lock, unlock and sign."
---

# Build your own cryptography toolkit, step by step

In this tutorial you'll write a tiny cryptography toolkit from nothing, in
about 60 lines of plain Python plus a short demo. No libraries, nothing to
install: just Python 3.10 or newer and a text editor.

You'll start with the secret decoder ring from the
[home page](index.md), the Caesar cipher, and then crack it in a few
lines. Next comes a cipher that can't be cracked at all, as long as you
follow its rules, and you'll see what happens when someone breaks one of
them. Last of all you'll make a pair of keys where one locks and a
different one unlocks, which is the idea behind RSA, and use them to sign
a message too.

!!! warning "Toys, for learning only"
    Everything you build here is easy to break, and the RSA part uses
    tiny numbers and leaves out the safety steps real RSA needs. Never use
    any of it to protect real passwords, messages or money. For real
    secrets, use a well-tested library.

The program never picks anything at random. Every key is written out in
the code, so it prints exactly the same thing every time you run it.
PyCrypt, the full project these docs describe, is the grown-up version of
some of what you're about to write.

Make a new file called `tiny_crypto.py` and build it up as you go.

## Step 1: The Secret Decoder Ring

A Caesar cipher moves every letter a fixed number of places along the
alphabet. With a shift of 3, A becomes D, B becomes E, and so on. When you
run off the end, you wrap round to the start, so X becomes A. Julius
Caesar is said to have used a shift of 3 for his own letters.

The `%` sign does the wrapping for you. It gives the remainder after
dividing, so `(25 + 3) % 26` is 2, and the letter in place 2 is C. To keep
things short, your cipher only moves capital letters and leaves spaces and
everything else alone.

```python
import string

ALPHABET = string.ascii_uppercase


def caesar(text, shift):
    """Shift every capital letter along the alphabet, wrapping round from Z to A."""
    result = ""
    for char in text:
        if char in ALPHABET:
            result += ALPHABET[(ALPHABET.index(char) + shift) % 26]
        else:
            result += char
    return result
```

Unlocking is the same thing backwards, so you don't need a second
function. You shift by minus the key. Try it:

```python
secret = caesar("HELLO WORLD", 3)
print(secret)
print(caesar(secret, -3))
```

```text
KHOOR ZRUOG
HELLO WORLD
```

## Step 2: Crack It

Caesar only has 26 possible shifts, and a shift of 0 doesn't hide
anything. A codebreaker can try every one of them in less time than it
takes to blink.

To save reading all 26 answers, you can get the computer to spot the real
one. Some
letters turn up far more often than others in English, with E, T, A, O,
I and N near the top of the list. Real English is full of them, and
scrambled letters usually aren't. So give each attempt a score, one point
for every common letter, and keep the attempt with the highest score.
Codebreakers call this frequency analysis.

```python
COMMON_LETTERS = "ETAOINSHR"


def english_score(text):
    """Count how many letters in the text are among the commonest in English."""
    return sum(char in COMMON_LETTERS for char in text)


def crack_caesar(secret):
    """Try all 26 shifts and return the one that gives the most English-looking text."""
    return max(range(26), key=lambda shift: english_score(caesar(secret, -shift)))
```

`max` with a `key` tries each shift, works out its score, and hands back
the shift that scored best. Try it on a message you haven't been told the
shift for:

```python
secret = "XPPE XP MJ ESP ZWO ZLV ECPP LE YZZY"
shift = crack_caesar(secret)
print("shift", shift, "gives", caesar(secret, -shift))
```

```text
shift 11 gives MEET ME BY THE OLD OAK TREE AT NOON
```

Scoring works best on longer messages. A very short one might not have
enough letters for the right answer to stand out.

## Step 3: A Pad You Can Never Crack

XOR is a way of mixing two bits. If they're the same, you get 0. If
they're different, you get 1. Python writes it as `^`, and it works on
whole bytes (groups of eight bits) at once. The useful trick is that XOR
undoes itself. Mix a message with a key and you get a secret. Mix the
secret with the same key again and the message comes back. The
[XOR cipher](concepts/xor.md) page explains it with light switches.

```python
def xor_bytes(data, key):
    """XOR each byte of the data with the key byte in the same place."""
    return bytes(a ^ b for a, b in zip(data, key, strict=True))
```

`strict=True` makes `zip` complain if the key and the data are different
lengths, and you'll see why that matters in a moment. The `b` in front of
a string makes it bytes instead of text.

A one-time pad has four rules. If the key is completely random, exactly as long as the
message, kept secret and only ever used once, it can't be cracked, however clever the codebreaker or however
big their computer. The reason is that for any message of the right
length, there's a key that would turn the secret into that message, and
every key was equally likely. Trying every key gets the codebreaker every
possible message, with no way to tell which one is real.

In real life you'd make the pad with `secrets.token_bytes(12)`, which
picks bytes at random. Here the pad is written out, so your output matches
the page:

```python
pad = bytes.fromhex("8f3a5c1e77d2094be6b1c430")
secret = xor_bytes(b"MEET AT NOON", pad)
print(secret.hex())
print(xor_bytes(secret, pad))
fake_pad = xor_bytes(secret, b"BRING A KITE")
print(xor_bytes(secret, fake_pad))
```

```text
c27f194a57935d6ba8fe8b7e
b'MEET AT NOON'
b'BRING A KITE'
```

`hex()` shows each byte as two characters from 0 to 9 and a to f. On the
last line, a different pad turns the very same secret into a completely
different, perfectly sensible message, so a codebreaker who doesn't have
the pad can't tell which one you sent.

### What Goes Wrong If You Use the Pad Twice

Pads are a pain to look after. You need as much key as you have message,
and both people need a copy, so it's tempting to use the same pad again.
If you do, a codebreaker can XOR the two secrets together and the pad
cancels itself out, leaving the two messages mixed with each other. If a
codebreaker can guess one message, they can read the other:

```python
first = xor_bytes(b"MEET AT NOON", pad)
second = xor_bytes(b"BRING A KITE", pad)
both = xor_bytes(first, second)
print(both == xor_bytes(b"MEET AT NOON", b"BRING A KITE"))
print(xor_bytes(both, b"MEET AT NOON"))
```

```text
True
b'BRING A KITE'
```

The codebreaker got the second message without ever seeing the pad. In
the 1940s the Soviet Union reused some of its one-time pad pages, and American
codebreakers in a project called Venona read parts of thousands of
messages because of it.

## Step 4: One Key to Lock, Another to Unlock

Every cipher so far uses one key for both jobs, so you have to get the key
to your friend somehow without anyone seeing. RSA, named after Ron
Rivest, Adi Shamir and Leonard Adleman who published it in 1977, fixes
that with two keys. The public key locks and you can give it to anyone.
The private key unlocks and you keep it to yourself. It's like a postbox:
anyone can post a letter, but only the person with the key can open it.

RSA works on numbers. To make the keys:

1. Pick two prime numbers, `p` and `q`, and multiply them to get `n`.
2. Work out `phi`, which is `(p - 1) * (q - 1)`.
3. Pick a number `e` to lock with. 17 works here.
4. Find `d`, the number to unlock with. It's the one that leaves a
   remainder of 1 when you multiply it by `e` and divide by `phi`.
   Python does this for you with `pow(e, -1, phi)`.

Locking a number means raising it to the power of `e` and keeping the
remainder after dividing by `n`. Unlocking is the same with `d` in place
of `e`. The maths behind RSA guarantees that `d` undoes `e`, as long as
the number you lock is smaller than `n`. `pow(number, power, n)` does the
whole job in one go and stays quick even for huge numbers.

```python
def make_keys(p, q, e=17):
    """Make a toy RSA key pair, (public, private), from two prime numbers p and q."""
    n = p * q
    phi = (p - 1) * (q - 1)
    d = pow(e, -1, phi)
    return (e, n), (d, n)


def apply_key(number, key):
    """Raise a number to the key's power and keep the remainder after dividing by n."""
    power, n = key
    return pow(number, power, n)
```

If `e` and `phi` share a factor, there's no `d` that works, and
`pow(e, -1, phi)` stops with a `ValueError`. Try different primes if that
happens. Now make some keys and lock a number:

```python
public, private = make_keys(61, 53)
print("public", public, "private", private)
locked = apply_key(65, public)
print(locked, apply_key(locked, private))
print([apply_key(ord(char), public) for char in "HELLO"])
```

```text
public (17, 3233) private (2753, 3233)
2790 65
[3000, 28, 2726, 2726, 1307]
```

`ord` turns a letter into its number, so you can lock text one letter at a
time. But look at the two Ls: they locked to the same number, 2726. Done
like this, RSA is just a fancy letter swap, and the frequency trick from
Step 2 would crack it. Real RSA adds random padding to each message before
locking it, so the same message locks differently every time.

## Step 5: Sign It, Then Break It

Run the keys the other way round and you get a signature. You lock a
number with your private key, which only you have. Anyone can open it with
your public key, and if the number that comes out matches the message,
they know it came from you and that nobody changed it. That's different
from the [shared wax seal](concepts/signatures.md) PyCrypt uses, where
both people need the same secret key.

Your toy keys have a weakness, though. Anyone who can split `n` back into
`p` and `q` can rebuild the private key, and `n` is small enough to split
by trying every number that might divide it.

```python
def sign(number, private_key):
    """Sign a number with the private key, which only its owner has."""
    return apply_key(number, private_key)


def verify(number, signature, public_key):
    """Check a signature by opening it with the public key and comparing."""
    return apply_key(signature, public_key) == number


def crack_rsa(public_key):
    """Work out the private key by finding the two primes that make n."""
    e, n = public_key
    p = next(factor for factor in range(2, n) if n % factor == 0)
    return make_keys(p, n // p, e)[1]
```

Try it:

```python
signature = sign(42, private)
print(signature, verify(42, signature, public), verify(43, signature, public))
print(crack_rsa(public) == private)
```

```text
3065 True False
True
```

The signature only matches 42, so changing the message to 43 gets caught.
And the private key fell out of the public key straight away. Real RSA
keys use an `n` that's 2048 bits or longer, more than 600 digits, and
nobody knows a quick way to split a number that size into its primes on
an ordinary computer. Your toy has none of that protection.

## The Whole Program

Here's everything together, with a demo at the bottom. Save it as
`tiny_crypto.py` and run `python tiny_crypto.py`:

<!-- tutorial:program:start -->
```python
import string

ALPHABET = string.ascii_uppercase


def caesar(text, shift):
    """Shift every capital letter along the alphabet, wrapping round from Z to A."""
    result = ""
    for char in text:
        if char in ALPHABET:
            result += ALPHABET[(ALPHABET.index(char) + shift) % 26]
        else:
            result += char
    return result


COMMON_LETTERS = "ETAOINSHR"


def english_score(text):
    """Count how many letters in the text are among the commonest in English."""
    return sum(char in COMMON_LETTERS for char in text)


def crack_caesar(secret):
    """Try all 26 shifts and return the one that gives the most English-looking text."""
    return max(range(26), key=lambda shift: english_score(caesar(secret, -shift)))


def xor_bytes(data, key):
    """XOR each byte of the data with the key byte in the same place."""
    return bytes(a ^ b for a, b in zip(data, key, strict=True))


def make_keys(p, q, e=17):
    """Make a toy RSA key pair, (public, private), from two prime numbers p and q."""
    n = p * q
    phi = (p - 1) * (q - 1)
    d = pow(e, -1, phi)
    return (e, n), (d, n)


def apply_key(number, key):
    """Raise a number to the key's power and keep the remainder after dividing by n."""
    power, n = key
    return pow(number, power, n)


def sign(number, private_key):
    """Sign a number with the private key, which only its owner has."""
    return apply_key(number, private_key)


def verify(number, signature, public_key):
    """Check a signature by opening it with the public key and comparing."""
    return apply_key(signature, public_key) == number


def crack_rsa(public_key):
    """Work out the private key by finding the two primes that make n."""
    e, n = public_key
    p = next(factor for factor in range(2, n) if n % factor == 0)
    return make_keys(p, n // p, e)[1]


if __name__ == "__main__":
    secret = caesar("ATTACK THE CASTLE AT DAWN", 7)
    print("Caesar secret:", secret)
    shift = crack_caesar(secret)
    print("Cracked it! Shift", shift, "gives:", caesar(secret, -shift))

    pad = bytes.fromhex("8f3a5c1e77d2094be6b1c430")
    first = xor_bytes(b"MEET AT NOON", pad)
    print("One-time pad secret:", first.hex())
    print("Unlocked with the pad:", xor_bytes(first, pad).decode())
    second = xor_bytes(b"BRING A KITE", pad)
    guessed = xor_bytes(xor_bytes(first, second), b"MEET AT NOON")
    print("Pad used twice, so guess one and read the other:", guessed.decode())

    public, private = make_keys(61, 53)
    print("Public key:", public, "Private key:", private)
    locked = apply_key(65, public)
    print("65 locks to", locked, "and unlocks to", apply_key(locked, private))
    signature = sign(42, private)
    print("Signature on 42:", signature)
    print("Does it match 42?", verify(42, signature, public))
    print("Does it match 43?", verify(43, signature, public))
    print("Private key cracked from the public key:", crack_rsa(public))
```
<!-- tutorial:program:end -->

<!-- tutorial:output:start -->
```text
Caesar secret: HAAHJR AOL JHZASL HA KHDU
Cracked it! Shift 7 gives: ATTACK THE CASTLE AT DAWN
One-time pad secret: c27f194a57935d6ba8fe8b7e
Unlocked with the pad: MEET AT NOON
Pad used twice, so guess one and read the other: BRING A KITE
Public key: (17, 3233) Private key: (2753, 3233)
65 locks to 2790 and unlocks to 65
Signature on 42: 3065
Does it match 42? True
Does it match 43? False
Private key cracked from the public key: (2753, 3233)
```
<!-- tutorial:output:end -->

The Caesar secret fell in one go, with no key needed. The one-time pad
kept its message safe until the pad was used a second time. And the RSA
keys locked, unlocked and signed, then gave up their private key because
the numbers were so small.

## Make It Better

Your toolkit shows the big ideas, but each part has gaps. Here are some
things to try, with PyCrypt pages that go further:

- Sign a fingerprint of the whole message instead of a single number.
  Real signatures hash the message first and sign the hash. PyCrypt writes
  SHA-256 by hand, so you can read every step. See
  [hashing](concepts/hashing.md).
- Keep lower-case letters lower case in your Caesar cipher, as PyCrypt's
  does. See [the Caesar cipher](concepts/caesar.md).
- Let a short key cover a long message by repeating it, and see why that
  breaks the one-time pad's rules. See [the XOR cipher](concepts/xor.md).
- Turn a password into a long key, with salt and lots of rounds to slow
  down anyone guessing. See [key derivation](concepts/key-derivation.md).
- Prove a message wasn't changed using a key you share with a friend. See
  [HMAC](concepts/hmac.md) and [digital signatures](concepts/signatures.md).

Or install PyCrypt and compare it with yours: `pip install fromscratch-pycrypt`.

<!-- series:next-tutorial:start -->
## What's Next

Want to go deeper? The [PyCrypt docs](index.md) explain every idea from this tutorial in more detail and show what the full project can do.

Next tutorial: [PyNet](https://robcox2910.github.io/pynet/tutorial/): you'll build registered mail for computers: numbered packets with checksums and receipts, resent until they all get across a wobbly wire.

Or pick any other tutorial from the [Build It Yourself](https://robcox2910.github.io/tutorials/) page. Each one stands on its own, so you can start wherever you like.
<!-- series:next-tutorial:end -->
