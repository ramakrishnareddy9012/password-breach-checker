# Password Breach Checker

Checks how strong a password is and whether it has already appeared in a public
breach, without ever sending the password itself anywhere.

Built as a portfolio project for security internships. Python 3.9+, standard
library only.

## What it does

1. **Strength check.** Scores the password 0 to 4 using the rules that matter in
   practice: length, character pool, common-password lists, predictable runs
   (`abcd`, `9876`, `qwerty`), repetition, obvious words, digit-only strings and
   years. Every problem it finds comes with a short suggestion.
2. **Breach check.** Hashes the password with SHA-1 locally, sends only the first
   five characters of that hash to the Pwned Passwords range API, and compares the
   returned suffixes locally. If the network is unavailable it falls back to a
   small bundled list of the most common passwords.

## Why the hash prefix matters

A naive breach check would send the password, or its full hash, to a server. That
turns a privacy tool into a leak: the server (and anyone watching the connection)
learns the secret.

The range API uses **k-anonymity**. A SHA-1 prefix of five hex characters matches
about 800 hashes on average, so the query says "tell me the breach counts for
everything starting with `5BAA6`" and learns nothing about which one you hold. The
client keeps the remaining 35 characters and does the final match itself. The
request also sets `Add-Padding: true` so response sizes do not hint at how many
suffixes came back.

Two things worth being explicit about:

- SHA-1 is broken for signatures, but it is fine here. The hash is only a lookup
  key for a public corpus, and it never leaves the machine in full.
- A clean result from the API means "not in this corpus", not "safe". The corpus
  is huge but it is still a sample of leaks.

## Run it

```bash
git clone https://github.com/ramakrishnareddy9012/password-breach-checker.git
cd password-breach-checker

python3 -m password_checker.cli            # hidden prompt, recommended
python3 -m password_checker.cli --json     # machine-readable output
echo 'Summer2024!' | python3 -m password_checker.cli --stdin
python3 -m password_checker.cli --offline  # no network at all
```

The password is read from a hidden prompt or stdin, never from the command line,
so it does not land in shell history or in the process list.

Example:

```
Length:   11
Entropy:  72.3 bits (upper bound)
Score:    0/4 - Very weak
Breach:   seen 3,664 times in known breaches (hibp)

Problems
  - Contains the common word 'summer'.
  - Contains a year, which attackers try first.

What to do
  - Length is the cheapest strength: 16+ characters is better.
  - Avoid words, names, teams and seasons.
```

## Layout

```
password_checker/strength.py   rules and scoring
password_checker/breach.py     k-anonymity lookup, offline fallback
password_checker/cli.py        argparse CLI, hidden input
data/common-passwords.txt      small offline sample
tests/                         pytest suite, network calls mocked
```

## Tests

```bash
pip install -r requirements-dev.txt
python3 -m pytest -q
```

## What I learned

- **Entropy estimates flatter human passwords.** `len x log2(pool)` says
  `Summer2024!` has 65 bits. It does not: the structure is guessable, and a
  rule-based password cracker reaches it in seconds. Length only helps when the
  characters are actually unpredictable, which is why passphrases beat
  symbol-soup.
- **Privacy has to be designed into the protocol, not bolted on.** k-anonymity is
  a good example: the same useful answer, with the sensitive input never leaving
  the client.
- **Secrets should not arrive through argv.** `ps` and shell history are readable
  by other processes, so the CLI takes input from a hidden prompt or stdin only.
- **Failures need a safe path.** A network error should degrade to a weaker check
  with a clear message, not crash or silently pass.

## Mapping to real security work

This is the same shape as several production tasks: validate input against a
policy, call a third-party security API with the minimum data needed, handle the
failure case, and explain the result to a non-specialist. The breach check is
also a small exercise in threat modeling: what does the server learn, what does
the network observer learn, and what happens if either is hostile.
