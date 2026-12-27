# 🎣 Phishing Link Checker

An educational tool that explains **why a link looks suspicious** — in plain
English and Bengali. Made to help people spot scam messages before clicking.

The link is analysed **locally only**. It is never opened, visited, or sent
anywhere.

## Warning signs it detects

- **Brand mismatch** — says `facebook` / `bkash` / `paypal` but the real
  domain is something else
- **Link shorteners** (`bit.ly`, `ln.run`, …) hiding the real destination
- **Raw IP addresses** instead of a website name
- **Punycode look-alikes** (`xn--…`) that fake real names
- **`@` decoys** — `facebook.com@evil-site` tricks
- **No HTTPS**, many subdomains, letter/number mixing (`faceb00k`)
- **Direct app/program downloads** (`.apk`, `.exe`, …) — "install this to claim your bonus"
- **Open-redirect parameters** (`?next=`, `?url=`) quietly sending you to another site
- **Pressure words** — `verify`, `urgent`, `bonus`, `winner`, `otp`…

Each check produces a risk score (0–100) and a plain-language verdict:

> **HIGH RISK — do not open, do not enter any password or OTP.**
> বেশি ঝুঁকি — খুলো না, password/OTP দিও না।

## Two ways to use it

### 1. Browser demo (no install)

Open `index.html`, paste a link, press **Check**. Works on phone and computer.

### 2. Python CLI

```bash
python3 link_checker.py "https://facebook-verify-login.example.com/secure"
```

## Tests

```bash
python3 -m unittest test_link_checker -v
```

## What I learned

- How a URL is structured (scheme, host, subdomains, registrable domain) and
  why the **registrable domain** is the part that matters.
- The classic phishing tricks: shorteners, punycode, `@` decoys, brand names
  in subdomains.
- Why a checker must be honest: "no warning signs" never means "guaranteed
  safe".

## Safety note

Defensive learning tool only. It never opens links, never collects data, and
is meant to teach people to verify through official apps instead of message
links.
