# URL red flags: lookalike names, redirects and hidden links

Scammers copy real banks, payment apps and government portals using website
addresses that look almost right at a glance. The page behind the link can
look identical to the real one, so the address deserves a careful check.

## Lookalike and unusual domains

- A domain may change one or two letters of a brand name, such as a missing
  letter or a number replacing a letter.
- A brand name may appear in a subdomain or path while the registered domain
  belongs to someone else, for example a bank name followed by a random domain.
- Website names that mix Latin letters with Cyrillic or Greek look-alike
  characters, or use punycode (xn--), can display as a familiar brand.
- Chains of hyphens and words such as secure, login, verify, update, kyc or
  support are common in fake banking and wallet links.
- Very new domains, unusual or cheap top-level domains, IP-address hosts and
  long random addresses are common in phishing campaigns.

## Short links, redirects and query tricks

- Link shorteners hide the final website until you open the link. A short link
  from an unknown sender should not be trusted.
- A link that passes through several redirects, or jumps to a different
  registered domain or to plain HTTP, may be hiding its real destination.
- Query parameters named redirect, url, next, token, session, login, kyc or
  payment can be used to send you to another site or to carry tracking data.
- An @ sign in the link can make a malicious address look like it belongs to a
  trusted website.
- Heavy percent-encoding can hide the real address.

## HTTPS and certificates

A padlock or "https" means the connection is encrypted. It does not prove the
website is genuine: scammers can get certificates too. Certificate
verification only confirms who controls the domain, not whether they are
honest.

ScamShield checks the address itself and, when it is safe to open, follows
redirects with SSRF protections and checks the verified certificate. A missing
warning is not proof that a link is safe.
