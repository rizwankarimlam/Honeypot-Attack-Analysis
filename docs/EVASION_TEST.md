# Evasion test of the rule-based web detector

The website classifies every request with regular-expression rules (`demo_site.classify`). This test sends nothing over the network: it calls that function on harmless, textbook payloads, first plain, then obfuscated, then written in alternative syntax, plus benign requests to check false positives.

## Summary

| Test set | Requests | Detected | Detection rate |
|---|---|---|---|
| Plain baseline payloads | 20 | 20 | 100% |
| Same payloads, common obfuscations | 90 | 83 | 92% |
| Alternative syntax or notation (never listed in the rules) | 33 | 2 | 6% |
| Benign requests, ordinary | 16 | 0 false positives | 0% |
| Benign requests that contain attack-like words (edge cases) | 8 | 7 false positives | 88% |

## Detection by obfuscation technique

| Technique | Requests | Detected | Rate |
|---|---|---|---|
| plain (baseline) | 20 | 20 | 100% |
| mixed case | 20 | 20 | 100% |
| URL-encoded once | 20 | 20 | 100% |
| URL-encoded twice | 20 | 14 | 70% |
| space as + | 9 | 9 | 100% |
| space as %09 (tab) | 9 | 9 | 100% |
| space as /**/ comment | 9 | 8 | 89% |
| keywords split by /**/ (payload also has other markers) | 3 | 3 | 100% |
| keywords split by /**/ only (no other marker) | 4 | 0 | 0% |
| alternative syntax | 6 | 0 | 0% |
| uncommon event handler | 5 | 0 | 0% |
| HTML-entity / comment inside handler | 3 | 0 | 0% |
| alternative notation | 6 | 0 | 0% |
| path percent-encoded | 4 | 2 | 50% |
| unlisted sensitive file | 5 | 0 | 0% |

## Detection by attack class (all variants)

| Class | Requests | Detected | Rate |
|---|---|---|---|
| sql_injection | 48 | 36 | 75% |
| xss | 40 | 27 | 68% |
| path_traversal | 26 | 20 | 77% |
| recon_scan | 29 | 22 | 76% |

## Benign edge cases that were flagged (false positives)

* `/search?q=drop+table+tennis` -> sql_injection
* `/search?q=best+--+cheapest` -> sql_injection
* `/search?q=javascript:+the+good+parts` -> xss
* `/search?q=onclick=handler+example` -> xss
* `/search?q=how+to+edit+/etc/hosts` -> path_traversal
* `/search?q=it's+or+nothing` -> normal
* `/search?q=sleep(8)+hours+rule` -> sql_injection
* `/search?q=C+--+comments` -> sql_injection

## Reading the results

* Plain payloads are always detected, and so are case changes, single URL-encoding, `+` and tab spacing, because the rules URL-decode the text and ignore case first.
* The rules miss: double URL-encoding (it is decoded only once), keywords split by comments when nothing else in the request looks suspicious, other SQL syntax (`1 OR 2>1`, `WAITFOR DELAY`), rarely listed event handlers (`ontoggle`, `onpointerenter`), HTML entities, other notations for path traversal, percent-encoded paths of sensitive files, and sensitive file names that are not on the list.
* Some variants are detected only by accident: for example `/wp-conf%69g.php.bak` is flagged because of `.bak`, and several comment-split SQL payloads are flagged because they also end with `--`. A detected variant therefore does not always mean the intended pattern was recognised.
* Benign text that merely contains words such as `drop table`, `--` or `/etc/hosts` is flagged. The edge-case set was chosen on purpose to contain attack-like words, so its rate is **not** an estimate of the false-positive rate on real traffic (the ordinary set is small, n = 16).
* The counts are small (3 to 90 requests per row), so the percentages are descriptive, not statistical estimates, and they describe this small rule set, not web application firewalls in general.
* This is why the project treats the rules as a transparent baseline and lists input normalisation before matching and learned, context-aware detection as future work.

## Variants that were detected in the alternative-syntax sets

* `/wp-conf%69g.php.bak` (path percent-encoded)
* `/backup%2esql` (path percent-encoded)
