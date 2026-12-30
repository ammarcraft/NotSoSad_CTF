# PALIMPSEST

*crypto — author: `devjr`*

An old field cipher machine turned up in an archive, together with a stack of its
traffic. The wiring diagram survived in full. The **operating manual did not** — in
particular, the page describing how the wheels advance between keypresses is gone.
Reconstruct the missing mechanism from the surviving traffic, decrypt the final
message, and recover the key.

Flag format: `BYPASS_CTF{...}`

## The machine (fully documented in `machine.json`)
- Alphabet A–Z (0..25). **10 wheels**, each with a fixed wiring permutation
  (`wiring`, and its inverse `wiring_inverse`) and an **engage set** `engage[w]`
  (a set of window positions).
- The wheels are linked in a rooted tree (`linkage.parent`, `linkage.children`;
  `parent = -1` marks the root).
- Each wheel shows a **window** = its current position 0..25.
- **Encrypting one letter** `x` at the current windows:
  ```
  for w in letter_path:
      x = (wiring[w][(x + window[w]) % 26] - window[w]) % 26
  ```
  Decryption runs `letter_path` in reverse using `wiring_inverse`. Every wheel's
  window affects every output letter.

What the manual no longer tells you: **how the windows change from one keypress to the
next.** That is the whole puzzle. It is fully determined by the state of the machine,
and the surviving traffic is enough to pin it down exactly.

## Files
- `machine.json` — the complete public machine (wiring, inverses, linkage, engage
  sets, letter path).
- `short_records.json` — short calibration traces. Each lists the start windows, a
  few plaintext letters, the ciphertext, and the windows **after each keypress**.
  (The intended way in.)
- `samples.json` — longer messages. Each gives the start windows, plaintext,
  ciphertext, the word lengths, and the windows **only at the end of each word**
  (not per keypress). Use them to confirm and complete your reconstruction: a correct
  mechanism reproduces every ciphertext and every word-end window.
- `final.json` — the target. You get only its **start windows** and **ciphertext**.
- `flag.enc` — AES-256-GCM. The key is
  `SHA256( b"PALIMPSEST-v1|" + FINAL_PLAINTEXT_LETTERS + b"|" + FINAL_END_WINDOWS )`,
  where `FINAL_PLAINTEXT_LETTERS` is the recovered plaintext of the final message
  (A–Z) and `FINAL_END_WINDOWS` are its 10 windows **after the last keypress**,
  written as comma-separated integers. `flag.enc` stores the nonce, ciphertext and
  tag (base64). It leaks nothing on its own.

## Goal
Recover the stepping mechanism → decrypt `final.json` → form the key → open
`flag.enc`. The final message is random code groups, so a partial or almost-right
mechanism gives no readable hint — you need the mechanism exactly right.
