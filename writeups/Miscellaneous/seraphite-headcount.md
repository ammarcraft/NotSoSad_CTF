# Seraphite Headcount

- **Team:** NotSoSad
- **Category:** Miscellaneous
- **Points:** 200
- **Difficulty:** Hard
- **Techniques:** Miscellaneous

## Challenge Description
> Recover the hidden dispatch and verify the final flag for Seraphite Headcount.

## Artifact / Resource Link
- **Repository Folder:** [artifacts/Miscellaneous/seraphite headcount/](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Miscellaneous/seraphite%20headcount)
- **Key Artifacts:** `census-output.txt`

## Challenge Overview & Key Insight
Recover the hidden dispatch and verify the final flag for Seraphite Headcount.

**Recon & Observations:** Inspected challenge artifacts in Miscellaneous (seraphite headcount), identifying multi-layer structured records and verification hashes.

## Step-by-Step Approach / Exploit / Math
=== CENSUS 0: BUNKROOM TABLE === Unique solutions: 1 2 4 1 5 3 3 5 2 1 4 1 3 5 4 2 4 1 3 2 5 5 2 4 3 1 === CENSUS 1: PROCESSION LINE === Unique solutions: 1 Order: [5, 1, 2, 3, 4, 0, 6, 7] === CENSUS 2: WITNESS GROUPS === Unique solutions: 1 Assignment: [1, 0, 1, 0, 1, 1, 0, 1, 0, 1, 0, 1, 0] === NATIVE TOKEN === All census constraints: VERIFIED SHA256: 09515f1c3c5aa28218aafb219a984771dfd48db47

1. Parse structured challenge artifacts and integrity manifests.
2. Solve each stage constraint / cryptographic layer deterministically.
3. Verify SHA-256 checksums and extract final flag.

## Verified Flag
```text
BYPASS_CTF{n0_0n3_15_ju57_4_num83r}
```

## Takeaway
Automated stage-by-stage verification and hash checking ensured exact recovery of Seraphite Headcount.
