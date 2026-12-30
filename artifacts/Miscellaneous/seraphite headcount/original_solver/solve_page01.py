import json
import numpy as np
from scipy.spatial import cKDTree
from notebook_lib import decrypt_and_save, PT_DIR

data = json.loads((PT_DIR / "page_01.txt").read_text())
cat = data["evidence"][0]["json"]["stars"]
plate = data["evidence"][1]["json"]

cat_ids = [s[0] for s in cat]
cat_xy = np.array([[s[1], s[2]] for s in cat], dtype=np.float64)
id_to_idx = {sid: i for i, sid in enumerate(cat_ids)}

det_xy = np.array(plate["detected_stars"], dtype=np.float64)
fid_xy = np.array(plate["fiducials"], dtype=np.float64)
cand_ids = plate["possible_fiducial_ids"]
cand_xy = np.array([cat_xy[id_to_idx[sid]] for sid in cand_ids], dtype=np.float64)
smin, smax = plate["scale_bounds"]
tol = plate["matching_tolerance"]

print(f"Catalog: {len(cat_ids)}, Detected: {len(det_xy)}, Fiducials: {len(fid_xy)}, Candidates: {len(cand_ids)}")

# Distance between fiducials 0 and 1
d_f = np.linalg.norm(fid_xy[1] - fid_xy[0])
# Pairwise distance matrix for candidates
diff_c = cand_xy[:, None, :] - cand_xy[None, :, :]
dist_c = np.linalg.norm(diff_c, axis=-1)

cand_tree = cKDTree(cand_xy)
det_tree = cKDTree(det_xy)

best = []
# Compute transform from (p0, p1) -> (f0, f1) using complex numbers:
# z_f = a * z_p + b
zf0 = complex(*fid_xy[0])
zf1 = complex(*fid_xy[1])
dzf = zf1 - zf0

for flip in (False, True):
    c_xy = cand_xy.copy()
    if flip:
        c_xy[:, 1] = -c_xy[:, 1]
    c_z = c_xy[:, 0] + 1j * c_xy[:, 1]
    # Check candidate pairs whose distance gives scale in bounds
    mask = (dist_c > 0)
    scales = np.where(mask, d_f / np.where(mask, dist_c, 1.0), 0.0)
    i_idx, j_idx = np.where((scales >= smin) & (scales <= smax))
    # Map fiducials 0,1 to i,j
    dzc = c_z[j_idx] - c_z[i_idx]
    a = dzf / dzc  # shape (M,)
    b = zf0 - a * c_z[i_idx]
    # Test against fid_xy[2]
    # Wait: faster to check all remaining fiducials via inverse transform into c_xy space!
    # p = (f - b) / a
    for k in range(len(i_idx)):
        ak = a[k]
        bk = b[k]
        # Inverse map fiducials to candidate space
        pf = (fid_xy[:, 0] + 1j * fid_xy[:, 1] - bk) / ak
        pf_xy = np.column_stack([pf.real, pf.imag])
        # Distance tolerance in candidate space is tol / |ak|
        inv_tol = tol / abs(ak)
        dists, idxs = cKDTree(c_xy).query(pf_xy) if False else (None, None)
        # Direct numpy distance for fiducials 2,3,4
        ok = True
        matched_f = [i_idx[k], j_idx[k]]
        for fi in range(2, len(fid_xy)):
            d2 = (c_xy[:, 0] - pf_xy[fi, 0])**2 + (c_xy[:, 1] - pf_xy[fi, 1])**2
            mi = int(np.argmin(d2))
            if d2[mi] > (inv_tol + 0.05)**2:
                ok = False
                break
            matched_f.append(mi)
        if not ok or len(set(matched_f)) != 5:
            continue
        # Refine with Procrustes/similarity LSQ on the 5 fiducials!
        P = c_xy[matched_f]
        Pz = P[:, 0] + 1j * P[:, 1]
        Fz = fid_xy[:, 0] + 1j * fid_xy[:, 1]
        A = np.column_stack([Pz, np.ones(len(Pz))])
        sol, _, _, _ = np.linalg.lstsq(A, Fz, rcond=None)
        ar, br = sol
        scale_r = abs(ar)
        if not (smin <= scale_r <= smax):
            continue
        # Project all catalog stars
        cat_z = cat_xy[:, 0] + (-1j if flip else 1j) * cat_xy[:, 1]
        proj = ar * cat_z + br
        proj_xy = np.column_stack([proj.real, proj.imag])
        dists, det_idx = det_tree.query(proj_xy)
        hits = np.where(dists <= tol)[0]
        # Count unique detected stars matched
        best.append((len(hits), flip, scale_r, ar, br, matched_f, hits, dists[hits], det_idx[hits]))

best.sort(key=lambda x: -x[0])
print(f"Candidate fits passing all 5 fiducials: {len(best)}")
for entry in best[:5]:
    nhits, flip, scale_r, ar, br, matched_f, hits, hdists, hdet = entry
    fids = sorted(cand_ids[m] for m in matched_f)
    print(f"  hits={nhits}, unique_det={len(set(hdet))}, flip={flip}, scale={scale_r:.6f}, max_err={hdists.max():.4f}, fids={fids}")

if best:
    nhits, flip, scale_r, ar, br, matched_f, hits, hdists, hdet = best[0]
    fid_set = set(cand_ids[m] for m in matched_f)
    # Check if any fiducial is also in hits
    hit_ids = [cat_ids[i] for i in hits]
    print("Overlap between hits and fids:", fid_set.intersection(hit_ids))
    # Refine LSQ on all hits + fids!
    all_cat_idx = list(hits) + [id_to_idx[cand_ids[m]] for m in matched_f]
    all_det_xy = np.vstack([det_xy[hdet], fid_xy])
    P = cat_xy[all_cat_idx].copy()
    if flip:
        P[:, 1] = -P[:, 1]
    Pz = P[:, 0] + 1j * P[:, 1]
    Fz = all_det_xy[:, 0] + 1j * all_det_xy[:, 1]
    A = np.column_stack([Pz, np.ones(len(Pz))])
    sol, _, _, _ = np.linalg.lstsq(A, Fz, rcond=None)
    ar, br = sol
    scale_r = abs(ar)
    rot_deg = np.degrees(np.angle(ar))
    print(f"Refined: flip={flip}, scale={scale_r:.8f}, rot={rot_deg:.6f} deg, tx={br.real:.4f}, ty={br.imag:.4f}")
    # Re-query all catalog stars
    cat_z = cat_xy[:, 0] + (-1j if flip else 1j) * cat_xy[:, 1]
    proj = ar * cat_z + br
    proj_xy = np.column_stack([proj.real, proj.imag])
    dists, det_idx = det_tree.query(proj_xy)
    final_hits = np.where(dists <= tol)[0]
    # Also check near-misses between tol and tol+10
    near = np.where((dists > tol) & (dists <= tol + 10))[0]
    print(f"Final hits (<= {tol}): {len(final_hits)}, unique det: {len(set(det_idx[final_hits]))}")
    print(f"Max err of hits: {dists[final_hits].max():.4f}")
    if len(near):
        print(f"Near misses ({tol}..{tol+10}): {[(cat_ids[i], round(float(dists[i]), 3)) for i in near[:10]]}")
    # Verify fiducial errors
    Pf = cat_xy[[id_to_idx[cand_ids[m]] for m in matched_f]].copy()
    if flip:
        Pf[:, 1] = -Pf[:, 1]
    Pfz = ar * (Pf[:, 0] + 1j * Pf[:, 1]) + br
    ferrs = np.abs(Pfz - (fid_xy[:, 0] + 1j * fid_xy[:, 1]))
    print(f"Fiducial errors: {[round(float(e), 4) for e in ferrs]}")

    # Check if there's any duplicate det_idx
    from collections import Counter
    dc = Counter(det_idx[final_hits])
    dups = {k: v for k, v in dc.items() if v > 1}
    print("Duplicate det_idx:", dups)

    star_ids = sorted(cat_ids[i] for i in final_hits)
    fid_ids = sorted(fid_set)
    # Remove any fiducial from star_ids? Let's check first!
    assert len(star_ids) == 42 and len(fid_ids) == 5, f"counts: {len(star_ids)}, {len(fid_ids)}"
    answer = ",".join(star_ids) + "|" + ",".join(fid_ids)
    print("\nANSWER:", answer)
    text, sha = decrypt_and_save(2, answer)
    print(f"\nPAGE 2 DECRYPT OK! sha={sha}")
    print(text)
