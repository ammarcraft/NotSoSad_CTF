import math
from collections import Counter
from itertools import permutations, product
import numpy as np

def solve_cold_constellation(js):
    by_name = {x["name"]: x["json"] for x in js}
    stars = by_name["catalog.json"]["stars"]
    plate = by_name["plate.json"]
    fids = plate["fiducials"]
    pfid_ids = set(plate["possible_fiducial_ids"])
    det = np.array(plate["detected_stars"], dtype=np.float64)
    s_lo, s_hi = plate["scale_bounds"]
    tol = plate["matching_tolerance"]
    req_stars = plate["genuine_stars"]
    
    star_ids = [s[0] for s in stars]
    cat_xy = np.array([[s[1], s[2]] for s in stars], dtype=np.float64)
    pfids = [(s[0], s[1], s[2]) for s in stars if s[0] in pfid_ids]
    pfid_xy = np.array([[s[1], s[2]] for s in pfids], dtype=np.float64)
    pfid_names = [s[0] for s in pfids]
    
    f0x, f0y = fids[0]
    f1x, f1y = fids[1]
    dfx, dfy = f1x - f0x, f1y - f0y
    df_sq = dfx * dfx + dfy * dfy
    fids_arr = np.array(fids, dtype=np.float64)
    
    # Precompute pairwise distances among candidate fiducials for fast pruning
    pfid_dists = np.linalg.norm(pfid_xy[:, None, :] - pfid_xy[None, :, :], axis=2)
    f01_dist = math.hypot(dfx, dfy)
    
    def fit_sim(cx0, cy0, cx1, cy1):
        dcx, dcy = cx1 - cx0, cy1 - cy0
        den = dcx * dcx + dcy * dcy
        if den < 1e-6:
            return None
        # complex division (dfx + i*dfy) / (dcx + i*dcy)
        a = (dfx * dcx + dfy * dcy) / den
        b = (dfy * dcx - dfx * dcy) / den
        tx = f0x - (a * cx0 - b * cy0)
        ty = f0y - (b * cx0 + a * cy0)
        return a, b, tx, ty
    
    for flip in (False, True):
        sign_y = -1.0 if flip else 1.0
        for i in range(len(pfids)):
            _, x0, y0 = pfids[i]
            for j in range(len(pfids)):
                if i == j:
                    continue
                d_cat = pfid_dists[i, j]
                if d_cat < 1e-6:
                    continue
                sc = f01_dist / d_cat
                if not (s_lo - 0.05 <= sc <= s_hi + 0.05):
                    continue
                _, x1, y1 = pfids[j]
                res = fit_sim(x0, sign_y * y0, x1, sign_y * y1)
                if res is None:
                    continue
                a, b, tx, ty = res
                # Check all 5 fiducials match distinct candidate stars within tol
                # Transform pfid_xy
                px = pfid_xy[:, 0]
                py = sign_y * pfid_xy[:, 1]
                mx = a * px - b * py + tx
                my = b * px + a * py + ty
                mapped_p = np.column_stack([mx, my])
                # For each fiducial k, check nearest mapped_p
                dmat = np.linalg.norm(fids_arr[:, None, :] - mapped_p[None, :, :], axis=2)
                nearest = np.argmin(dmat, axis=1)
                if not np.all(dmat[np.arange(len(fids)), nearest] <= tol + 5.0):
                    continue
                if len(set(nearest.tolist())) != len(fids):
                    continue
                # Refine transform on the 5 fiducials via least squares first!
                fcat = pfid_xy[nearest].copy()
                fcat[:, 1] *= sign_y
                M_f = np.zeros((len(fids) * 2, 4), dtype=np.float64)
                rhs_f = np.zeros(len(fids) * 2, dtype=np.float64)
                M_f[0::2, 0] = fcat[:, 0]
                M_f[0::2, 1] = -fcat[:, 1]
                M_f[0::2, 2] = 1.0
                rhs_f[0::2] = fids_arr[:, 0]
                M_f[1::2, 0] = fcat[:, 1]
                M_f[1::2, 1] = fcat[:, 0]
                M_f[1::2, 3] = 1.0
                rhs_f[1::2] = fids_arr[:, 1]
                a, b, tx, ty = np.linalg.lstsq(M_f, rhs_f, rcond=None)[0]
                sc_f = math.hypot(a, b)
                if not (s_lo - 0.02 <= sc_f <= s_hi + 0.02):
                    continue
                # Re-check 5 fiducials with refined fit
                mx = a * px - b * py + tx
                my = b * px + a * py + ty
                mp_r = np.column_stack([mx, my])
                dm_r = np.linalg.norm(fids_arr[:, None, :] - mp_r[None, :, :], axis=2)
                near_r = np.argmin(dm_r, axis=1)
                if not np.all(dm_r[np.arange(len(fids)), near_r] <= tol + 1.0):
                    continue
                nearest = near_r
                # Transform full catalog and match to detected_stars
                cx = cat_xy[:, 0]
                cy = sign_y * cat_xy[:, 1]
                all_m = np.column_stack([a * cx - b * cy + tx, b * cx + a * cy + ty])
                d2 = np.sum((all_m[:, None, :] - det[None, :, :]) ** 2, axis=2)
                min_d = np.sqrt(d2.min(axis=1))
                matched_idx = np.where(min_d <= tol + 1e-6)[0]
                if len(matched_idx) == req_stars:
                    fid_ids = sorted(pfid_names[k] for k in nearest)
                    s_ids = sorted(star_ids[k] for k in matched_idx)
                    return ",".join(s_ids) + "|" + ",".join(fid_ids)
                # Sometimes slight error on 2-point fit causes 41 or 43; refine with least squares
                if req_stars - 6 <= len(matched_idx) <= req_stars + 6:
                    # Collect pairs (cat_pt, det_pt)
                    det_idx = d2[matched_idx].argmin(axis=1)
                    # Also include fiducials
                    cat_pts = np.vstack([pfid_xy[nearest], cat_xy[matched_idx]])
                    cat_pts[:, 1] *= sign_y
                    det_pts = np.vstack([fids_arr, det[det_idx]])
                    # Solve linear least squares for a, b, tx, ty
                    M_ls = np.zeros((len(cat_pts) * 2, 4), dtype=np.float64)
                    rhs = np.zeros(len(cat_pts) * 2, dtype=np.float64)
                    M_ls[0::2, 0] = cat_pts[:, 0]
                    M_ls[0::2, 1] = -cat_pts[:, 1]
                    M_ls[0::2, 2] = 1.0
                    rhs[0::2] = det_pts[:, 0]
                    M_ls[1::2, 0] = cat_pts[:, 1]
                    M_ls[1::2, 1] = cat_pts[:, 0]
                    M_ls[1::2, 3] = 1.0
                    rhs[1::2] = det_pts[:, 1]
                    a2, b2, tx2, ty2 = np.linalg.lstsq(M_ls, rhs, rcond=None)[0]
                    sc2 = math.hypot(a2, b2)
                    if not (s_lo <= sc2 <= s_hi):
                        continue
                    all_m2 = np.column_stack([a2 * cx - b2 * cy + tx2, b2 * cx + a2 * cy + ty2])
                    d2_2 = np.sum((all_m2[:, None, :] - det[None, :, :]) ** 2, axis=2)
                    min_d2 = np.sqrt(d2_2.min(axis=1))
                    m2 = np.where(min_d2 <= tol)[0]
                    if len(m2) == req_stars:
                        # Re-check fiducials
                        mp2 = np.column_stack([a2 * px - b2 * py + tx2, b2 * px + a2 * py + ty2])
                        dm2 = np.linalg.norm(fids_arr[:, None, :] - mp2[None, :, :], axis=2)
                        near2 = np.argmin(dm2, axis=1)
                        if np.all(dm2[np.arange(len(fids)), near2] <= tol) and len(set(near2.tolist())) == len(fids):
                            fid_ids = sorted(pfid_names[k] for k in near2)
                            s_ids = sorted(star_ids[k] for k in m2)
                            return ",".join(s_ids) + "|" + ",".join(fid_ids)
    raise ValueError("Cold Constellation not solved")

def solve_anonymous_scans(j):
    gpts = np.array(j["global"], dtype=np.int64)
    req = j["matching_points"]
    sp3 = [(perm, signs) for perm in permutations(range(3)) for signs in product((1, -1), repeat=3)]
    
    parts = []
    for sc in sorted(j["scans"], key=lambda s: s["id"]):
        lpts = np.array(sc["points"], dtype=np.int64)
        best = None
        for perm, signs in sp3:
            rot = np.column_stack([signs[k] * lpts[:, perm[k]] for k in range(3)])
            # Pairwise diffs: gpts[:, None, :] - rot[None, :, :]
            diffs = (gpts[:, None, :] - rot[None, :, :]).reshape(-1, 3)
            # Find most common row via np.unique
            u, counts = np.unique(diffs, axis=0, return_counts=True)
            bi = int(np.argmax(counts))
            cnt = int(counts[bi])
            if best is None or cnt > best[0]:
                best = (cnt, perm, signs, u[bi].tolist())
                if cnt == req:
                    break
        assert best is not None and best[0] == req, f"{sc['id']}: best={best}"
        _, perm, signs, t = best
        vals = list(perm) + list(signs) + t
        parts.append(f"{sc['id']}:" + ",".join(map(str, vals)))
    return ";".join(parts)
