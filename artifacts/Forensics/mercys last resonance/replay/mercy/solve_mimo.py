import wave
import json
import numpy as np

def apply_wiring(x, w_idx):
    a = x[:, 1] if (w_idx & 1) else x[:, 0]
    b = x[:, 0] if (w_idx & 1) else x[:, 1]
    if w_idx & 2: a = -a
    if w_idx & 4: b = -b
    return np.stack([a, b], axis=1)

def main():
    with open('mercy/decoded_payload.bin') as f:
        meta = json.load(f)
    acq = meta['acquisition']
    sync_iq = np.array(acq['sync_iq'], dtype=np.int64)
    
    with wave.open('mercy/Mercys_Last_Resonance.wav', 'rb') as w:
        w.setpos(3292800)
        raw = w.readframes(240 * 8369)
    arr = np.frombuffer(raw, dtype=np.int16).reshape(240, 8369, 2).astype(np.int64)
    
    # Organize by bank b (0..23) and receiver r (0..9)
    M = np.zeros((24, 3, 10, 8), dtype=np.complex128)
    Y = np.zeros((24, 10, 8192), dtype=np.complex128)
    live = np.zeros((24, 10, 8192), dtype=bool)
    seen = set()
    
    for p in range(240):
        seg = arr[p]
        found = None
        for w_idx in range(8):
            wseg = apply_wiring(seg, w_idx)
            for lag in range(32):
                if np.array_equal(wseg[lag:lag+11], sync_iq):
                    found = (w_idx, lag, wseg)
                    break
            if found:
                break
        assert found is not None, f"Sync not found for pass {p}"
        w_idx, lag, wseg = found
        addr = wseg[lag+11:lag+13]
        b = int((addr[0, 0] - 1000) // 73)
        r = int((-700 - addr[0, 1]) // 41)
        assert addr[0, 0] == 1000 + 73*b and addr[0, 1] == -700 - 41*r
        assert addr[1, 0] == -1200 - 13*r and addr[1, 1] == 400 + 31*b
        assert (b, r) not in seen
        seen.add((b, r))
        
        cal = wseg[lag+13:lag+133].reshape(8, 3, 5, 2)
        # Majority/median across 3 replicas for taps 0, 1, 2
        cal_med = np.median(cal[:, :, :3, :], axis=1) # (8, 3, 2)
        for s in range(8):
            for t in range(3):
                M[b, t, r, s] = (cal_med[s, t, 0] + 1j * cal_med[s, t, 1]) / 2500.0
                
        obs = wseg[lag+133:lag+133+8192]
        is_erased = (obs[:, 0] == 32767) & (obs[:, 1] == 32767)
        live[b, r, :] = ~is_erased
        Y[b, r, :] = obs[:, 0] + 1j * obs[:, 1]
        
    assert len(seen) == 240, f"Only saw {len(seen)} passes"
    print("All 240 passes (24 banks x 10 receivers) synced and calibrated!")
    
    S = np.zeros((24, 8, 8192), dtype=np.complex128)
    max_resid = 0.0
    for b in range(24):
        M0, M1, M2 = M[b, 0], M[b, 1], M[b, 2]
        for n in range(8192):
            mask = live[b, :, n]
            assert np.sum(mask) >= 8, f"Fewer than 8 live receivers at b={b}, n={n}"
            rhs = Y[b, mask, n].copy()
            if n >= 1:
                rhs -= M1[mask, :] @ S[b, :, n-1]
            if n >= 2:
                rhs -= M2[mask, :] @ S[b, :, n-2]
            sol, _, _, _ = np.linalg.lstsq(M0[mask, :], rhs, rcond=None)
            sol_int = np.round(sol.real) + 1j * np.round(sol.imag)
            resid = np.max(np.abs(M0[mask, :] @ sol_int - rhs))
            if resid > max_resid:
                max_resid = resid
            S[b, :, n] = sol_int
        if (b + 1) % 6 == 0:
            print(f"  Bank {b} done, max_resid so far = {max_resid:.6e}")
            
    print(f"All 24 banks deconvolved! Overall max_resid = {max_resid:.6e}")
    np.save("mercy/sources.npy", S)

if __name__ == '__main__':
    main()
