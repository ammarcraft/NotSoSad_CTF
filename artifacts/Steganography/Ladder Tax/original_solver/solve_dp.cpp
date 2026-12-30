#include <bits/stdc++.h>
using namespace std;

static const int N = 43;
static const int LR_MAX = 4;
static const int LD_MAX = 6;
static const int T_MAX = 22;
static const int S_MOD = 11;
static const uint64_t INF = ~0ULL;

// Dimensions: [43][43][5][7][23][2][11]
static const size_t S1 = 11;
static const size_t S2 = 2 * S1;
static const size_t S3 = 23 * S2;
static const size_t S4 = 7 * S3;
static const size_t S5 = 5 * S4;
static const size_t S6 = 43 * S5;
static const size_t TOT = 43 * S6;

inline size_t idx(int r, int c, int lr, int ld, int t, int d, int st) {
    return (size_t)r * S6 + (size_t)c * S5 + (size_t)lr * S4 + (size_t)ld * S3 + (size_t)t * S2 + (size_t)d * S1 + (size_t)st;
}

int main() {
    int M[N][N];
    FILE *f = fopen("/mnt/data/GY/Study/MISC/Hackathon/Bypass CTF/ladder_tax/grid.txt", "r");
    if (!f) { perror("grid.txt"); return 1; }
    for (int r = 0; r < N; r++)
        for (int c = 0; c < N; c++)
            if (fscanf(f, "%d", &M[r][c]) != 1) return 2;
    fclose(f);

    int stamp[N][N], base_p[N][N], base_s[N][N];
    for (int r = 0; r < N; r++) {
        for (int c = 0; c < N; c++) {
            int v = M[r][c];
            int prod = (r + 1) * (c + 1);
            stamp[r][c] = (prod ^ v) % 11;
            base_p[r][c] = v % 16;
            base_s[r][c] = ((131 * r + 197 * c + 53 * v) ^ prod) % 997;
        }
    }

    vector<uint64_t> dp(TOT, INF);
    // Pack parent move info in 1 byte:
    // bit 0: prev_dir (0=R, 1=D)
    // bit 1: this_move_is_ladder (0 or 1)
    // bit 2: is_first_move (1 if came from [0,0,0])
    vector<uint8_t> par(TOT, 0);

    // Initialize first move from (0,0)
    auto init_move = [&](int nr, int nc, int lr, int ld, int dir, int lad) {
        if (nr >= N || nc >= N) return;
        uint64_t p = base_p[nr][nc] + (lad ? 4 : 0);
        uint64_t s = base_s[nr][nc];
        uint64_t cost = (p << 32) | s;
        int st = stamp[nr][nc];
        size_t id = idx(nr, nc, lr, ld, 0, dir, st);
        if (cost < dp[id]) {
            dp[id] = cost;
            par[id] = (uint8_t)(4 | (lad << 1) | dir);
        }
    };

    init_move(0, 1, 0, 0, 0, 0);
    init_move(1, 0, 0, 0, 1, 0);
    if (M[0][0] & 16) init_move(0, 3, 1, 0, 0, 1);
    if (M[0][0] & 32) init_move(3, 0, 0, 1, 1, 1);

    for (int r = 0; r < N; r++) {
        for (int c = 0; c < N; c++) {
            if (r == 0 && c == 0) continue;
            int can_lr = (M[r][c] & 16) != 0;
            int can_ld = (M[r][c] & 32) != 0;

            struct Move { int nr, nc, dlr, dld, ndir, lad; };
            Move moves[4];
            int nm = 0;
            if (c + 1 < N) moves[nm++] = {r, c + 1, 0, 0, 0, 0};
            if (r + 1 < N) moves[nm++] = {r + 1, c, 0, 0, 1, 0};
            if (can_lr && c + 3 < N) moves[nm++] = {r, c + 3, 1, 0, 0, 1};
            if (can_ld && r + 3 < N) moves[nm++] = {r + 3, c, 0, 1, 1, 1};
            if (nm == 0) continue;

            for (int lr = 0; lr <= LR_MAX; lr++) {
                for (int ld = 0; ld <= LD_MAX; ld++) {
                    for (int t = 0; t <= T_MAX; t++) {
                        for (int d = 0; d < 2; d++) {
                            size_t base_id = idx(r, c, lr, ld, t, d, 0);
                            for (int st = 0; st < S_MOD; st++) {
                                uint64_t cur = dp[base_id + st];
                                if (cur == INF) continue;
                                for (int mi = 0; mi < nm; mi++) {
                                    const auto &mv = moves[mi];
                                    int nlr = lr + mv.dlr;
                                    int nld = ld + mv.dld;
                                    int nt = t + (mv.ndir != d ? 1 : 0);
                                    if (nlr > LR_MAX || nld > LD_MAX || nt > T_MAX) continue;
                                    int nst = st + stamp[mv.nr][mv.nc];
                                    if (nst >= S_MOD) nst -= S_MOD;
                                    uint64_t add = ((uint64_t)(base_p[mv.nr][mv.nc] + (mv.lad ? 4 : 0)) << 32) | (uint64_t)base_s[mv.nr][mv.nc];
                                    uint64_t ncst = cur + add;
                                    size_t nid = idx(mv.nr, mv.nc, nlr, nld, nt, mv.ndir, nst);
                                    if (ncst < dp[nid]) {
                                        dp[nid] = ncst;
                                        par[nid] = (uint8_t)((mv.lad << 1) | d);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    uint64_t best = INF;
    int best_d = -1;
    for (int d = 0; d < 2; d++) {
        uint64_t val = dp[idx(42, 42, 4, 6, 22, d, 5)];
        if (val < best) { best = val; best_d = d; }
    }
    if (best == INF) {
        fprintf(stderr, "NO SOLUTION FOUND!\n");
        return 3;
    }
    uint32_t bp = (uint32_t)(best >> 32);
    uint32_t bs = (uint32_t)(best & 0xffffffffULL);
    fprintf(stderr, "BEST primary=%u secondary=%u best_d=%d\n", bp, bs, best_d);

    // Count how many optimal solutions exist across best_d=0,1
    fprintf(stderr, "  d=0: %llu (%u, %u)\n", (unsigned long long)dp[idx(42,42,4,6,22,0,5)],
            (uint32_t)(dp[idx(42,42,4,6,22,0,5)]>>32), (uint32_t)(dp[idx(42,42,4,6,22,0,5)]&0xffffffff));
    fprintf(stderr, "  d=1: %llu (%u, %u)\n", (unsigned long long)dp[idx(42,42,4,6,22,1,5)],
            (uint32_t)(dp[idx(42,42,4,6,22,1,5)]>>32), (uint32_t)(dp[idx(42,42,4,6,22,1,5)]&0xffffffff));

    // Reconstruct path
    vector<array<int,3>> path;
    int r = 42, c = 42, lr = 4, ld = 6, t = 22, d = best_d, st = 5;
    while (true) {
        uint8_t info = par[idx(r, c, lr, ld, t, d, st)];
        int pd = info & 1;
        int lad = (info >> 1) & 1;
        int first = (info >> 2) & 1;
        path.push_back({r, c, lad});
        if (first) break;
        int pst = (st - stamp[r][c] + 110) % 11;
        int pt = t - (pd != d ? 1 : 0);
        int pr = r, pc = c, plr = lr, pld = ld;
        if (d == 0) {
            pc -= (lad ? 3 : 1);
            plr -= lad;
        } else {
            pr -= (lad ? 3 : 1);
            pld -= lad;
        }
        r = pr; c = pc; lr = plr; ld = pld; t = pt; d = pd; st = pst;
    }
    path.push_back({0, 0, 0});
    reverse(path.begin(), path.end());

    // Output compact JSON array
    putchar('[');
    for (size_t i = 0; i < path.size(); i++) {
        if (i) putchar(',');
        printf("[%d,%d,%d]", path[i][0], path[i][1], path[i][2]);
    }
    putchar(']');
    putchar('\n');
    return 0;
}
