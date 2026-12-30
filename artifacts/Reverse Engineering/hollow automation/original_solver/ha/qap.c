
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>

#define N 11
#define INF 100000000

static int D[N][N];
static int P[N][N];
static int F[N][N];
static int best_cost = INF;
static int best_sol[N];
static int best_count = 0;

static int assign_site[N];
static int used_site[N];
static int inst_order[N];
static long long nodes = 0;

// Sort helper for small arrays (len <= N)
static void sort_asc(int *a, int n) {
    for (int i = 1; i < n; i++) {
        int x = a[i], j = i - 1;
        while (j >= 0 && a[j] > x) { a[j+1] = a[j]; j--; }
        a[j+1] = x;
    }
}
static void sort_desc(int *a, int n) {
    for (int i = 1; i < n; i++) {
        int x = a[i], j = i - 1;
        while (j >= 0 && a[j] < x) { a[j+1] = a[j]; j--; }
        a[j+1] = x;
    }
}

// Hungarian algorithm for k x k min-cost assignment (0-indexed)
static int hungarian(int k, int C[N][N]) {
    if (k == 0) return 0;
    if (k == 1) return C[0][0];
    int u[N+1] = {0}, v[N+1] = {0}, p[N+1] = {0}, way[N+1] = {0};
    for (int i = 1; i <= k; i++) {
        p[0] = i;
        int j0 = 0;
        int minv[N+1];
        int used[N+1] = {0};
        for (int j = 0; j <= k; j++) minv[j] = INF;
        do {
            used[j0] = 1;
            int i0 = p[j0];
            int delta = INF, j1 = 0;
            for (int j = 1; j <= k; j++) {
                if (!used[j]) {
                    int cur = C[i0-1][j-1] - u[i0] - v[j];
                    if (cur < minv[j]) { minv[j] = cur; way[j] = j0; }
                    if (minv[j] < delta) { delta = minv[j]; j1 = j; }
                }
            }
            if (delta >= INF / 2) return INF;
            for (int j = 0; j <= k; j++) {
                if (used[j]) { u[p[j]] += delta; v[j] -= delta; }
                else minv[j] -= delta;
            }
            j0 = j1;
        } while (p[j0] != 0);
        do {
            int j1 = way[j0];
            p[j0] = p[j1];
            j0 = j1;
        } while (j0);
    }
    int ans = -v[0];
    return ans >= INF / 2 ? INF : ans;
}

static int lower_bound(int depth, int cur_cost) {
    int rem = N - depth;
    if (rem == 0) return cur_cost;
    int ui[N], us[N];
    int ni = 0, ns = 0;
    for (int k = depth; k < N; k++) ui[ni++] = inst_order[k];
    for (int s = 0; s < N; s++) if (!used_site[s]) us[ns++] = s;

    // Precompute sorted distance rows (excluding self) among remaining sites
    int d_sorted[N][N];
    for (int b = 0; b < rem; b++) {
        int sb = us[b];
        int cnt = 0;
        for (int b2 = 0; b2 < rem; b2++) {
            if (b2 != b) d_sorted[b][cnt++] = D[sb][us[b2]];
        }
        sort_asc(d_sorted[b], cnt);
    }

    // Build Gilmore-Lawler linear cost matrix L[a][b]
    // Note: pairwise interaction between unassigned (i1, i2) is counted ONCE in total cost,
    // so in GLB each vertex carries 0.5 * sum(F[i1][i2]*D[s1][s2]). To stay exact integer,
    // multiply L by 2 and divide floor at end.
    int L[N][N];
    int base_sum = 0;
    for (int a = 0; a < rem; a++) {
        int ia = ui[a];
        int f_sorted[N];
        int cnt = 0;
        for (int a2 = 0; a2 < rem; a2++) {
            if (a2 != a) f_sorted[cnt++] = F[ia][ui[a2]];
        }
        sort_desc(f_sorted, cnt);
        for (int b = 0; b < rem; b++) {
            int sb = us[b];
            if (P[ia][sb] >= INF) {
                L[a][b] = INF;
                continue;
            }
            int lin = P[ia][sb];
            for (int t = 0; t < depth; t++) {
                int ip = inst_order[t];
                lin += F[ia][ip] * D[sb][assign_site[ip]];
            }
            int pair_lb = 0;
            for (int r = 0; r < cnt; r++) pair_lb += f_sorted[r] * d_sorted[b][r];
            L[a][b] = 2 * lin + pair_lb;
        }
    }
    int h = hungarian(rem, L);
    if (h >= INF) return INF;
    return cur_cost + (h / 2);
}

static void dfs(int depth, int cur_cost) {
    nodes++;
    if (depth == N) {
        if (cur_cost < best_cost) {
            best_cost = cur_cost;
            best_count = 1;
            memcpy(best_sol, assign_site, sizeof(best_sol));
        } else if (cur_cost == best_cost) {
            best_count++;
        }
        return;
    }
    int i = inst_order[depth];
    // Order candidate sites by immediate incremental cost
    int cands[N], ccost[N], nc = 0;
    for (int s = 0; s < N; s++) {
        if (used_site[s] || P[i][s] >= INF) continue;
        int inc = P[i][s];
        for (int t = 0; t < depth; t++) {
            int ip = inst_order[t];
            inc += F[i][ip] * D[s][assign_site[ip]];
        }
        if (cur_cost + inc <= best_cost) {
            cands[nc] = s;
            ccost[nc] = inc;
            nc++;
        }
    }
    // Insertion sort by inc
    for (int a = 1; a < nc; a++) {
        int cs = cands[a], cc = ccost[a], j = a - 1;
        while (j >= 0 && ccost[j] > cc) {
            cands[j+1] = cands[j];
            ccost[j+1] = ccost[j];
            j--;
        }
        cands[j+1] = cs;
        ccost[j+1] = cc;
    }
    for (int a = 0; a < nc; a++) {
        int s = cands[a];
        int ncost = cur_cost + ccost[a];
        if (ncost > best_cost) break;
        assign_site[i] = s;
        used_site[s] = 1;
        int lb = lower_bound(depth + 1, ncost);
        if (lb <= best_cost) {
            dfs(depth + 1, ncost);
        }
        used_site[s] = 0;
        assign_site[i] = -1;
    }
}

int main(void) {
    int d_init[N][N] = {{0,60,69,55,26,40,25,21,83,30,45},{60,0,13,27,34,22,35,39,35,30,23},{69,13,0,14,43,29,44,48,22,39,24},{55,27,14,0,29,15,30,34,28,25,10},{26,34,43,29,0,14,3,5,57,8,19},{40,22,29,15,14,0,15,19,43,10,5},{25,35,44,30,3,15,0,4,58,5,20},{21,39,48,34,5,19,4,0,62,9,24},{83,35,22,28,57,43,58,62,0,53,38},{30,30,39,25,8,10,5,9,53,0,15},{45,23,24,10,19,5,20,24,38,15,0}};
    int p_init[N][N] = {{617,320,699,1000000000,612,1000000000,647,120,252,340,1000000000},{243,482,433,262,405,1000000000,465,660,267,390,1000000000},{1000000000,659,795,795,525,225,545,302,415,1000000000,573},{1000000000,1000000000,170,340,596,650,284,1000000000,83,652,529},{247,296,1000000000,1000000000,108,1000000000,451,58,562,137,1000000000},{572,160,300,514,580,1000000000,1000000000,152,584,335,1000000000},{295,1000000000,676,306,1000000000,99,1000000000,157,176,590,651},{572,415,1000000000,1000000000,59,510,142,1000000000,711,288,171},{735,346,770,1000000000,210,373,152,1000000000,1000000000,1000000000,373},{320,611,1000000000,574,1000000000,124,312,1000000000,1000000000,1000000000,303},{51,1000000000,544,630,323,1000000000,1000000000,161,650,741,746}};
    int f_init[N][N] = {{0,2,5,0,0,0,3,2,1,3,6},{2,0,2,6,1,5,2,0,0,4,6},{5,2,0,3,4,6,6,0,3,1,1},{0,6,3,0,6,0,6,2,2,1,6},{0,1,4,6,0,5,0,3,3,2,5},{0,5,6,0,5,0,4,4,3,1,3},{3,2,6,6,0,4,0,5,4,2,1},{2,0,0,2,3,4,5,0,0,2,3},{1,0,3,2,3,3,4,0,0,0,4},{3,4,1,1,2,1,2,2,0,0,1},{6,6,1,6,5,3,1,3,4,1,0}};
    memcpy(D, d_init, sizeof(D));
    memcpy(P, p_init, sizeof(P));
    memcpy(F, f_init, sizeof(F));

    // Order instruments by interaction sum desc, breaking ties by fewer allowed sites
    int score[N];
    for (int i = 0; i < N; i++) {
        int fs = 0, forb = 0;
        for (int j = 0; j < N; j++) {
            fs += F[i][j];
            if (P[i][j] >= INF) forb++;
        }
        score[i] = fs * 100 + forb * 20;
        inst_order[i] = i;
        assign_site[i] = -1;
        used_site[i] = 0;
    }
    for (int a = 1; a < N; a++) {
        int ii = inst_order[a], sc = score[ii], j = a - 1;
        while (j >= 0 && score[inst_order[j]] < sc) {
            inst_order[j+1] = inst_order[j];
            j--;
        }
        inst_order[j+1] = ii;
    }

    dfs(0, 0);
    printf("cost=%d count=%d nodes=%lld\n", best_cost, best_count, nodes);
    for (int i = 0; i < N; i++) {
        if (i) putchar(',');
        printf("%d", best_sol[i]);
    }
    putchar('\n');
    return 0;
}
