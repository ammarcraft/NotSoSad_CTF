
#include <stdio.h>
#include <stdint.h>
#include <string.h>

#define V 21
static uint32_t adj[V] = {951504,450648,665480,1082566,139267,928064,68651,280845,232100,1447172,41549,1225184,1059328,1055798,1147010,85259,442688,1116983,1639075,262181,424456};
static int cost[V][4] = {{27,116,54,11},{26,104,109,91},{91,24,1,25},{106,55,98,55},{30,39,3,92},{8,11,77,42},{116,53,72,16},{99,14,48,18},{87,5,42,65},{87,57,56,99},{86,23,63,45},{46,11,109,82},{35,115,112,90},{24,28,106,110},{15,69,45,74},{99,48,119,93},{92,119,77,80},{58,6,47,66},{44,87,47,69},{11,113,44,48},{100,24,48,80}};
static int order[V] = {17,11,0,1,2,8,13,15,18,20,3,5,6,7,9,10,16,14,4,12,19};

static int col[V];
static int best_cost = 1000000000;
static int best_col[V];
static int min_rem_lb[V + 1];

// Simple admissible dynamic lower bound: sum of min valid color cost for each unassigned vertex
static void dfs(int depth, int cur) {
    if (cur > best_cost) return;
    if (depth == V) {
        if (cur < best_cost) {
            best_cost = cur;
            memcpy(best_col, col, sizeof(best_col));
        } else if (cur == best_cost) {
            for (int v = 0; v < V; v++) {
                if (col[v] != best_col[v]) {
                    if (col[v] < best_col[v]) memcpy(best_col, col, sizeof(best_col));
                    break;
                }
            }
        }
        return;
    }
    // Dynamic MRV + admissible lower bound
    int best_v = -1, best_avail = 0, best_cnt = 10;
    int lb = cur;
    for (int v = 0; v < V; v++) {
        if (col[v] != -1) continue;
        int forbid = 0;
        uint32_t m = adj[v];
        while (m) {
            int u = __builtin_ctz(m);
            m &= m - 1;
            if (col[u] != -1) forbid |= (1 << col[u]);
        }
        int avail = 15 & ~forbid;
        if (!avail) return;
        int mc = 1000000;
        for (int c = 0; c < 4; c++) if ((avail >> c) & 1) {
            if (cost[v][c] < mc) mc = cost[v][c];
        }
        lb += mc;
        if (lb > best_cost) return;
        int cnt = __builtin_popcount(avail);
        if (cnt < best_cnt || (cnt == best_cnt && adj[v] > adj[best_v])) {
            best_cnt = cnt;
            best_v = v;
            best_avail = avail;
        }
    }
    // Order colors by cost ascending
    int cs[4], nc = 0;
    for (int c = 0; c < 4; c++) if ((best_avail >> c) & 1) cs[nc++] = c;
    for (int i = 1; i < nc; i++) {
        int cc = cs[i], j = i - 1;
        while (j >= 0 && cost[best_v][cs[j]] > cost[best_v][cc]) { cs[j+1] = cs[j]; j--; }
        cs[j+1] = cc;
    }
    for (int i = 0; i < nc; i++) {
        int c = cs[i];
        col[best_v] = c;
        dfs(depth + 1, cur + cost[best_v][c]);
        col[best_v] = -1;
    }
}

int main(void) {
    for (int v = 0; v < V; v++) col[v] = -1;
    dfs(0, 0);
    printf("%d|", best_cost);
    for (int v = 0; v < V; v++) putchar('0' + best_col[v]);
    putchar('\n');
    return 0;
}
