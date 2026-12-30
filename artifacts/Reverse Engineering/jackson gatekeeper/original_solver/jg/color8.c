
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#define V 21
static uint32_t adj[V] = {1645968,1974584,843880,1189638,197379,140550,1176580,194305,41147,788632,561385,360961,1705153,459246,196,462276,698449,897210,1223174,202247,266315};
static int cost[V][4] = {{32,23,76,119},{12,13,73,40},{54,47,117,89},{109,41,64,99},{34,11,112,13},{104,112,32,4},{102,10,31,35},{40,70,48,57},{66,90,13,93},{2,7,119,109},{99,46,105,34},{79,23,68,39},{3,76,86,64},{101,18,21,22},{101,113,58,80},{2,117,92,10},{65,77,31,110},{53,16,7,49},{114,79,71,107},{75,84,12,50},{98,13,98,104}};
static int col[V], best_cost = 1000000000, best_col[V];
static void dfs(int depth, int cur) {
    if (cur > best_cost) return;
    if (depth == V) {
        if (cur < best_cost) { best_cost = cur; memcpy(best_col, col, sizeof(best_col)); }
        else if (cur == best_cost) {
            for (int v = 0; v < V; v++) if (col[v] != best_col[v]) {
                if (col[v] < best_col[v]) memcpy(best_col, col, sizeof(best_col));
                break;
            }
        }
        return;
    }
    int best_v = -1, best_avail = 0, best_cnt = 10, lb = cur;
    for (int v = 0; v < V; v++) {
        if (col[v] != -1) continue;
        int forbid = 0; uint32_t m = adj[v];
        while (m) { int u = __builtin_ctz(m); m &= m - 1; if (col[u] != -1) forbid |= (1 << col[u]); }
        int avail = 15 & ~forbid; if (!avail) return;
        int mc = 1000000;
        for (int c = 0; c < 4; c++) if ((avail >> c) & 1) if (cost[v][c] < mc) mc = cost[v][c];
        lb += mc; if (lb > best_cost) return;
        int cnt = __builtin_popcount(avail);
        if (cnt < best_cnt || (cnt == best_cnt && adj[v] > adj[best_v])) {
            best_cnt = cnt; best_v = v; best_avail = avail;
        }
    }
    int cs[4], nc = 0;
    for (int c = 0; c < 4; c++) if ((best_avail >> c) & 1) cs[nc++] = c;
    for (int i = 1; i < nc; i++) {
        int cc = cs[i], j = i - 1;
        while (j >= 0 && cost[best_v][cs[j]] > cost[best_v][cc]) { cs[j+1] = cs[j]; j--; }
        cs[j+1] = cc;
    }
    for (int i = 0; i < nc; i++) {
        int c = cs[i]; col[best_v] = c; dfs(depth + 1, cur + cost[best_v][c]); col[best_v] = -1;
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
