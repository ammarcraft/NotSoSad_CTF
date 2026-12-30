
#include <stdio.h>
#include <stdint.h>
#define N 22
#define L 11
#define NE 104
#define NQ 5
static int eu[NE] = {0,0,0,0,0,0,0,0,1,1,1,1,1,1,1,1,2,2,2,2,2,2,2,2,2,3,3,3,3,3,3,3,3,3,3,4,4,4,4,4,4,5,5,5,5,5,5,5,6,6,6,6,7,7,7,7,7,7,7,8,8,8,8,9,9,9,9,9,10,10,10,10,10,10,11,11,11,11,11,11,12,12,12,12,12,12,13,13,13,13,14,14,14,14,14,15,16,16,16,16,16,17,18,18};
static int ev[NE] = {2,5,6,12,15,17,18,20,2,3,5,10,12,16,18,20,4,5,10,11,14,16,17,19,20,5,8,9,10,14,15,17,18,19,21,5,8,11,17,18,21,6,12,14,16,17,18,21,8,12,19,20,8,9,10,14,15,17,20,9,12,18,20,10,12,14,16,21,11,14,16,17,19,20,12,13,15,16,18,20,14,15,16,17,18,21,15,17,18,21,15,17,18,19,21,17,17,18,19,20,21,18,20,21};
static int ew[NE] = {25,71,9,22,62,37,54,2,49,31,49,59,45,24,10,30,51,75,7,5,42,74,12,11,31,65,58,30,16,2,47,43,11,44,53,10,78,33,33,49,72,59,44,50,42,62,63,7,5,11,11,59,23,21,27,47,55,18,26,17,65,48,39,6,72,62,28,72,79,29,57,32,13,57,47,65,53,72,6,75,26,22,41,45,4,68,12,27,68,30,12,49,22,4,42,27,70,21,20,76,29,63,75,43};
static uint32_t qm[NQ] = {2634179,2466572,1116600,1880200,789006};
static int qc[NQ] = {7,3,4,3,3};
static int best_cut = 1000000000;
static uint32_t best_mask = 0;
static void check(uint32_t mask) {
    for (int i = 0; i < NQ; i++) if (__builtin_popcount(mask & qm[i]) != qc[i]) return;
    int cut = 0;
    for (int i = 0; i < NE; i++) if (((mask >> eu[i]) & 1) != ((mask >> ev[i]) & 1)) cut += ew[i];
    if (cut < best_cut) { best_cut = cut; best_mask = mask; }
    else if (cut == best_cut) {
        for (int v = 0; v < N; v++) {
            int a = (mask >> v) & 1, b = (best_mask >> v) & 1;
            if (a != b) { if (a) best_mask = mask; break; }
        }
    }
}
static void gen(int idx, int left, uint32_t mask) {
    if (left == 0) { check(mask); return; }
    if (N - idx < left) return;
    gen(idx + 1, left - 1, mask | (1u << idx));
    if (N - idx - 1 >= left) gen(idx + 1, left, mask);
}
int main(void) {
    gen(1, L - 1, 1u);
    printf("%d %u\n", best_cut, best_mask);
    return 0;
}
