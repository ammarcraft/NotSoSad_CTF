
#include <stdio.h>
#include <stdint.h>
#define N 22
#define L 11
#define NE 99
#define NQ 5
static int eu[NE] = {0,0,0,0,0,0,0,0,0,0,1,1,1,1,1,1,1,1,1,2,2,2,2,2,2,2,3,3,3,3,3,3,3,3,4,4,4,4,4,4,4,4,4,4,5,5,5,5,6,6,6,6,6,7,7,7,7,7,8,8,8,8,8,8,8,8,9,9,9,9,9,9,10,10,10,11,11,11,11,12,12,12,13,13,14,14,15,15,15,15,16,17,17,18,18,18,19,19,20};
static int ev[NE] = {1,8,9,11,12,13,14,15,17,18,3,5,6,9,10,13,14,15,18,7,8,10,11,12,15,20,5,9,10,11,12,13,16,19,5,7,8,9,12,14,15,17,18,20,8,10,15,21,9,11,14,15,17,9,11,16,18,21,9,10,11,12,14,15,16,18,12,14,15,16,19,20,12,14,15,14,15,17,19,17,18,21,15,17,15,19,17,18,20,21,18,19,20,19,20,21,20,21,21};
static int ew[NE] = {5,69,48,34,40,35,59,38,66,25,61,23,8,1,77,76,33,45,28,50,23,2,56,36,7,37,4,40,13,15,64,15,54,5,61,64,48,52,13,10,58,42,27,42,56,68,33,66,50,14,50,64,52,29,58,30,4,62,53,77,14,48,28,41,33,38,70,45,23,71,57,7,78,55,28,14,33,67,33,3,61,43,29,15,16,76,44,14,22,41,23,75,74,49,15,31,67,40,75};
static uint32_t qm[NQ] = {606472,2215952,17313,68322,2359334};
static int qc[NQ] = {3,2,5,4,2};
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
