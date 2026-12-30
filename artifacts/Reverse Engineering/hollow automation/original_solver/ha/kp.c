
#include <stdio.h>
#include <stdint.h>
#include <string.h>

#define N 24
static int c0[N] = {8,9,16,3,10,17,13,11,8,18,18,3,4,11,8,12,14,18,13,11,12,18,13,4};
static int c1[N] = {14,13,9,18,5,9,11,10,4,5,10,9,4,4,10,14,11,11,7,10,19,13,5,18};
static int c2[N] = {12,16,18,16,15,9,10,9,15,11,5,9,16,18,11,15,7,17,12,15,14,17,3,19};
static int val[N] = {159,138,16,55,143,144,178,154,39,102,190,101,124,90,82,126,20,137,62,50,66,112,93,126};
static int B0 = 94, B1 = 89, B2 = 105;

static int suff_val[N+1];
static int best_val = -1;
static uint32_t best_mask = 0;

static void dfs(int i, int s0, int s1, int s2, int v, uint32_t mask) {
    if (v + suff_val[i] < best_val) return;
    if (i == N) {
        if (v > best_val) {
            best_val = v;
            best_mask = mask;
        } else if (v == best_val) {
            // Lexicographically smaller sorted selected-ID list:
            // Compare lowest differing set bit? Actually compare bit-by-bit in ascending order of ID
            // Wait: if one is a prefix of the other, shorter is smaller.
            int p = 0, q = 0;
            while (p < N && q < N) {
                while (p < N && !((mask >> p) & 1)) p++;
                while (q < N && !((best_mask >> q) & 1)) q++;
                if (p == N || q == N) {
                    if (p == N && q < N) best_mask = mask;
                    break;
                }
                if (p != q) {
                    if (p < q) best_mask = mask;
                    break;
                }
                p++; q++;
            }
        }
        return;
    }
    // Include i if fits
    if (s0 + c0[i] <= B0 && s1 + c1[i] <= B1 && s2 + c2[i] <= B2) {
        dfs(i + 1, s0 + c0[i], s1 + c1[i], s2 + c2[i], v + val[i], mask | (1u << i));
    }
    // Exclude i
    dfs(i + 1, s0, s1, s2, v, mask);
}

int main(void) {
    suff_val[N] = 0;
    for (int i = N - 1; i >= 0; i--) suff_val[i] = suff_val[i+1] + val[i];
    dfs(0, 0, 0, 0, 0, 0);
    printf("%d %u\n", best_val, best_mask);
    return 0;
}
