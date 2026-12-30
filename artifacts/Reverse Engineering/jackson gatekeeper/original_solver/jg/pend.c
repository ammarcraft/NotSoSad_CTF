
#include <stdio.h>
#include <stdint.h>

#define T 136
#define NR 31
static int imp[T] = {43,-20,-16,-44,-2,7,29,25,39,13,28,30,-44,3,25,32,10,6,4,-41,5,-39,-41,-24,11,8,14,-27,33,26,12,-33,9,-16,-5,-2,-17,-27,5,26,-14,19,4,36,-11,-45,22,28,10,35,-22,1,-42,19,37,13,-31,5,-35,40,33,28,-30,-32,28,-11,2,-33,14,-21,-13,44,25,3,42,15,-17,11,-43,17,-2,6,-6,-37,23,16,-2,-28,-10,20,14,12,-38,7,33,-41,4,-37,16,39,2,-23,-34,-27,29,41,2,-41,11,41,4,-35,31,-21,-14,21,-18,-1,26,-6,-17,4,-21,-17,28,6,44,-25,27,-41,23,-13,-17,9,26,2};
static int rtick[NR] = {100,124,68,12,24,80,36,32,28,60,20,44,8,72,84,116,56,104,92,112,96,108,48,76,16,64,120,52,128,40,88};
static int rsens[NR] = {90,318,1750,904,-702,-972,538,-1366,-2138,-504,1166,1752,-222,-3846,-748,-1731,-1400,-916,992,-58,1002,4843,326,-398,-4094,1196,1252,272,-644,1788,9641};
static int gains[3] = {2,3,5};

static inline int fdiv(int a, int b) {
    int q = a / b;
    int r = a % b;
    if (r < 0) q--;
    return q;
}

int main(void) {
    int pos[T];
    for (int div = 12; div <= 48; div++) {
        for (int vf = -460; vf <= 460; vf++) {
            int x = -202, v = vf;
            for (int t = T - 1; t >= 0; t--) {
                pos[t] = x;
                x = x - v;
                v = v - imp[t] + fdiv(x, div);
            }
            if (x < -150 || x > 150 || v < -50 || v > 50) continue;
            for (int k = -3; k <= 3; k++) {
                int ok_bounds = 1;
                for (int r = 0; r < NR; r++) {
                    int pt = rtick[r] + k;
                    if (pt < 0 || pt >= T) { ok_bounds = 0; break; }
                }
                if (!ok_bounds) continue;
                for (int gi = 0; gi < 3; gi++) {
                    int g = gains[gi];
                    // Pick first matching bias candidate by checking all diffs
                    for (int r0 = 0; r0 < 7; r0++) {
                        int b = rsens[r0] - g * pos[rtick[r0] + k];
                        if (b < -600 || b > 600) continue;
                        int bad = 0;
                        for (int r = 0; r < NR; r++) {
                            if (g * pos[rtick[r] + k] + b != rsens[r]) {
                                bad++;
                                if (bad > 6) break;
                            }
                        }
                        if (bad == 6) {
                            printf("%d,%d,%d,%d,%d,%d,%d|", x, v, div, vf, k, g, b);
                            int first = 1;
                            for (int r = 0; r < NR; r++) {
                                if (g * pos[rtick[r] + k] + b != rsens[r]) {
                                    if (!first) putchar(',');
                                    printf("%d", rtick[r]);
                                    first = 0;
                                }
                            }
                            putchar('\n');
                            return 0;
                        }
                    }
                }
            }
        }
    }
    return 1;
}
