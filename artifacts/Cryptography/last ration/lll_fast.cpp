#include <algorithm>
#include <cmath>
#include <cstdint>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <string>
#include <vector>

using i128 = __int128_t;
using f128 = __float128;

std::string i128_to_str(i128 x) {
    if (x == 0) return "0";
    bool neg = x < 0;
    if (neg) x = -x;
    std::string s;
    while (x > 0) {
        s.push_back('0' + (int)(x % 10));
        x /= 10;
    }
    if (neg) s.push_back('-');
    std::reverse(s.begin(), s.end());
    return s;
}

i128 str_to_i128(const std::string& s) {
    size_t i = 0;
    bool neg = false;
    if (s[i] == '-') { neg = true; i++; }
    i128 x = 0;
    for (; i < s.size(); i++) x = x * 10 + (s[i] - '0');
    return neg ? -x : x;
}

static inline f128 f128_abs(f128 x) { return x < 0 ? -x : x; }

static inline i128 f128_round_i128(f128 x) {
    if (x >= 0) return (i128)(x + (f128)0.5);
    return -(i128)(-x + (f128)0.5);
}

static inline double f128_to_d(f128 x) { return (double)x; }

// Dot product of two i128 vectors computed in f128 (113-bit mantissa)
static inline f128 dot_f128(const std::vector<i128>& a, const std::vector<i128>& b, int n) {
    f128 s = 0;
    for (int c = 0; c < n; c++) {
        s += (f128)a[c] * (f128)b[c];
    }
    return s;
}

// Fast double dot product for checking norms when small
static inline double dot_d(const std::vector<i128>& a, const std::vector<i128>& b, int n) {
    double s = 0;
    for (int c = 0; c < n; c++) {
        s += (double)a[c] * (double)b[c];
    }
    return s;
}

int main(int argc, char** argv) {
    std::string in_path = argc > 1 ? argv[1] : "lattice.txt";
    std::string out_basis = argc > 2 ? argv[2] : "reduced.txt";
    std::string out_sol = argc > 3 ? argv[3] : "solution.txt";
    std::string mode = argc > 4 ? argv[4] : "lll"; // "lll" or "deep"
    int deep_limit = argc > 5 ? std::stoi(argv[5]) : 25;
    double delta_d = argc > 6 ? std::stod(argv[6]) : 0.99;

    std::ifstream fin(in_path);
    if (!fin) { std::cerr << "Failed to open " << in_path << "\n"; return 1; }
    int n;
    fin >> n;
    std::vector<std::vector<i128>> B(n, std::vector<i128>(n));
    for (int i = 0; i < n; i++)
        for (int j = 0; j < n; j++) {
            std::string tok;
            fin >> tok;
            B[i][j] = str_to_i128(tok);
        }
    fin.close();

    // Optional: if mode == "lll", put diagonal Q rows (152..229) FIRST for faster initial reduction
    if (mode == "lll" && n == 231) {
        std::vector<std::vector<i128>> B2;
        B2.reserve(n);
        for (int i = 152; i < 230; i++) B2.push_back(std::move(B[i]));
        for (int i = 0; i < 152; i++) B2.push_back(std::move(B[i]));
        B2.push_back(std::move(B[230]));
        B = std::move(B2);
        std::cout << "Reordered Q rows first.\n";
    }

    const i128 W_T = 302694;
    const f128 delta = (f128)delta_d;

    // GSO via Cholesky on Gram matrix G (or direct dot products)
    std::vector<std::vector<f128>> mu(n, std::vector<f128>(n, 0));
    std::vector<f128> B2(n, 0);
    // Keep G[i][j] for 0 <= j <= i? No, direct dot_f128 on row k is O(k*n) once per new k,
    // and LLL swap updates mu in O(n) with NO dot products!
    // We also track max_size_reduce_ops and periodically refresh GSO row k for stability.
    std::vector<std::vector<f128>> r(n, std::vector<f128>(n, 0)); // r[i][j] = <b_i, b*_j>

    auto gso_row = [&](int i) {
        for (int j = 0; j < i; j++) {
            f128 s = dot_f128(B[i], B[j], n);
            for (int l = 0; l < j; l++) {
                s -= mu[j][l] * r[i][l];
            }
            r[i][j] = s;
            mu[i][j] = (B2[j] == 0) ? (f128)0 : (s / B2[j]);
        }
        f128 s = dot_f128(B[i], B[i], n);
        for (int l = 0; l < i; l++) {
            s -= mu[i][l] * r[i][l];
        }
        B2[i] = s;
    };

    auto check_solution = [&](int i) -> bool {
        i128 t = B[i][n - 1];
        if (t != W_T && t != -W_T) return false;
        bool ok = true;
        for (int j = 0; j < 128; j++) {
            if (B[i][j] % 4096 != 0) { ok = false; break; }
            i128 v = B[i][j] / 4096;
            if (v < -128 || v > 128) { ok = false; break; }
        }
        if (ok) {
            double norm = std::sqrt(dot_d(B[i], B[i], n));
            std::cout << "EXACT SOLUTION FOUND at row " << i << " norm=" << std::fixed << std::setprecision(1) << norm << "!\n" << std::flush;
            std::ofstream fout(out_sol);
            i128 sign = (t == W_T) ? 1 : -1;
            for (int c = 0; c < n; c++) {
                if (c) fout << " ";
                fout << i128_to_str(sign * B[i][c]);
            }
            fout << "\n";
            fout.close();
            return true;
        }
        return false;
    };

    auto save_basis = [&]() {
        std::ofstream fout(out_basis);
        fout << n << "\n";
        for (int i = 0; i < n; i++) {
            for (int c = 0; c < n; c++) {
                if (c) fout << " ";
                fout << i128_to_str(B[i][c]);
            }
            fout << "\n";
        }
        fout.close();
    };

    auto size_reduce_row = [&](int k) {
        for (int pass = 0; pass < 3; pass++) {
            bool changed = false;
            for (int j = k - 1; j >= 0; j--) {
                f128 m = mu[k][j];
                if (f128_abs(m) > (f128)0.501) {
                    i128 q = f128_round_i128(m);
                    if (q != 0) {
                        for (int c = 0; c < n; c++) B[k][c] -= q * B[j][c];
                        f128 qf = (f128)q;
                        mu[k][j] -= qf;
                        r[k][j] -= qf * B2[j];
                        for (int l = 0; l < j; l++) {
                            mu[k][l] -= qf * mu[j][l];
                            r[k][l] -= qf * r[j][l];
                        }
                        changed = true;
                    }
                }
            }
            if (!changed) break;
            gso_row(k);
        }
    };

    // O(n) swap of adjacent rows k-1 and k, updating mu, r, B2 for all i <= gso_done
    int gso_done = 0;
    auto swap_rows = [&](int k) {
        std::swap(B[k], B[k - 1]);
        f128 mu_kk1 = mu[k][k - 1];
        f128 b2_k1 = B2[k - 1];
        f128 b2_k = B2[k];
        f128 B_new = b2_k + mu_kk1 * mu_kk1 * b2_k1;
        if (B_new == 0) {
            gso_row(k - 1);
            gso_row(k);
            return;
        }
        f128 mu_new = mu_kk1 * b2_k1 / B_new;
        B2[k] = b2_k1 * b2_k / B_new;
        B2[k - 1] = B_new;
        mu[k][k - 1] = mu_new;
        r[k][k - 1] = mu_new * B_new;
        for (int j = 0; j < k - 1; j++) {
            std::swap(mu[k][j], mu[k - 1][j]);
            std::swap(r[k][j], r[k - 1][j]);
        }
        for (int i = k + 1; i < gso_done; i++) {
            f128 t1 = mu[i][k - 1];
            f128 t2 = mu[i][k];
            mu[i][k - 1] = t2 + mu_new * (t1 - mu_kk1 * t2);
            mu[i][k] = t1 - mu_kk1 * t2;
            r[i][k - 1] = mu[i][k - 1] * B2[k - 1];
            r[i][k] = mu[i][k] * B2[k];
        }
    };

    auto deep_insert = [&](int k, int best_i) {
        auto tmp = std::move(B[k]);
        for (int i = k; i > best_i; i--) B[i] = std::move(B[i - 1]);
        B[best_i] = std::move(tmp);
        // Recompute GSO from best_i..k lazily (invalidate gso_done = best_i)
        gso_done = std::min(gso_done, best_i);
    };

    std::cout << "Starting mode=" << mode << " n=" << n << " delta=" << delta_d << "\n" << std::flush;

    gso_row(0);
    gso_done = 1;
    int k = 1;
    int max_k = 1;
    long long swaps = 0;

    while (k < n) {
        while (gso_done <= k) {
            gso_row(gso_done);
            gso_done++;
        }
        size_reduce_row(k);
        if (B2[k] <= (f128)0) {
            std::cerr << "WARNING: B2[" << k << "] <= 0, recomputing GSO from 0\n";
            for (int i = 0; i <= k; i++) gso_row(i);
            if (B2[k] <= (f128)0) {
                std::cerr << "Zero/dependent vector at k=" << k << "\n";
                k++;
                continue;
            }
        }
        if (mode == "deep") {
            f128 C = dot_f128(B[k], B[k], n);
            int best_i = -1;
            int min_i = (deep_limit > 0) ? std::max(0, k - deep_limit) : 0;
            for (int i = 0; i < k; i++) {
                if (i >= min_i && delta * B2[i] > C) {
                    best_i = i;
                    break;
                }
                C -= mu[k][i] * mu[k][i] * B2[i];
            }
            if (best_i != -1) {
                deep_insert(k, best_i);
                swaps++;
                if (swaps % 1000 == 0) {
                    double b0 = std::sqrt(f128_to_d(B2[0]));
                    std::cout << "Deep swaps=" << swaps << " k=" << k << " max_k=" << max_k
                              << " b0*=" << std::fixed << std::setprecision(1) << b0 << "\n" << std::flush;
                }
                if (best_i == 0 && check_solution(0)) return 0;
                k = std::max(best_i, 1);
                continue;
            }
        } else {
            if (B2[k] < (delta - mu[k][k - 1] * mu[k][k - 1]) * B2[k - 1]) {
                swap_rows(k);
                swaps++;
                if (swaps % 5000 == 0) {
                    double b0 = std::sqrt(f128_to_d(B2[0]));
                    std::cout << "LLL swaps=" << swaps << " k=" << k << " max_k=" << max_k
                              << " b0*=" << std::fixed << std::setprecision(1) << b0 << "\n" << std::flush;
                }
                if (k == 1 && check_solution(0)) return 0;
                k = std::max(k - 1, 1);
                continue;
            }
        }
        k++;
        if (k > max_k) {
            max_k = k;
            if (max_k % 20 == 0 || max_k == n) {
                double b0 = std::sqrt(f128_to_d(B2[0]));
                std::cout << "Progress max_k=" << max_k << "/" << n << " swaps=" << swaps
                          << " b0*=" << std::fixed << std::setprecision(1) << b0 << "\n" << std::flush;
            }
        }
    }

    std::cout << "Reduction finished! swaps=" << swaps << "\n" << std::flush;
    save_basis();
    std::cout << "Saved reduced basis to " << out_basis << "\n" << std::flush;

    for (int i = 0; i < n; i++) {
        if (check_solution(i)) return 0;
    }

    std::vector<std::pair<double, int>> norms;
    for (int i = 0; i < n; i++) {
        norms.push_back({std::sqrt(dot_d(B[i], B[i], n)), i});
    }
    std::sort(norms.begin(), norms.end());
    std::cout << "Top 10 shortest vectors:\n";
    for (int idx = 0; idx < std::min(10, n); idx++) {
        int row = norms[idx].second;
        std::cout << "  #" << idx << " row=" << row
                  << " norm=" << std::fixed << std::setprecision(1) << norms[idx].first
                  << " t=" << i128_to_str(B[row][n - 1]) << "\n";
    }
    return 0;
}
