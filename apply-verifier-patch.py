#!/usr/bin/env python3
# Insert the PoC public-key validity check `poc_mlkem512_check_s` into a wolfCrypt 5.9.4 source tree.
#
#   python3 apply-verifier-patch.py <wolfssl-source-tree>
#
# Adds one exported function to wolfcrypt/src/wc_mlkem_poly.c (where the static NTT/matrix/reduce
# helpers live) and its prototype to wolfssl/wolfcrypt/wc_mlkem.h. String-anchored and idempotent,
# matching the patch style already used by ../setup and host-validation/run.sh. The attacker firmware
# links a tree carrying this patch and calls the function to verify a recovered secret s against the
# public key (e = t - A*s, every coefficient in [-eta1, eta1]); unmodified wolfCrypt is unaffected
# (the function is additive). The victim's M3 tree does NOT get this patch.
import sys, os

VERIFIER = r'''
/* --- PoC: public-key validity check for a recovered normal-domain secret s ---------------------
 * Returns 1 iff s_normal (= s[0]||s[1], 512 coefficients, NORMAL domain) is the secret for the
 * encoded ML-KEM-512 public key pk (800 bytes), else 0. It recomputes e = t - A*s exactly as keygen
 * forms t_hat = BarrettRed(MontRed(A_hat o s_hat) + e_hat), then InvNTTs the residual to the normal
 * domain and checks every coefficient lies in [-eta1, eta1] = [-3, 3] (the CBD bound the true error
 * satisfies). A wrong s makes A*(s_true - s) pseudo-random, so e spreads over [0,q) and it returns 0.
 * Additive/host-and-attacker only; the shipped victim links unmodified wolfCrypt. */
#if defined(WOLFSSL_MLKEM_MAKEKEY_SMALL_MEM) || \
    defined(WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM)
int poc_mlkem512_check_s(const sword16* s_normal, const unsigned char* pk)
{
    const int k = 2;
    sword16 shat[2 * MLKEM_N];
    sword16 that[2 * MLKEM_N];
    sword16 arow[2 * MLKEM_N];
    sword16 w[MLKEM_N];
    byte    rho[WC_ML_KEM_SYM_SZ];
    wc_Shake prf;
    int i, j, valid = 1;

    /* decode pk: t_hat (k*384 bytes, 12-bit packed) then rho (32 bytes) */
    mlkem_from_bytes(that, pk, k);
    XMEMCPY(rho, pk + k * WC_ML_KEM_POLY_SIZE, WC_ML_KEM_SYM_SZ);

    /* s_hat = NTT(s) */
    XMEMCPY(shat, s_normal, sizeof(shat));
    for (i = 0; i < k; i++) {
        mlkem_ntt(shat + i * MLKEM_N);
    }

    mlkem_prf_init(&prf);
    for (i = 0; (i < k) && valid; i++) {
        /* A row i (not transposed, keygen convention); w = A_i o s_hat */
        if (mlkem_gen_matrix_i(&prf, arow, k, rho, i, 0) != 0) {
            valid = 0;
            break;
        }
        mlkem_pointwise_acc_mont(w, arow, shat, (unsigned int)k);
        for (j = 0; j < MLKEM_N; j++) {
            sword32 n = w[j] * (sword32)MLKEM_F;
            w[j] = MLKEM_MONT_RED(n);                 /* -> plain-NTT (A_i . s) */
        }
        /* e_hat_i = t_hat_i - (A_i . s)  (plain NTT) */
        for (j = 0; j < MLKEM_N; j++) {
            sword16 d = (sword16)(that[i * MLKEM_N + j] - w[j]);
            w[j] = MLKEM_BARRETT_RED(d);
        }
        /* convert to basemul form (x R^-1) then InvNTT -> normal e_i */
        for (j = 0; j < MLKEM_N; j++) {
            w[j] = MLKEM_MONT_RED((sword32)w[j]);
        }
        mlkem_invntt(w);
        /* every error coefficient must be within [-3, 3] */
        for (j = 0; j < MLKEM_N; j++) {
            int v = w[j] % MLKEM_Q;
            if (v < 0) {
                v += MLKEM_Q;
            }
            if (v > MLKEM_Q / 2) {
                v -= MLKEM_Q;
            }
            if ((v > 3) || (v < -3)) {
                valid = 0;
                break;
            }
        }
    }
    mlkem_prf_free(&prf);
    return valid;
}
#endif /* *_SMALL_MEM */

'''

PROTO = ("int mlkem_check_reduced(const sword16* p, int k);\n"
         "/* PoC: 1 iff normal-domain s_normal (512) is the secret for encoded pk (800 B). */\n"
         "int poc_mlkem512_check_s(const sword16* s_normal, const unsigned char* pk);\n")


def patch(path, anchor, replacement, token):
    s = open(path).read()
    if token in s:
        print("  %s: already patched, skipping" % os.path.basename(path))
        return
    assert s.count(anchor) == 1, "%s: anchor count %d (expected 1)" % (path, s.count(anchor))
    open(path, "w").write(s.replace(anchor, replacement, 1))
    print("  %s: patched" % os.path.basename(path))


def main():
    src = sys.argv[1]
    poly = os.path.join(src, "wolfcrypt/src/wc_mlkem_poly.c")
    hdr = os.path.join(src, "wolfssl/wolfcrypt/wc_mlkem.h")
    endif = "#endif /* WOLFSSL_HAVE_MLKEM */"
    patch(poly, endif, VERIFIER + endif, "poc_mlkem512_check_s")
    patch(hdr, "int mlkem_check_reduced(const sword16* p, int k);\n", PROTO, "poc_mlkem512_check_s")
    print("verifier patch applied")


if __name__ == "__main__":
    main()
