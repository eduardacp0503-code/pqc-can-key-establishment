/* sizes_check.c — confere em tempo de compilação os tamanhos usados em main.c contra o pqm4.
 * Compilado duas vezes pelo build.ps1: com -DCHECK_KEM (include do api.h do KEM) e -DCHECK_DSA. */
#include <stddef.h>
#include <stdint.h>
#ifdef CHECK_KEM
#include "api.h"
#if KEM_K == 2
_Static_assert(CRYPTO_PUBLICKEYBYTES == 800 && CRYPTO_CIPHERTEXTBYTES == 768, "ML-KEM-512");
#elif KEM_K == 3
_Static_assert(CRYPTO_PUBLICKEYBYTES == 1184 && CRYPTO_CIPHERTEXTBYTES == 1088, "ML-KEM-768");
#else
_Static_assert(CRYPTO_PUBLICKEYBYTES == 1568 && CRYPTO_CIPHERTEXTBYTES == 1568, "ML-KEM-1024");
#endif
_Static_assert(CRYPTO_BYTES == 32, "ss");
#endif
#ifdef CHECK_DSA
#include "api.h"
#if DSA == 44
_Static_assert(CRYPTO_PUBLICKEYBYTES == 1312 && CRYPTO_BYTES == 2420, "ML-DSA-44");
#elif DSA == 65
_Static_assert(CRYPTO_PUBLICKEYBYTES == 1952 && CRYPTO_BYTES == 3309, "ML-DSA-65");
#else
_Static_assert(CRYPTO_PUBLICKEYBYTES == 2592 && CRYPTO_BYTES == 4627, "ML-DSA-87");
#endif
#endif
#ifdef CHECK_FALCON
#include "api.h"
#if FALCON == 512
_Static_assert(PQCLEAN_FALCON512_CLEAN_CRYPTO_PUBLICKEYBYTES == 897 && PQCLEAN_FALCON512_CLEAN_CRYPTO_BYTES == 752, "Falcon-512");
#else
_Static_assert(PQCLEAN_FALCON1024_CLEAN_CRYPTO_PUBLICKEYBYTES == 1793 && PQCLEAN_FALCON1024_CLEAN_CRYPTO_BYTES == 1462, "Falcon-1024");
#endif
#endif
int sizes_check_dummy;
