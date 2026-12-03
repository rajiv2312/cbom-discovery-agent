/* Translation shim between the order-events bus and the mainframe's
 * decades-old message format. Nobody wants to touch this file. */
#include <openssl/des.h>
#include <openssl/md5.h>

int bridge_encrypt_record(DES_cblock *key, unsigned char *record, int len) {
    DES_key_schedule schedule;
    DES_set_key_unchecked(key, &schedule);
    DES_ecb_encrypt((DES_cblock *)record, (DES_cblock *)record, &schedule, DES_ENCRYPT);
    return 0;
}

void bridge_record_digest(unsigned char *record, int len, unsigned char *out) {
    MD5(record, len, out);
}
