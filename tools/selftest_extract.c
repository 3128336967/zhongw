/* CI 用: 在主机上验一遍 base64 -> ChaCha20 -> gzip -> 内存 是否还原得回去。
 * 配合 QM_KVER_FORCE 指定内核版本, 因为主机 /proc/version 跟目标无关。 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "loader.h"
#include "payload.h"

int main(int argc, char **argv)
{
	const char *family = (argc > 1) ? argv[1] : "";
	unsigned char *buf = NULL;
	size_t len = 0;
	int rc;

	QM_payload_set_family(family);
	rc = QM_payload_get_image(&buf, &len);
	if (rc == WPE_OK) {
		if (len < 64 || memcmp(buf, "\177ELF", 4) != 0) {
			printf("not ELF: %zu bytes\n", len);
			rc = WPE_BAD_SIZE;
		} else {
			printf("extract rc=0 family=%s -> memory (%zu bytes, ELF)\n",
			       family, len);
		}
	} else {
		printf("extract rc=%d family=%s\n", rc, family);
	}
	if (buf) {
		memset(buf, 0, len);
		free(buf);
	}
	return rc != 0;
}
