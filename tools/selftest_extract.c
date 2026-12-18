/* CI 用: 在主机上验一遍 base64 -> ChaCha20 -> 落盘 是否还原得回去。
 * 配合 QM_KVER_FORCE 指定内核版本, 因为主机 /proc/version 跟目标无关。 */
#include <stdio.h>
#include "loader.h"
#include "payload.h"

int main(int argc, char **argv)
{
	const char *dest = (argc > 1) ? argv[1] : "/tmp/QM-selftest.ko";
	const char *family = (argc > 2) ? argv[2] : "";
	int rc;

	QM_payload_set_family(family);
	rc = QM_payload_extract(dest);
	printf("extract rc=%d family=%s -> %s\n", rc, family, dest);
	return rc != 0;
}
