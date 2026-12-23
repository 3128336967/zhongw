#ifndef _LOADER_H_
#define _LOADER_H_

#include <stddef.h>

int QM_payload_get_image(unsigned char **buf, size_t *len);
int QM_payload_has_exact(const char *family);

#define WPE_OK          0
#define WPE_NO_PAYLOAD  (-1)
#define WPE_NO_MATCH    (-2)
#define WPE_BAD_B64     (-3)
#define WPE_IO          (-4)
#define WPE_BAD_SIZE    (-5)

#endif
