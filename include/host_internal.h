#ifndef __LOADER_HOST_INTERNAL_H__
#define __LOADER_HOST_INTERNAL_H__

#include "host.h"

/* Called only from the original host main thread.
 * Returns zero on success or a pthread error code.
 */
int host_run(host_callback_fn entry, void *userdata);

#endif /* __LOADER_HOST_INTERNAL_H__ */
